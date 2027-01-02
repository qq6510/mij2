#!/usr/bin/env python3
"""公共域名校验、去重熔断与原子文件 I/O 模块（零外部依赖）。

供 sort-clash.py 与 sort-adblock.py 共同调用，消除重复逻辑与配置漂移。
"""
import os
import re
import stat
import tempfile
import unicodedata
from collections import Counter

# --- 安全与熔断常量 ---
MAX_LINE_LENGTH = 4096                # 单行读取上限，防止无换行超大异常文件引发 OOM
MAX_DOMAIN_LENGTH = 253               # RFC 1035 域名总长上限
MASS_COLLAPSE_RATIO_MIN_COUNT = 200   # 触发高占比熔断的最小规模
MASS_COLLAPSE_RATIO = 0.80            # 单域吞并占比熔断阈值
DEFAULT_MAX_COLLAPSE_COUNT = 500      # 大规则集单域绝对吞并熔断阈值

# IDNA2003 与 IDNA2008 存在映射分歧的字符（'ß', 'ς'）
IDNA_DEVIATION_CHARS = frozenset("\u00df\u03c2")
# 常见非 ASCII 域名分隔点号
IDEOGRAPHIC_DOTS = str.maketrans({"\u3002": ".", "\uff0e": ".", "\uff61": "."})

# 严格分级域名标签正则：
# - 主域与 TLD 遵循 RFC 1123（禁止下划线，拦截 _.com / __.com）
# - 子域标签允许下划线（如 _dmarc.example.com），但必须包含至少一个字母或数字
SUBDOMAIN_LABEL_RE = re.compile(
    r"^(?=.*[a-z0-9])[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$"
)
HOST_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
TLD_LABEL_RE = re.compile(r"^(?:[a-z]{2,63}|xn--[a-z0-9](?:[a-z0-9-]{0,57}[a-z0-9])?)$")

# 显式开启 --allow-special-tlds 时允许保留的安全单标签品牌域/内网保留域
# （严禁收录 com/net/org/cn 等通用或国家 TLD，防止误吞全表）
SAFE_SPECIAL_TLDS = frozenset({
    # 品牌专用 TLD（常见于代理规则）
    "gle", "goog", "google",
    # RFC 6761 / IANA 内网与本地保留单标签域（常见于直连/Fake-IP 过滤）
    "bogon", "direct", "example", "home", "internal", "invalid",
    "lan", "local", "localdomain", "localhost", "m2m", "test",
})

# 常见两级公共后缀黑名单（零依赖防整类吞并）
GENERIC_CCTLD_SLDS = frozenset({
    "com", "net", "org", "gov", "gob", "govt", "edu", "mil", "ac", "int",
})
COMMON_PUBLIC_SUFFIXES = frozenset({
    "co.jp", "ne.jp", "or.jp", "go.jp", "ed.jp", "gr.jp", "lg.jp",
    "co.kr", "or.kr", "ne.kr", "go.kr", "re.kr", "pe.kr", "hs.kr", "ms.kr", "es.kr",
    "co.uk", "me.uk", "ltd.uk", "plc.uk", "sch.uk", "nhs.uk", "police.uk",
    "co.at", "or.at", "gv.at",
    "asn.au", "id.au", "oz.au",
    "co.nz", "geek.nz", "gen.nz", "iwi.nz", "kiwi.nz", "maori.nz", "school.nz",
    "co.in", "firm.in", "gen.in", "ind.in", "nic.in", "res.in",
    "co.id", "or.id", "go.id", "web.id", "my.id", "biz.id", "sch.id",
    "co.th", "or.th", "go.th", "in.th", "mi.th",
    "co.za", "web.za", "law.za", "nom.za",
    "co.il", "muni.il", "idf.il",
    "co.ve",
    "idv.tw", "game.tw", "ebiz.tw", "club.tw",
    "idv.hk",
    "eu.org",
    # 中国大陆省级行政区二级公共后缀 (CNNIC)
    "ah.cn", "bj.cn", "cq.cn", "fj.cn", "gd.cn", "gs.cn", "gx.cn", "gz.cn",
    "ha.cn", "hb.cn", "he.cn", "hi.cn", "hk.cn", "hl.cn", "hn.cn", "jl.cn",
    "js.cn", "jx.cn", "ln.cn", "mo.cn", "nm.cn", "nx.cn", "qh.cn", "sc.cn",
    "sd.cn", "sh.cn", "sn.cn", "sx.cn", "tj.cn", "tw.cn", "xj.cn", "xz.cn",
    "yn.cn", "zj.cn",
})


def is_public_suffix(domain: str) -> bool:
    """判断是否为已知两级公共后缀，防止误入 com.cn / co.uk 吞并整类域名。"""
    parts = domain.split(".")
    if len(parts) != 2:
        return False
    sld, tld = parts
    if domain in COMMON_PUBLIC_SUFFIXES:
        return True
    if len(tld) == 2 and tld.isalpha() and sld in GENERIC_CCTLD_SLDS:
        return True
    return False


def validate_punycode_label(label: str) -> bool:
    """验证 xn-- 标签能否正常 Punycode 解码并往返一致，拦截伪造标签如 a.xn--1。"""
    if not label.startswith("xn--"):
        return True
    payload = label[4:]
    if not payload:
        return False
    try:
        decoded = payload.encode("ascii").decode("punycode")
    except (UnicodeError, ValueError):
        return False
    if not decoded or decoded.isascii():
        return False
    for ch in decoded:
        if unicodedata.category(ch)[0] in ("C", "Z"):
            return False
    try:
        return decoded.encode("punycode").decode("ascii") == payload
    except UnicodeError:
        return False


def normalize_idn_labels(domain: str):
    """按标签安全执行 IDN 转码，保留独立 '*' 段并拒绝控制/隐形字符及分歧字符。"""
    if domain.isascii():
        return domain, None
    domain = domain.translate(IDEOGRAPHIC_DOTS)
    for ch in domain:
        if unicodedata.category(ch)[0] in ("C", "Z") or ch in IDNA_DEVIATION_CHARS:
            return None, "idna_unsafe"

    out_labels = []
    for label in domain.split("."):
        if label == "*" or label.isascii():
            out_labels.append(label)
        elif "*" in label:
            # 拒绝非 ASCII 字符与 '*' 混排在同一标签（Punycode 编码会破坏通配语义）
            return None, "invalid"
        else:
            try:
                out_labels.append(label.encode("idna").decode("ascii"))
            except UnicodeError:
                return None, "invalid"
    return ".".join(out_labels).lower(), None


def validate_domain_labels(labels) -> bool:
    """校验非通配符域名标签列表（至少两级，主域与 TLD 合规，排除裸 IPv4）。"""
    if len(labels) < 2:
        return False
    tld, apex = labels[-1], labels[-2]
    if not TLD_LABEL_RE.match(tld) or not validate_punycode_label(tld):
        return False
    if not HOST_LABEL_RE.match(apex) or not validate_punycode_label(apex):
        return False
    for label in labels[:-2]:
        if not SUBDOMAIN_LABEL_RE.match(label) or not validate_punycode_label(label):
            return False
    return True


def validate_ascii_domain(domain: str, allow_special_tlds: bool = False) -> bool:
    """校验归一化后的纯 ASCII 域名长度与各级标签合法性。"""
    if not domain or len(domain) > MAX_DOMAIN_LENGTH or "*" in domain:
        return False
    if "." not in domain:
        return allow_special_tlds and domain in SAFE_SPECIAL_TLDS
    return validate_domain_labels(domain.split("."))


def iter_lines_bounded(file_obj, max_len: int = MAX_LINE_LENGTH):
    """带单行长度上限的流式读取，避免异常无换行文件造成 OOM。"""
    line_no = 0
    while True:
        chunk = file_obj.readline(max_len + 1)
        if not chunk:
            break
        line_no += 1
        if len(chunk) > max_len and not chunk.endswith("\n"):
            raise ValueError(
                f"第 {line_no} 行长度超过安全上限（{max_len} 字符），疑似非文本规则文件。"
            )
        yield chunk


def get_sort_key(domain: str) -> str:
    """按域名段倒序的扁平排序键，数学等价于 tuple(reversed(domain.split('.')))。"""
    return "\x00".join(reversed(domain.split(".")))


def is_domain_covered_by_set(domain: str, parent_set: set, include_self: bool = True) -> bool:
    """O(L) 检查域名自身或其任意上级父域是否存在于目标集合中。"""
    if not parent_set:
        return False
    if include_self and domain in parent_set:
        return True
    labels = domain.split(".")
    for i in range(1, len(labels)):
        if ".".join(labels[i:]) in parent_set:
            return True
    return False


def filter_subdomains(
    domains,
    check_mass_collapse: bool = True,
    max_collapse: int = DEFAULT_MAX_COLLAPSE_COUNT,
):
    """O(N log N) 父子域名深度去重 + 双条件（高占比 / 高绝对值）吞并熔断。"""
    if not domains:
        return [], []

    sorted_domains = sorted(domains, key=get_sort_key)
    final_list = []
    collapse_counts = Counter()

    last_root = None
    last_root_suffix = None

    for d in sorted_domains:
        if last_root_suffix is None or not d.endswith(last_root_suffix):
            final_list.append(d)
            last_root = d
            last_root_suffix = "." + d
        else:
            collapse_counts[last_root] += 1

    anomalies = []
    if check_mass_collapse:
        total = len(domains)
        for root, count in collapse_counts.items():
            ratio = count / total
            hit_ratio = (
                total >= MASS_COLLAPSE_RATIO_MIN_COUNT
                and count >= MASS_COLLAPSE_RATIO_MIN_COUNT
                and ratio >= MASS_COLLAPSE_RATIO
            )
            hit_abs = max_collapse > 0 and count >= max_collapse
            if hit_ratio or hit_abs:
                anomalies.append((root, count, ratio))

    return final_list, anomalies


def format_rule(rule_type: str, value: str, out_format: str) -> str:
    """按输出格式格式化单条规则（禁止产生 +.*.xxx 非法双重通配前缀）。

    - plain : standard/domain_wc/mid_wc -> 原样裸域, leading_wc -> *.example.com
    - mihomo:
        * standard   -> +.domain
        * leading_wc -> .domain
        * domain_wc  -> 若已以 *. 开头则原样保留，否则 +.domain
        * mid_wc     -> 原样保留
    """
    if out_format == "plain":
        if rule_type == "leading_wc":
            return f"*.{value}"
        return value

    if rule_type == "standard":
        return f"+.{value}"
    if rule_type == "leading_wc":
        return f".{value}"
    if rule_type == "domain_wc":
        if value.startswith(("*.", ".")):
            return value
        return f"+.{value}"
    return value


def _fsync_directory(dir_path: str):
    """POSIX 下尽力对父目录执行 fsync，保障重命名元数据落盘。"""
    if not hasattr(os, "O_DIRECTORY"):
        return
    dir_fd = None
    try:
        dir_fd = os.open(dir_path, os.O_RDONLY | os.O_DIRECTORY)
        os.fsync(dir_fd)
    except OSError:
        pass
    finally:
        if dir_fd is not None:
            os.close(dir_fd)


def resolve_write_target(file_path: str, follow_symlinks: bool = False, force: bool = False):
    """校验写入目标的符号链接、文件类型、硬链接与跨平台只读权限。"""
    abs_path = os.path.abspath(file_path)

    if not os.path.lexists(abs_path):
        parent_dir = os.path.dirname(abs_path)
        if not os.path.isdir(parent_dir):
            raise FileNotFoundError(f"输出目录不存在: {parent_dir}")
        return abs_path, None

    lst = os.lstat(abs_path)
    if stat.S_ISLNK(lst.st_mode):
        if not follow_symlinks:
            raise PermissionError(
                f"目标路径是符号链接（{file_path}），默认拒绝覆盖；"
                "如需更新其指向的真实文件并保留软链接，请传入 --follow-symlinks。"
            )
        target_path = os.path.realpath(abs_path)
        if not os.path.exists(target_path):
            raise FileNotFoundError(f"符号链接指向的目标不存在: {target_path}")
        st = os.stat(target_path)
    else:
        target_path = abs_path
        st = lst

    if not stat.S_ISREG(st.st_mode):
        raise IsADirectoryError(f"目标路径不是普通文件，拒绝覆盖: {target_path}")

    if st.st_nlink > 1 and not force:
        raise PermissionError(
            f"目标文件存在 {st.st_nlink} 个硬链接，原子替换会破坏硬链接关系；"
            "如确认继续，请传入 --force。"
        )

    mode_bits = stat.S_IMODE(st.st_mode)
    if ((mode_bits & 0o222) == 0 or not os.access(target_path, os.W_OK)) and not force:
        raise PermissionError(f"目标文件为只读或无写入权限: {target_path}")

    return target_path, st


def write_file_atomic(target_path: str, line_iter, orig_stat=None, tmp_prefix: str = ".rules_clean_"):
    """流式写入同目录临时文件 + fsync + 属主/权限还原 + 原子替换 + 异常清理。"""
    dir_name = os.path.dirname(target_path)
    tmp_path = None

    try:
        with tempfile.NamedTemporaryFile(
            "w",
            encoding="utf-8",
            dir=dir_name,
            prefix=tmp_prefix,
            suffix=".tmp",
            delete=False,
            newline="\n",
        ) as tmp:
            tmp_path = tmp.name
            tmp.writelines(f"{line}\n" for line in line_iter)
            tmp.flush()
            os.fsync(tmp.fileno())

        if orig_stat is not None:
            if hasattr(os, "chown") and hasattr(os, "geteuid"):
                if (orig_stat.st_uid, orig_stat.st_gid) != (os.geteuid(), os.getegid()):
                    try:
                        os.chown(tmp_path, orig_stat.st_uid, orig_stat.st_gid)
                    except PermissionError:
                        pass
            os.chmod(tmp_path, stat.S_IMODE(orig_stat.st_mode))

        os.replace(tmp_path, target_path)
        tmp_path = None
        _fsync_directory(dir_name)
    except BaseException:
        if tmp_path:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
        raise
