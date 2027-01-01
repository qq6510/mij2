#!/usr/bin/env python3
import argparse
import os
import re
import stat
import sys
import tempfile
import unicodedata
from collections import Counter

# --- 安全与熔断常量 ---
MAX_LINE_LENGTH = 4096          # 单行读取上限，防止无换行超大异常文件引发 OOM (R-06)
MAX_DOMAIN_LENGTH = 253         # RFC 1035 域名总长上限
MASS_COLLAPSE_MIN_COUNT = 200   # 触发批量吞并熔断的最小吞并条数 (R-02)
MASS_COLLAPSE_RATIO = 0.80      # 单一父域吞并占比熔断阈值 (R-02)

# IDNA2003 与 IDNA2008 存在映射分歧的字符（'ß', 'ς'）(R-05)
IDNA_DEVIATION_CHARS = frozenset("\u00df\u03c2")
# 常见非 ASCII 域名分隔点号，先于尾点与前后缀清理统一处理 (R-05)
IDEOGRAPHIC_DOTS = str.maketrans({"\u3002": ".", "\uff0e": ".", "\uff61": "."})

# 严格标签校验 (R-06)：
# - 主域标签与 TLD 严格遵循 RFC 1123（禁止下划线，拦截 _.com / __.com）
# - 子域标签允许下划线（如 _dmarc.example.com），但必须包含至少一个字母或数字
SUBDOMAIN_LABEL_RE = re.compile(
    r"^(?=.*[a-z0-9])[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$"
)
HOST_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
TLD_LABEL_RE = re.compile(r"^(?:[a-z]{2,63}|xn--[a-z0-9](?:[a-z0-9-]{0,57}[a-z0-9])?)$")

# 常见两级公共后缀黑名单（零依赖防整类吞并，仅收录明确官方/ccTLD 公共后缀）(R-02)
GENERIC_CCTLD_SLDS = frozenset({
    "com", "net", "org", "gov", "gob", "govt", "edu", "mil", "ac", "int",
})
COMMON_PUBLIC_SUFFIXES = frozenset({
    "co.jp", "ne.jp", "or.jp", "go.jp", "ed.jp", "gr.jp", "lg.jp",
    "co.kr", "or.kr", "ne.kr", "go.kr", "re.kr", "pe.kr", "hs.kr", "ms.kr", "es.kr",
    "co.uk", "me.uk", "ltd.uk", "plc.uk", "sch.uk", "nhs.uk", "police.uk",
    "co.nz", "geek.nz", "gen.nz", "iwi.nz", "kiwi.nz", "maori.nz", "school.nz",
    "co.in", "firm.in", "gen.in", "ind.in", "nic.in", "res.in",
    "co.id", "or.id", "go.id", "web.id", "my.id", "biz.id", "sch.id",
    "co.th", "or.th", "go.th", "in.th", "mi.th",
    "co.za", "web.za", "law.za", "nom.za",
    "co.il", "muni.il", "idf.il",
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
    """判断是否为已知两级公共后缀，防止误入 com.cn / co.uk 吞并整类域名 (R-02)。"""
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
    """验证 xn-- 标签能否正常 Punycode 解码并往返一致，拦截伪造标签如 a.xn--1 (R-06)。"""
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


def validate_ascii_domain(domain: str) -> bool:
    """校验归一化后的纯 ASCII 域名长度与各级标签合法性 (R-06)。"""
    if not domain or len(domain) > MAX_DOMAIN_LENGTH or "*" in domain:
        return False

    labels = domain.split(".")
    if len(labels) < 2:
        return False

    tld = labels[-1]
    apex = labels[-2]
    subdomains = labels[:-2]

    if not TLD_LABEL_RE.match(tld) or not validate_punycode_label(tld):
        return False
    if not HOST_LABEL_RE.match(apex) or not validate_punycode_label(apex):
        return False
    for label in subdomains:
        if not SUBDOMAIN_LABEL_RE.match(label) or not validate_punycode_label(label):
            return False

    return True


def normalize_idn(domain: str):
    """在标准库限制下安全执行 IDN 转码，拒绝控制/隐形字符及 IDNA2003/2008 分歧字符 (R-05)。"""
    for ch in domain:
        cat = unicodedata.category(ch)
        if cat[0] in ("C", "Z") or ch in IDNA_DEVIATION_CHARS:
            return None, "idna_unsafe"

    try:
        ascii_domain = domain.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return None, "invalid"

    return ascii_domain, None


def extract_domain(raw_line: str, keep_wildcards: bool = False):
    """纯函数解析单行规则，无任何控制台 I/O 副作用 (R-03 / R-05 / R-06)。

    返回: (normalized_domain_or_None, status_tag)
      status_tag:
        - "ok"               : 合法纯域名
        - "wildcard"         : 单级通配符域名（仅 keep_wildcards=True 时保留）
        - "ignored"          : 空行、注释、payload: 头等预期忽略行
        - "wildcard_skipped" : 通配符规则被跳过
        - "public_suffix"    : 命中公共后缀黑名单被拦截
        - "idna_unsafe"      : 含零宽/控制字符或 IDNA2003/2008 分歧字符被拦截
        - "invalid"          : 其他非纯域名或格式非法规则
    """
    line = raw_line.split("#", 1)[0].strip()
    if not line or line.startswith("!"):
        return None, "ignored"

    lower_line = line.lower()
    if lower_line == "payload:":
        return None, "ignored"

    if lower_line == "match" or "," in line or ":" in line:
        return None, "invalid"

    # 剥离 YAML 列表前缀与成对引号
    domain = line
    if len(domain) >= 2 and domain[0] == "-" and domain[1].isspace():
        domain = domain[1:].lstrip()

    if len(domain) >= 2 and domain[0] == domain[-1] and domain[0] in ("'", '"'):
        domain = domain[1:-1].strip()

    # 若含非 ASCII，先统一全角/中文点号再做前后缀剥离 (R-05)
    if not domain.isascii():
        domain = domain.translate(IDEOGRAPHIC_DOTS)

    if domain.startswith("+."):
        domain = domain[2:]
    elif domain.startswith("."):
        domain = domain[1:]

    if domain.endswith("."):
        domain = domain[:-1]

    domain = domain.lower()
    if not domain:
        return None, "invalid"

    # 识别单级通配符 '*.'，禁止其他位置通配符 (R-03)
    is_single_wildcard = False
    if domain.startswith("*."):
        is_single_wildcard = True
        candidate = domain[2:]
    else:
        candidate = domain

    if "*" in candidate:
        return None, "wildcard_skipped"

    if not candidate.isascii():
        candidate, err = normalize_idn(candidate)
        if err:
            return None, err

    # 二次拦截全角星号经 IDNA 映射产生的通配符（如 ＊.example.com）
    if candidate.startswith("*."):
        is_single_wildcard = True
        candidate = candidate[2:]
    if "*" in candidate:
        return None, "wildcard_skipped"

    if not validate_ascii_domain(candidate):
        return None, "invalid"

    if is_public_suffix(candidate):
        return None, "public_suffix"

    if is_single_wildcard:
        if keep_wildcards:
            return f"*.{candidate}", "wildcard"
        return None, "wildcard_skipped"

    return candidate, "ok"


def iter_lines_bounded(file_obj, max_len: int = MAX_LINE_LENGTH):
    """带单行长度上限的流式读取，避免异常无换行文件造成 OOM (R-06)。"""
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


def process_file_sync(file_path: str, keep_wildcards: bool = False):
    """流式读取并解析文件，返回 (plain_domains, wildcard_domains, stats)。"""
    plain_domains = set()
    wildcard_domains = set()
    stats = Counter()

    with open(file_path, "r", encoding="utf-8-sig") as f:
        for raw_line in iter_lines_bounded(f):
            domain, status = extract_domain(raw_line, keep_wildcards=keep_wildcards)
            stats[status] += 1
            if status == "ok":
                plain_domains.add(domain)
            elif status == "wildcard":
                wildcard_domains.add(domain)

    return plain_domains, wildcard_domains, stats


def remove_subdomains(domains, check_mass_collapse: bool = True):
    """移除冗余子域名，只保留最上级父域名，并返回异常大面积吞并告警 (R-02 / R-06)。

    使用 '\\x00' 拼接反转标签作为排序键：ASCII 0 严格小于所有合法域名字符，
    在数学上等价于按标签元组倒序，同时避免为每个域名分配中间列表对象以降低峰值内存。
    """
    if not domains:
        return [], []

    sorted_domains = sorted(domains, key=lambda d: "\x00".join(reversed(d.split("."))))
    result = []
    collapse_counts = Counter()

    last_root = None
    last_root_suffix = None

    for domain in sorted_domains:
        if last_root_suffix is None or not domain.endswith(last_root_suffix):
            result.append(domain)
            last_root = domain
            last_root_suffix = "." + domain
        else:
            collapse_counts[last_root] += 1

    anomalies = []
    if check_mass_collapse and len(domains) >= MASS_COLLAPSE_MIN_COUNT:
        total = len(domains)
        for root, count in collapse_counts.items():
            ratio = count / total
            if count >= MASS_COLLAPSE_MIN_COUNT and ratio >= MASS_COLLAPSE_RATIO:
                anomalies.append((root, count, ratio))

    return result, anomalies


def _fsync_directory(dir_path: str):
    """POSIX 下尽力对父目录执行 fsync，保障重命名元数据落盘 (R-06)。"""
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
    """校验写入目标的符号链接、文件类型、硬链接与跨平台只读权限 (R-04)。"""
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
                "如需更新其指向的真实文件且保留软链接，请传入 --follow-symlinks。"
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

    # 统一跨平台只读拦截（同时兜底 Linux root 下 os.access 放行 0444 的情况）
    mode_bits = stat.S_IMODE(st.st_mode)
    if ((mode_bits & 0o222) == 0 or not os.access(target_path, os.W_OK)) and not force:
        raise PermissionError(f"目标文件为只读或无写入权限: {target_path}")

    return target_path, st


def write_file_atomic(target_path: str, lines, orig_stat=None):
    """同目录临时文件 + fsync + 属主/权限还原 + 原子替换 + 目录 fsync (R-01 / R-04 / R-06)。"""
    dir_name = os.path.dirname(target_path)
    tmp_path = None

    try:
        with tempfile.NamedTemporaryFile(
            "w",
            encoding="utf-8",
            dir=dir_name,
            prefix=".domain_clean_",
            suffix=".tmp",
            delete=False,
            newline="\n",
        ) as tmp:
            # 立即绑定 tmp_path，确保写盘满、I/O 异常或 SIGINT 均能清理残留 (R-01)
            tmp_path = tmp.name
            tmp.writelines(f"{domain}\n" for domain in lines)
            tmp.flush()
            os.fsync(tmp.fileno())

        if orig_stat is not None:
            # 先还原属主再还原权限位，防止 chown 清除特殊权限位 (R-04)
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


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="纯域名规则清洗与父子域名去重工具（零外部依赖加固版）"
    )
    parser.add_argument("input_file", help="输入规则文件路径")
    parser.add_argument("-o", "--output", help="写入到指定新文件（默认原地原子覆写）")
    parser.add_argument("--dry-run", action="store_true", help="仅分析并输出统计，不修改任何文件")
    parser.add_argument(
        "--keep-wildcards",
        action="store_true",
        help="保留单级通配符规则（如 *.example.com），独立于父子去重输出",
    )
    parser.add_argument(
        "--follow-symlinks",
        action="store_true",
        help="允许跟随符号链接并原子更新其指向的真实目标文件",
    )
    parser.add_argument(
        "--allow-empty",
        action="store_true",
        help="输入文件无有效域名时返回退出码 0（默认返回 1 以防上游拉空）",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="强制放行大面积吞并熔断、硬链接断开或只读文件覆盖限制",
    )
    return parser


def main():
    args = build_arg_parser().parse_args()
    input_path = args.input_file
    output_path = args.output or input_path

    print(f"🔍 正在处理文件: {input_path}")

    try:
        plain_domains, wildcard_domains, stats = process_file_sync(
            input_path, keep_wildcards=args.keep_wildcards
        )
    except FileNotFoundError:
        print(f"❌ 错误：文件未找到: {input_path}", file=sys.stderr)
        sys.exit(1)
    except UnicodeDecodeError as e:
        print(f"❌ 错误：文件编码非有效 UTF-8，已中止以防数据篡改: {e}", file=sys.stderr)
        sys.exit(1)
    except (OSError, ValueError) as e:
        print(f"❌ 读取文件失败: {e}", file=sys.stderr)
        sys.exit(1)

    # 分类汇总被过滤的异常条目，避免静默丢失 (R-02 / R-03 / R-05)
    skip_summary = [
        ("公共后缀拦截", stats["public_suffix"]),
        ("通配符跳过", stats["wildcard_skipped"]),
        ("IDNA不安全字符", stats["idna_unsafe"]),
        ("非纯域名/格式非法", stats["invalid"]),
    ]
    non_zero_skips = [f"{label}: {cnt}" for label, cnt in skip_summary if cnt]
    if non_zero_skips:
        print(f"⚠️ 已过滤规则明细 -> {', '.join(non_zero_skips)}", file=sys.stderr)

    if not plain_domains and not wildcard_domains:
        msg = "⚠️ 未提取到任何有效域名，目标文件未修改。"
        print(msg, file=sys.stderr)
        sys.exit(0 if args.allow_empty else 1)

    print(
        f"✅ 初步提取完成 -> 纯域名: {len(plain_domains)}"
        + (f", 单级通配符: {len(wildcard_domains)}" if wildcard_domains else "")
    )

    filtered_plain, anomalies = remove_subdomains(
        plain_domains, check_mass_collapse=not args.force
    )

    if anomalies:
        for root, cnt, ratio in anomalies:
            print(
                f"🚨 熔断中止：域名 '{root}' 单独吞并了 {cnt} 条子域名"
                f"（占总纯域名数的 {ratio:.1%}），疑似误入公共后缀！",
                file=sys.stderr,
            )
        print("如确认该结果符合预期，请使用 --force 参数重新运行。", file=sys.stderr)
        sys.exit(2)

    # 合并并排序输出，保证 Git Diff 稳定
    final_rules = sorted(filtered_plain) + sorted(wildcard_domains)
    print(f"✂️ 去重后最终规则数: {len(final_rules)}")

    if args.dry_run:
        print("🧪 Dry-run 模式完成，未写入任何文件。")
        return

    try:
        target_path, orig_stat = resolve_write_target(
            output_path, follow_symlinks=args.follow_symlinks, force=args.force
        )
        write_file_atomic(target_path, final_rules, orig_stat=orig_stat)
        print(f"💾 处理完成！已安全写入：{target_path}，最终规则数：{len(final_rules)}")
    except OSError as e:
        print(f"❌ 写入文件失败: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
