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
MAX_LINE_LENGTH = 4096
MAX_DOMAIN_LENGTH = 253
MASS_COLLAPSE_RATIO_MIN_COUNT = 200   # 触发高占比熔断的最小规模 (B-05)
MASS_COLLAPSE_RATIO = 0.80            # 单域吞并占比熔断阈值 (B-05)
DEFAULT_MAX_COLLAPSE_COUNT = 500      # 大规则集单域绝对吞并熔断阈值 (B-05)

# 仅放行等价于整域封锁/放行的基础修饰符（badfilter 单独解析执行撤销）(A-01 / B-02)
ALLOWED_BASE_MODIFIERS = frozenset({"important", "all"})

# IDNA2003/2008 映射分歧字符与常见全角/中文点号
IDNA_DEVIATION_CHARS = frozenset("\u00df\u03c2")
IDEOGRAPHIC_DOTS = str.maketrans({"\u3002": ".", "\uff0e": ".", "\uff61": "."})

# 严格行首至行尾锚定，且域名段排除分隔符 ^ | # ! (B-01 / B-04)
# 默认强制要求末尾存在 ^ 终止符，防止 ||ads.co 这类前缀规则被误判为完整域名
ADBLOCK_STRICT_RE = re.compile(
    r"^(@@)?\|\|([^\s/$:?@=^|#!]+)\^(?:\$([^\s]+))?$"
)
ADBLOCK_LENIENT_RE = re.compile(
    r"^(@@)?\|\|([^\s/$:?@=^|#!]+)\^?(?:\$([^\s]+))?$"
)

# 分级域名标签正则（拦截裸 IPv4、单级 TLD、连续点号、首尾短横线及 _.com）
SUBDOMAIN_LABEL_RE = re.compile(
    r"^(?=.*[a-z0-9])[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$"
)
HOST_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
TLD_LABEL_RE = re.compile(r"^(?:[a-z]{2,63}|xn--[a-z0-9](?:[a-z0-9-]{0,57}[a-z0-9])?)$")

# 全球高频泛用 ccTLD（可通过 --keep-global-cctlds 保留，减少短链与全球追踪域漏拦）
GLOBAL_POPULAR_CCTLDS = frozenset({
    "co", "ly", "to", "us", "uk", "de", "fr", "nl", "ws",
})

# 默认过滤的国家/地区顶级域集合（无前导点，配合 rsplit 做 O(1) 哈希查找）
REMOVE_TLD_SET = frozenset({
    "my", "pk", "bd", "lk", "np", "mn", "uz", "kz", "kg", "bt", "mv", "mm",
    "uk", "de", "fr", "it", "es", "nl", "be", "ch", "at", "pl",
    "cz", "se", "no", "fi", "dk", "gr", "pt", "ie", "hu", "ro", "bg",
    "sk", "si", "lt", "lv", "ee", "is", "md", "ua", "by", "am", "ge",
    "us", "ca", "mx", "br", "ar", "cl", "co", "pe", "ve", "uy", "py",
    "bo", "ec", "cr", "pa", "do", "gt", "sv", "hn", "ni", "jm", "cu",
    "za", "eg", "ng", "ke", "gh", "tz", "ug", "dz", "ma", "tn", "ly",
    "ci", "sn", "zm", "zw", "ao", "mz", "bw", "na", "rw", "mw", "sd",
    "au", "nz", "fj", "pg", "sb", "vu", "nc", "pf", "ws", "to", "ki",
    "nr", "as",
    "sa", "ae", "ir", "il", "iq", "tr", "sy", "jo", "lb", "om", "qa",
    "ye", "kw", "bh",
})

# 常见两级公共后缀黑名单，防止脏规则吞并整类域名
GENERIC_CCTLD_SLDS = frozenset({
    "com", "net", "org", "gov", "gob", "govt", "edu", "mil", "ac", "int",
})
COMMON_PUBLIC_SUFFIXES = frozenset({
    "co.jp", "ne.jp", "or.jp", "go.jp", "ed.jp", "gr.jp", "lg.jp",
    "co.kr", "or.kr", "ne.kr", "go.kr", "re.kr", "pe.kr", "hs.kr", "ms.kr", "es.kr",
    "co.uk", "me.uk", "ltd.uk", "plc.uk", "sch.uk", "nhs.uk", "police.uk",
    "co.at", "or.at", "gv.at", "asn.au", "id.au", "oz.au",
    "co.nz", "co.in", "co.id", "or.id", "go.id", "co.th", "or.th", "go.th",
    "co.za", "co.il", "co.ve", "idv.tw", "game.tw", "ebiz.tw", "club.tw", "idv.hk", "eu.org",
    "ah.cn", "bj.cn", "cq.cn", "fj.cn", "gd.cn", "gs.cn", "gx.cn", "gz.cn",
    "ha.cn", "hb.cn", "he.cn", "hi.cn", "hk.cn", "hl.cn", "hn.cn", "jl.cn",
    "js.cn", "jx.cn", "ln.cn", "mo.cn", "nm.cn", "nx.cn", "qh.cn", "sc.cn",
    "sd.cn", "sh.cn", "sn.cn", "sx.cn", "tj.cn", "tw.cn", "xj.cn", "xz.cn",
    "yn.cn", "zj.cn",
})


def is_public_suffix(domain: str) -> bool:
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
        else:
            try:
                out_labels.append(label.encode("idna").decode("ascii"))
            except UnicodeError:
                return None, "invalid"
    return ".".join(out_labels).lower(), None


def validate_domain_labels(labels) -> bool:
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


def classify_wildcard_domain(domain: str):
    """校验并分类通配符域名 (B-03)：
    返回:
      - ("leading_wc", base_domain) : 纯前导单级通配（*.example.com），精确对应 Mihomo .example.com
      - ("mid_wc", domain)          : 中段/多段通配（如 ad.*.example.com），禁止相邻 *.*
      - (None, None)                : 非法通配（ad*.x.com / a.b.* / *.*.x.com / *.com.cn）
    """
    if len(domain) > MAX_DOMAIN_LENGTH:
        return None, None
    labels = domain.split(".")
    if len(labels) < 3:
        return None, None

    star_indices = []
    for i, label in enumerate(labels):
        if "*" in label:
            if label != "*":
                return None, None
            if star_indices and star_indices[-1] == i - 1:
                return None, None
            star_indices.append(i)

    last_star_idx = star_indices[-1]
    suffix_labels = labels[last_star_idx + 1:]
    if len(suffix_labels) < 2 or not validate_domain_labels(suffix_labels):
        return None, None
    if is_public_suffix(".".join(suffix_labels)):
        return None, None

    for label in labels[:last_star_idx]:
        if label == "*":
            continue
        if not SUBDOMAIN_LABEL_RE.match(label) or not validate_punycode_label(label):
            return None, None

    if star_indices == [0]:
        return "leading_wc", ".".join(labels[1:])
    return "mid_wc", domain


def parse_adblock_line(raw_line: str, allow_unterminated: bool = False):
    """纯函数解析单行 Adblock 规则 (B-01 / B-02 / B-04)。

    当返回 ("rule", record) 时，record 结构为:
      (rule_type, is_exception, is_badfilter, base_mods, normalized_value)
    """
    line = raw_line.strip()
    if not line or line.startswith(("!", "#")):
        return "ignored", None

    if not (line.startswith("||") or line.startswith("@@||")):
        return "non_domain", None

    regex = ADBLOCK_LENIENT_RE if allow_unterminated else ADBLOCK_STRICT_RE
    match = regex.match(line)
    if not match:
        return "non_domain", None

    is_exception = bool(match.group(1))
    raw_domain = match.group(2)
    modifiers_str = match.group(3)

    is_badfilter = False
    base_mods = frozenset()
    if modifiers_str is not None:
        raw_mods = modifiers_str.split(",")
        # 严禁空修饰符项（如 $all, / $,important / $a,,b）(B-04)
        if any(not m or m != m.strip() for m in raw_mods):
            return "invalid", None
        mods = frozenset(m.lower() for m in raw_mods)
        if "badfilter" in mods:
            is_badfilter = True
            mods = mods - {"badfilter"}
        if not mods.issubset(ALLOWED_BASE_MODIFIERS):
            return "non_domain", None
        base_mods = mods

    domain = raw_domain.lower()
    domain, idn_err = normalize_idn_labels(domain)
    if idn_err:
        return idn_err, None

    if domain.endswith("."):
        domain = domain[:-1]

    if not domain or len(domain) > MAX_DOMAIN_LENGTH or ".." in domain:
        return "invalid", None

    if "*" in domain:
        wc_kind, value = classify_wildcard_domain(domain)
        if wc_kind is None:
            return "invalid", None
        return "rule", (wc_kind, is_exception, is_badfilter, base_mods, value)

    if not validate_domain_labels(domain.split(".")):
        return "invalid", None

    if is_public_suffix(domain):
        return "public_suffix", None

    return "rule", ("standard", is_exception, is_badfilter, base_mods, domain)


def iter_lines_bounded(file_obj, max_len: int = MAX_LINE_LENGTH):
    """带单行长度上限的流式读取，防无换行大文件 OOM。"""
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


def compile_mid_wildcard_regex(pattern: str):
    """将 Adblock 中段通配白名单转为正则，以匹配被覆盖的普通域名 (B-02)。"""
    regex_body = re.escape(pattern).replace(r"\*", r"[^.]+(?:\.[^.]+)*")
    return re.compile(rf"^(?:.+\.)?{regex_body}$")


def is_domain_covered_by_set(domain: str, parent_set: set, include_self: bool = True) -> bool:
    if not parent_set:
        return False
    labels = domain.split(".")
    start_idx = 0 if include_self else 1
    for i in range(start_idx, len(labels) - 1):
        if ".".join(labels[i:]) in parent_set:
            return True
    return False


def is_mid_wildcard_covered_by_sets(mid_wc: str, std_set: set, leading_wc_bases: set) -> bool:
    if not std_set and not leading_wc_bases:
        return False
    labels = mid_wc.split(".")
    last_star = max(i for i, lbl in enumerate(labels) if lbl == "*")
    suffix_labels = labels[last_star + 1:]
    for i in range(len(suffix_labels) - 1):
        candidate = ".".join(suffix_labels[i:])
        if candidate in std_set or candidate in leading_wc_bases:
            return True
    return False


def apply_badfilters_and_exceptions(block_records: set, exception_records: set, badfilter_records: set):
    """按 Adblock 优先级执行 $badfilter 撤销与 @@|| 白名单抵消 (B-02)。

    优先级顺序：
      1. $badfilter 精确撤销同 (rule_type, is_exception, base_mods, value) 规则
      2. 普通封锁规则可被普通或 $important 白名单（普通域 / 前导通配 / 中段通配）抵消
      3. $important 封锁规则仅可被 $important 白名单抵消
    """
    bad_blocks = {(rt, bm, val) for (rt, is_exc, bm, val) in badfilter_records if not is_exc}
    bad_excs = {(rt, bm, val) for (rt, is_exc, bm, val) in badfilter_records if is_exc}

    badfiltered_blocks = len(block_records & bad_blocks)
    badfiltered_excs = len(exception_records & bad_excs)
    active_blocks = block_records - bad_blocks
    active_excs = exception_records - bad_excs

    norm_b_std, norm_b_lwc, norm_b_mwc = set(), set(), set()
    imp_b_std, imp_b_lwc, imp_b_mwc = set(), set(), set()

    for rt, bm, val in active_blocks:
        is_imp = "important" in bm
        if rt == "standard":
            (imp_b_std if is_imp else norm_b_std).add(val)
        elif rt == "leading_wc":
            (imp_b_lwc if is_imp else norm_b_lwc).add(val)
        else:
            (imp_b_mwc if is_imp else norm_b_mwc).add(val)

    # 同一规则同时存在普通与 $important 封锁时，保留高优判定
    norm_b_std -= imp_b_std
    norm_b_lwc -= imp_b_lwc
    norm_b_mwc -= imp_b_mwc

    all_e_std, all_e_lwc, all_e_mwc = set(), set(), set()
    imp_e_std, imp_e_lwc, imp_e_mwc = set(), set(), set()

    for rt, bm, val in active_excs:
        is_imp = "important" in bm
        if rt == "standard":
            all_e_std.add(val)
            if is_imp:
                imp_e_std.add(val)
        elif rt == "leading_wc":
            all_e_lwc.add(val)
            if is_imp:
                imp_e_lwc.add(val)
        else:
            all_e_mwc.add(val)
            if is_imp:
                imp_e_mwc.add(val)

    all_e_mwc_res = [compile_mid_wildcard_regex(p) for p in all_e_mwc]
    imp_e_mwc_res = [compile_mid_wildcard_regex(p) for p in imp_e_mwc]

    def _filter_group(b_std, b_lwc, b_mwc, e_std, e_lwc, e_mwc, e_mwc_res):
        canceled = 0
        kept_std = set()
        for d in b_std:
            if (
                is_domain_covered_by_set(d, e_std, include_self=True)
                or is_domain_covered_by_set(d, e_lwc, include_self=False)
                or any(rx.match(d) for rx in e_mwc_res)
            ):
                canceled += 1
            else:
                kept_std.add(d)

        kept_lwc = set()
        for base in b_lwc:
            if (
                is_domain_covered_by_set(base, e_std, include_self=True)
                or is_domain_covered_by_set(base, e_lwc, include_self=True)
            ):
                canceled += 1
            else:
                kept_lwc.add(base)

        kept_mwc = set()
        for w in b_mwc:
            if w in e_mwc or is_mid_wildcard_covered_by_sets(w, e_std, e_lwc):
                canceled += 1
            else:
                kept_mwc.add(w)

        return kept_std, kept_lwc, kept_mwc, canceled

    n_std, n_lwc, n_mwc, c_norm = _filter_group(
        norm_b_std, norm_b_lwc, norm_b_mwc,
        all_e_std, all_e_lwc, all_e_mwc, all_e_mwc_res,
    )
    i_std, i_lwc, i_mwc, c_imp = _filter_group(
        imp_b_std, imp_b_lwc, imp_b_mwc,
        imp_e_std, imp_e_lwc, imp_e_mwc, imp_e_mwc_res,
    )

    return (
        n_std | i_std,
        n_lwc | i_lwc,
        n_mwc | i_mwc,
        {
            "badfiltered_blocks": badfiltered_blocks,
            "badfiltered_excs": badfiltered_excs,
            "canceled_by_exception": c_norm + c_imp,
            "active_exc_std": all_e_std,
            "active_exc_lwc": all_e_lwc,
        },
    )


def has_removable_tld(domain: str, active_remove_tlds) -> bool:
    """O(1) 哈希查找判断顶级后缀是否在剔除集合中。"""
    if not active_remove_tlds:
        return False
    return domain.rsplit(".", 1)[-1] in active_remove_tlds


def get_sort_key(domain: str) -> str:
    """按域名段倒序的扁平排序键，避免分配反转列表对象以降低峰值内存。"""
    return "\x00".join(reversed(domain.split(".")))


def filter_subdomains(
    domains,
    check_mass_collapse: bool = True,
    max_collapse: int = DEFAULT_MAX_COLLAPSE_COUNT,
):
    """O(N log N) 父子域名去重 + 双条件（高占比 / 高绝对值）吞并熔断 (B-05)。"""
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


def bidirectional_dedup(std_set: set, lwc_bases: set, mwc_set: set):
    """普通域、前导全子域通配与中段通配的双向交叉去重 (B-03)。"""
    # 1. 普通父域（含相等）覆盖前导全子域通配
    kept_lwc = {
        base for base in lwc_bases
        if not is_domain_covered_by_set(base, std_set, include_self=True)
    }
    pruned_lwc = len(lwc_bases) - len(kept_lwc)

    # 2. 反向去重：前导全子域通配覆盖其下严格子域（不覆盖根域本身）
    kept_std = {
        d for d in std_set
        if not is_domain_covered_by_set(d, kept_lwc, include_self=False)
    }
    pruned_std_by_lwc = len(std_set) - len(kept_std)

    # 3. 中段通配对照普通父域与前导全子域通配双重去重
    kept_mwc = {
        w for w in mwc_set
        if not is_mid_wildcard_covered_by_sets(w, kept_std, kept_lwc)
    }
    pruned_mwc = len(mwc_set) - len(kept_mwc)

    return kept_std, kept_lwc, kept_mwc, (pruned_lwc, pruned_std_by_lwc, pruned_mwc)


def format_rule(rule_type: str, value: str, out_format: str) -> str:
    """按输出格式格式化单条规则 (B-03 / B-06)。"""
    if out_format == "plain":
        if rule_type == "leading_wc":
            return f"*.{value}"
        return value

    # Mihomo behavior: domain
    if rule_type == "standard":
        return f"+.{value}"
    if rule_type == "leading_wc":
        return f".{value}"
    return value


def _fsync_directory(dir_path: str):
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


def write_file_atomic(target_path: str, line_iter, orig_stat=None):
    """流式生成器写入同目录临时文件 + fsync + 权限/属主还原 + 原子替换 (B-07)。"""
    dir_name = os.path.dirname(target_path)
    tmp_path = None

    try:
        with tempfile.NamedTemporaryFile(
            "w",
            encoding="utf-8",
            dir=dir_name,
            prefix=".adblock_clean_",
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


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Adblock 整域规则提取、区域 TLD 裁剪与去重工具（生产加固版）"
    )
    parser.add_argument("input_file", help="输入 Adblock 规则文件路径")
    parser.add_argument("-o", "--output", help="输出到指定文件（默认原地原子覆写）")
    parser.add_argument(
        "-f",
        "--format",
        choices=("plain", "mihomo"),
        default="plain",
        help="输出格式：plain 为纯域名（默认），mihomo 为 Mihomo domain 格式（+. / . 前缀）",
    )
    parser.add_argument(
        "--wildcard-mode",
        choices=("auto", "exact", "all", "drop"),
        default="auto",
        help=(
            "通配符保留策略：auto（默认，plain 下丢弃全部通配符以防下游不兼容，"
            "mihomo 下仅保留语义精确的 *.->. 前导通配）；exact（仅前导 *.）；"
            "all（含中段通配）；drop（丢弃全部通配符）"
        ),
    )
    parser.add_argument(
        "--allow-unterminated",
        action="store_true",
        help="放行不带末尾 ^ 的 ||domain 规则（默认严格要求 ^，防止前缀规则被误判）",
    )
    parser.add_argument(
        "--keep-global-cctlds",
        action="store_true",
        help="豁免全球高频泛用 ccTLD（.co/.ly/.to/.us/.uk/.de/.fr/.nl/.ws）不被区域过滤剔除",
    )
    parser.add_argument(
        "--no-tld-filter",
        action="store_true",
        help="关闭国家/地区 TLD 裁剪，保留全部顶级域",
    )
    parser.add_argument(
        "--max-collapse",
        type=int,
        default=DEFAULT_MAX_COLLAPSE_COUNT,
        help=f"单域最大允许吞并子域数量熔断阈值（默认 {DEFAULT_MAX_COLLAPSE_COUNT}，设为 0 仅保留占比熔断）",
    )
    parser.add_argument("--dry-run", action="store_true", help="仅统计并预览，不修改任何文件")
    parser.add_argument("--follow-symlinks", action="store_true", help="跟随符号链接并原子更新目标文件")
    parser.add_argument(
        "--allow-empty",
        action="store_true",
        help="无有效结果时返回退出码 0（原地覆写仍保护原文件不清空；配合 -o 则原子写出空文件供 CI 衔接）",
    )
    parser.add_argument("--force", action="store_true", help="强制放行大面积吞并熔断、硬链接或只读限制")
    return parser


def main():
    args = build_arg_parser().parse_args()
    if args.max_collapse < 0:
        print("❌ 错误：--max-collapse 不能为负数。", file=sys.stderr)
        sys.exit(1)

    input_path = args.input_file
    is_inplace = args.output is None
    output_path = input_path if is_inplace else args.output

    # 解析有效通配符策略 (B-03 / B-06)
    if args.wildcard_mode == "auto":
        effective_wc_mode = "exact" if args.format == "mihomo" else "drop"
    else:
        effective_wc_mode = args.wildcard_mode

    if args.no_tld_filter:
        active_remove_tlds = frozenset()
    elif args.keep_global_cctlds:
        active_remove_tlds = REMOVE_TLD_SET - GLOBAL_POPULAR_CCTLDS
    else:
        active_remove_tlds = REMOVE_TLD_SET

    block_records = set()
    exception_records = set()
    badfilter_records = set()
    stats = Counter()

    # 1. 流式读取并严格解析（utf-8-sig 兼容 BOM）(B-01 / B-04)
    try:
        with open(input_path, "r", encoding="utf-8-sig") as f:
            for raw_line in iter_lines_bounded(f):
                status, rec = parse_adblock_line(
                    raw_line, allow_unterminated=args.allow_unterminated
                )
                stats[status] += 1
                if status == "rule":
                    rt, is_exc, is_bf, bm, val = rec
                    if is_bf:
                        badfilter_records.add((rt, is_exc, bm, val))
                    elif is_exc:
                        exception_records.add((rt, bm, val))
                    else:
                        block_records.add((rt, bm, val))
    except FileNotFoundError:
        print(f"❌ 错误：文件未找到: {input_path}", file=sys.stderr)
        sys.exit(1)
    except UnicodeDecodeError as e:
        print(f"❌ 错误：文件编码非有效 UTF-8，已中止以防数据损坏: {e}", file=sys.stderr)
        sys.exit(1)
    except (OSError, ValueError) as e:
        print(f"❌ 读取文件失败: {e}", file=sys.stderr)
        sys.exit(1)

    # 2. 执行 $badfilter 撤销与按 $important 优先级分层的 @@|| 抵消 (B-02)
    raw_std, raw_lwc, raw_mwc, cancel_stats = apply_badfilters_and_exceptions(
        block_records, exception_records, badfilter_records
    )
    del block_records, exception_records, badfilter_records  # 及时释放峰值内存 (B-07)

    # 3. O(1) 区域 TLD 裁剪
    std_after_tld = {d for d in raw_std if not has_removable_tld(d, active_remove_tlds)}
    lwc_after_tld = {d for d in raw_lwc if not has_removable_tld(d, active_remove_tlds)}
    mwc_after_tld = {w for w in raw_mwc if not has_removable_tld(w, active_remove_tlds)}
    tld_removed = (
        (len(raw_std) - len(std_after_tld))
        + (len(raw_lwc) - len(lwc_after_tld))
        + (len(raw_mwc) - len(mwc_after_tld))
    )
    del raw_std, raw_lwc, raw_mwc

    # 4. 在双向交叉去重前按 wildcard-mode 裁掉不保留的通配类，防止被丢弃的前导通配误删普通子域 (B-03 / B-06)
    dropped_lwc_by_mode = 0
    dropped_mwc_by_mode = 0
    if effective_wc_mode == "drop":
        dropped_lwc_by_mode = len(lwc_after_tld)
        dropped_mwc_by_mode = len(mwc_after_tld)
        lwc_after_tld.clear()
        mwc_after_tld.clear()
    elif effective_wc_mode == "exact":
        dropped_mwc_by_mode = len(mwc_after_tld)
        mwc_after_tld.clear()

    # 5. 同类父子域名深度去重 + 双条件吞并熔断 (B-05)
    std_list, std_anomalies = filter_subdomains(
        std_after_tld, check_mass_collapse=not args.force, max_collapse=args.max_collapse
    )
    lwc_list, lwc_anomalies = filter_subdomains(
        lwc_after_tld, check_mass_collapse=not args.force, max_collapse=args.max_collapse
    )
    del std_after_tld, lwc_after_tld

    all_anomalies = [("普通域", *a) for a in std_anomalies] + [
        ("前导通配", *a) for a in lwc_anomalies
    ]
    if all_anomalies:
        for label, root, cnt, ratio in all_anomalies:
            print(
                f"🚨 熔断中止：[{label}] '{root}' 单独吞并了 {cnt} 条下级规则"
                f"（占比 {ratio:.1%}），疑似误入公共后缀或超大规模根域！",
                file=sys.stderr,
            )
        print(
            "如确认符合预期，可调大 --max-collapse（0 为关闭绝对值检查）或传入 --force。",
            file=sys.stderr,
        )
        sys.exit(2)

    # 6. 双向交叉去重：普通父域 <-> 前导全子域通配 -> 中段通配 (B-03)
    final_std_set, final_lwc_set, final_mwc_set, (p_lwc, p_std_by_lwc, p_mwc) = bidirectional_dedup(
        set(std_list), set(lwc_list), mwc_after_tld
    )
    del std_list, lwc_list, mwc_after_tld

    # 检查是否存在被父域覆盖、纯拦截列表无法表达的子域例外
    unexpressed_exc = sum(
        1
        for e in cancel_stats["active_exc_std"]
        if (
            is_domain_covered_by_set(e, final_std_set, include_self=False)
            or is_domain_covered_by_set(e, final_lwc_set, include_self=False)
        )
    ) + sum(
        1
        for base in cancel_stats["active_exc_lwc"]
        if (
            is_domain_covered_by_set(base, final_std_set, include_self=True)
            or is_domain_covered_by_set(base, final_lwc_set, include_self=False)
        )
    )

    # --- 输出审计与告警摘要 ---
    skip_notes = [
        ("非整域/无^前缀/其他修饰符", stats["non_domain"]),
        ("公共后缀拦截", stats["public_suffix"]),
        ("格式非法/裸IP/畸形修饰符或通配", stats["invalid"]),
        ("IDNA不安全字符", stats["idna_unsafe"]),
    ]
    active_skips = [f"{k}: {v}" for k, v in skip_notes if v]
    if active_skips:
        print(f"⚠️ 已过滤条目 -> {', '.join(active_skips)}", file=sys.stderr)

    if cancel_stats["badfiltered_blocks"] or cancel_stats["badfiltered_excs"]:
        print(
            f"ℹ️ $badfilter 已撤销规则 -> 封锁: {cancel_stats['badfiltered_blocks']}, "
            f"放行: {cancel_stats['badfiltered_excs']}",
            file=sys.stderr,
        )
    if cancel_stats["canceled_by_exception"]:
        print(
            f"ℹ️ 同文件 @@|| 白名单已抵消封锁规则: {cancel_stats['canceled_by_exception']} 条",
            file=sys.stderr,
        )
    if dropped_lwc_by_mode or dropped_mwc_by_mode:
        print(
            f"ℹ️ 按通配策略 ({effective_wc_mode}) 已丢弃通配规则 -> "
            f"前导通配: {dropped_lwc_by_mode}, 中段通配: {dropped_mwc_by_mode}",
            file=sys.stderr,
        )
    if args.format == "mihomo" and final_mwc_set:
        print(
            f"⚠️ 注意：已按 --wildcard-mode all 保留 {len(final_mwc_set)} 条中段通配符；"
            "Mihomo 中 '*' 仅匹配单级标签，范围窄于 Adblock 跨级匹配。",
            file=sys.stderr,
        )
    if unexpressed_exc:
        print(
            f"⚠️ 提醒：有 {unexpressed_exc} 条子域放行规则（@@||）的上级父域仍在最终封锁列表中，"
            "纯拦截列表无法表达子域例外，建议在下游单独配置高优先级白名单。",
            file=sys.stderr,
        )

    total_final = len(final_std_set) + len(final_lwc_set) + len(final_mwc_set)

    # 7. 空结果安全分支（区分原地覆写与显式 -o CI 输出）(B-07)
    if total_final == 0:
        if is_inplace:
            print("⚠️ 未提取到任何有效规则，原文件保持不变（已防误清空）。", file=sys.stderr)
            sys.exit(0 if args.allow_empty else 1)
        if not args.allow_empty:
            print("⚠️ 未提取到任何有效规则，未生成输出文件。", file=sys.stderr)
            sys.exit(1)
        if args.dry_run:
            print("🧪 Dry-run 模式完成，结果为空，未写入文件。")
            return
        try:
            target_path, orig_stat = resolve_write_target(
                output_path, follow_symlinks=args.follow_symlinks, force=args.force
            )
            write_file_atomic(target_path, (), orig_stat=orig_stat)
            print(f"💾 已按 --allow-empty 写出空文件: {target_path}")
            return
        except OSError as e:
            print(f"❌ 写入空文件失败: {e}", file=sys.stderr)
            sys.exit(1)

    # 8. 合并并原地排序，使用生成器流式写入降低内存峰值 (B-07)
    type_order = {"standard": 0, "leading_wc": 1, "mid_wc": 2}
    combined = (
        [("standard", d) for d in final_std_set]
        + [("leading_wc", d) for d in final_lwc_set]
        + [("mid_wc", w) for w in final_mwc_set]
    )
    del final_std_set, final_lwc_set, final_mwc_set

    combined.sort(key=lambda item: (get_sort_key(item[1]), type_order[item[0]]))

    print(
        f"✅ 提取与精简完成 -> 区域TLD剔除: {tld_removed}, "
        f"双向交叉剔除(前导通配/普通子域/中段通配): {p_lwc}/{p_std_by_lwc}/{p_mwc}, "
        f"最终规则数: {len(combined)}（格式: {args.format}, 通配策略: {effective_wc_mode}）"
    )

    if args.dry_run:
        print("🧪 Dry-run 模式完成，未写入任何文件。")
        return

    try:
        target_path, orig_stat = resolve_write_target(
            output_path, follow_symlinks=args.follow_symlinks, force=args.force
        )
        write_file_atomic(
            target_path,
            (format_rule(rt, val, args.format) for rt, val in combined),
            orig_stat=orig_stat,
        )
        print(f"💾 已安全写入: {target_path}")
    except OSError as e:
        print(f"❌ 写入文件失败: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
