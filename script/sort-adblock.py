#!/usr/bin/env python3
"""Adblock 整域规则提取、区域 TLD 裁剪与去重工具（基于 domain_utils）。"""
import argparse
import re
import sys
from collections import Counter

from domain_utils import (
    DEFAULT_MAX_COLLAPSE_COUNT,
    MAX_DOMAIN_LENGTH,
    SUBDOMAIN_LABEL_RE,
    filter_subdomains,
    format_rule,
    get_sort_key,
    is_domain_covered_by_set,
    is_public_suffix,
    iter_lines_bounded,
    normalize_idn_labels,
    resolve_write_target,
    validate_domain_labels,
    validate_punycode_label,
    write_file_atomic,
)

# 仅放行等价于整域封锁/放行的基础修饰符（badfilter 单独解析执行撤销）
ALLOWED_BASE_MODIFIERS = frozenset({"important", "all"})

# 严格行首至行尾锚定，且域名段排除分隔符 ^ | # !
ADBLOCK_STRICT_RE = re.compile(
    r"^(@@)?\|\|([^\s/$:?@=^|#!]+)\^(?:\$([^\s]+))?$"
)
ADBLOCK_LENIENT_RE = re.compile(
    r"^(@@)?\|\|([^\s/$:?@=^|#!]+)\^?(?:\$([^\s]+))?$"
)

# 仅用于 @@|| 白名单的段内通配标签正则（禁止首尾连字符，至少含一个字母或数字，单段上限 63 字符）
PARTIAL_WILDCARD_LABEL_RE = re.compile(
    r"^(?=.*[a-z0-9])[a-z0-9_*](?:[a-z0-9_*-]{0,61}[a-z0-9_*])?$"
)

# 全球高频泛用 ccTLD（可通过 --keep-global-cctlds 豁免）
GLOBAL_POPULAR_CCTLDS = frozenset({
    "co", "ly", "to", "us", "uk", "de", "fr", "nl", "ws",
})

# 默认过滤的国家/地区顶级域集合（无前导点，O(1) 哈希查找）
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


def classify_wildcard_domain(domain: str):
    """校验并分类通配符域名：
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


def classify_exception_partial_wildcard(domain: str):
    """仅用于 @@|| 白名单的段内通配校验（如 tnc*.zijieapi.com / mssdk*.zijieapi.com）。

    安全约束：
      - 必须至少包含一个段内局部通配标签（如 tnc*），且禁止 '**' 与相邻 '*.*'；
      - 最后一个含 '*' 标签之后必须保留至少两级合法、非公共后缀的固定域名；
      - 黑名单路径严禁调用，确保输出给 Mihomo 的规则集永不含局部通配。
    """
    if len(domain) > MAX_DOMAIN_LENGTH:
        return None
    labels = domain.split(".")
    if len(labels) < 3:
        return None

    star_indices = []
    has_partial_label = False
    for i, label in enumerate(labels):
        if "*" in label:
            if label == "*":
                if i > 0 and labels[i - 1] == "*":
                    return None
            else:
                if "**" in label or not PARTIAL_WILDCARD_LABEL_RE.match(label):
                    return None
                has_partial_label = True
            star_indices.append(i)

    if not star_indices or not has_partial_label:
        return None

    last_star_idx = star_indices[-1]
    suffix_labels = labels[last_star_idx + 1:]
    if len(suffix_labels) < 2 or not validate_domain_labels(suffix_labels):
        return None
    if is_public_suffix(".".join(suffix_labels)):
        return None

    for label in labels[:last_star_idx]:
        if "*" in label:
            continue
        if not SUBDOMAIN_LABEL_RE.match(label) or not validate_punycode_label(label):
            return None

    return domain


def parse_adblock_line(raw_line: str, allow_unterminated: bool = False):
    """纯函数解析单行 Adblock 规则。

    当返回 ("rule", record) 时，record 为:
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
        if wc_kind is not None:
            return "rule", (wc_kind, is_exception, is_badfilter, base_mods, value)
        if is_exception:
            pwc_value = classify_exception_partial_wildcard(domain)
            if pwc_value is not None:
                return "rule", ("partial_wc", is_exception, is_badfilter, base_mods, pwc_value)
        return "invalid", None

    if not validate_domain_labels(domain.split(".")):
        return "invalid", None

    if is_public_suffix(domain):
        return "public_suffix", None

    return "rule", ("standard", is_exception, is_badfilter, base_mods, domain)


def build_mid_wildcard_index(patterns) -> dict:
    """按末尾两级固定后缀构建中段通配符的线性标签匹配索引，彻底消除 ReDoS 与 O(N*W) 扫描 (F-02)。"""
    index = {}
    for pat in patterns:
        p_labels = pat.split(".")
        last_star = max(i for i, lbl in enumerate(p_labels) if lbl == "*")
        suffix = tuple(p_labels[last_star + 1:])
        prefix_labels = p_labels[:last_star]

        segments = []
        cur = []
        for lbl in prefix_labels:
            if lbl == "*":
                if cur:
                    segments.append(tuple(cur))
                    cur = []
            else:
                cur.append(lbl)
        if cur:
            segments.append(tuple(cur))

        leading_star = p_labels[0] == "*"
        key = (p_labels[-2], p_labels[-1])
        index.setdefault(key, []).append((suffix, leading_star, tuple(segments)))
    return index


def match_mid_wildcard_index(
    domain: str, index: dict, match_leading_wc_base: bool = False
) -> bool:
    """严格 O(L) 贪心左向右标签匹配（零正则回溯，与 Adblock || + 跨级 * 语义完全等价）(F-02)。"""
    if not index:
        return False
    d_labels = domain.split(".")
    if len(d_labels) < 3:
        return False
    candidates = index.get((d_labels[-2], d_labels[-1]))
    if not candidates:
        return False

    d_tuple = tuple(d_labels)
    d_len = len(d_tuple)

    for suffix, leading_star, segments in candidates:
        suf_len = len(suffix)
        if d_len <= suf_len or d_tuple[d_len - suf_len:] != suffix:
            continue

        prefix_end = d_len - suf_len
        pos = 0 if (not leading_star or match_leading_wc_base) else 1

        if not segments:
            if prefix_end >= 1:
                return True
            continue

        matched = True
        for seg in segments:
            seg_len = len(seg)
            limit = prefix_end - seg_len - 1
            if pos > limit:
                matched = False
                break
            found = -1
            for i in range(pos, limit + 1):
                if d_tuple[i:i + seg_len] == seg:
                    found = i
                    break
            if found == -1:
                matched = False
                break
            pos = found + seg_len + 1

        if matched:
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


def _match_compiled_label(label: str, matcher) -> bool:
    """单标签内 O(len(label)) 线性无回溯通配匹配（零正则、防 ReDoS）。"""
    if isinstance(matcher, str):
        return label == matcher
    prefix = matcher[0]
    suffix = matcher[-1]
    if prefix and not label.startswith(prefix):
        return False
    pos = len(prefix)
    end = len(label)
    if suffix:
        if end - pos < len(suffix) or not label.endswith(suffix):
            return False
        end -= len(suffix)
    for mid in matcher[1:-1]:
        if not mid:
            continue
        idx = label.find(mid, pos, end)
        if idx == -1:
            return False
        pos = idx + len(mid)
    return True


def _match_compiled_chunk(d_tuple, start: int, chunk) -> bool:
    for offset, matcher in enumerate(chunk):
        if not _match_compiled_label(d_tuple[start + offset], matcher):
            return False
    return True


def build_partial_wildcard_index(patterns) -> dict:
    """按末尾两级固定后缀构建白名单段内通配的线性标签匹配索引。"""
    index = {}
    for pat in patterns:
        p_labels = pat.split(".")
        leading_star = p_labels[0] == "*"

        chunks = []
        cur = []
        for lbl in p_labels:
            if lbl == "*":
                if cur:
                    chunks.append(tuple(cur))
                    cur = []
            else:
                cur.append(tuple(lbl.split("*")) if "*" in lbl else lbl)
        if cur:
            chunks.append(tuple(cur))

        if not chunks:
            continue

        last_chunk = chunks[-1]
        prev_chunks = tuple(chunks[:-1])
        key = (p_labels[-2], p_labels[-1])
        index.setdefault(key, []).append((last_chunk, leading_star, prev_chunks))
    return index


def match_partial_wildcard_index(
    domain: str, index: dict, match_leading_wc_base: bool = False
) -> bool:
    """严格线性时间匹配白名单段内通配规则（支持 || 子域锚定与单段内 *，零正则回溯）。"""
    if not index:
        return False
    d_labels = domain.split(".")
    if len(d_labels) < 3:
        return False
    candidates = index.get((d_labels[-2], d_labels[-1]))
    if not candidates:
        return False

    d_tuple = tuple(d_labels)
    d_len = len(d_tuple)

    for last_chunk, leading_star, prev_chunks in candidates:
        last_len = len(last_chunk)
        if d_len < last_len:
            continue
        if not _match_compiled_chunk(d_tuple, d_len - last_len, last_chunk):
            continue

        prefix_end = d_len - last_len
        if not prev_chunks:
            if not leading_star or match_leading_wc_base or prefix_end >= 1:
                return True
            continue

        pos = 0 if (not leading_star or match_leading_wc_base) else 1
        matched = True
        for seg in prev_chunks:
            seg_len = len(seg)
            limit = prefix_end - seg_len - 1
            if pos > limit:
                matched = False
                break
            found = -1
            for i in range(pos, limit + 1):
                if _match_compiled_chunk(d_tuple, i, seg):
                    found = i
                    break
            if found == -1:
                matched = False
                break
            pos = found + seg_len + 1

        if matched:
            return True
    return False


def _partial_wc_fixed_suffix(pattern: str) -> str:
    labels = pattern.split(".")
    last_star = max(i for i, lbl in enumerate(labels) if "*" in lbl)
    return ".".join(labels[last_star + 1:])


def apply_badfilters_and_exceptions(block_records: set, exception_records: set, badfilter_records: set):
    """按 Adblock 优先级执行 $badfilter 撤销与 @@|| 白名单抵消 (B-02 / F-02 / F-05)。"""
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
        elif rt == "mid_wc":
            (imp_b_mwc if is_imp else norm_b_mwc).add(val)

    norm_b_std -= imp_b_std
    norm_b_lwc -= imp_b_lwc
    norm_b_mwc -= imp_b_mwc

    all_e_std, all_e_lwc, all_e_mwc, all_e_pwc = set(), set(), set(), set()
    imp_e_std, imp_e_lwc, imp_e_mwc, imp_e_pwc = set(), set(), set(), set()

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
        elif rt == "mid_wc":
            all_e_mwc.add(val)
            if is_imp:
                imp_e_mwc.add(val)
        elif rt == "partial_wc":
            all_e_pwc.add(val)
            if is_imp:
                imp_e_pwc.add(val)

    all_e_mwc_idx = build_mid_wildcard_index(all_e_mwc)
    imp_e_mwc_idx = build_mid_wildcard_index(imp_e_mwc)
    all_e_pwc_idx = build_partial_wildcard_index(all_e_pwc)
    imp_e_pwc_idx = build_partial_wildcard_index(imp_e_pwc)

    def _filter_group(b_std, b_lwc, b_mwc, e_std, e_lwc, e_mwc, e_mwc_idx, e_pwc_idx):
        canceled = 0
        kept_std = set()
        for d in b_std:
            if (
                is_domain_covered_by_set(d, e_std, include_self=True)
                or is_domain_covered_by_set(d, e_lwc, include_self=False)
                or match_mid_wildcard_index(d, e_mwc_idx)
                or match_partial_wildcard_index(d, e_pwc_idx)
            ):
                canceled += 1
            else:
                kept_std.add(d)

        kept_lwc = set()
        for base in b_lwc:
            if (
                is_domain_covered_by_set(base, e_std, include_self=True)
                or is_domain_covered_by_set(base, e_lwc, include_self=True)
                or match_mid_wildcard_index(base, e_mwc_idx, match_leading_wc_base=True)
                or match_partial_wildcard_index(base, e_pwc_idx, match_leading_wc_base=True)
            ):
                canceled += 1
            else:
                kept_lwc.add(base)

        kept_mwc = set()
        for w in b_mwc:
            if (
                w in e_mwc
                or is_mid_wildcard_covered_by_sets(w, e_std, e_lwc)
                or match_mid_wildcard_index(w, e_mwc_idx)
                or match_partial_wildcard_index(w, e_pwc_idx)
            ):
                canceled += 1
            else:
                kept_mwc.add(w)

        return kept_std, kept_lwc, kept_mwc, canceled

    n_std, n_lwc, n_mwc, c_norm = _filter_group(
        norm_b_std, norm_b_lwc, norm_b_mwc,
        all_e_std, all_e_lwc, all_e_mwc, all_e_mwc_idx, all_e_pwc_idx,
    )
    i_std, i_lwc, i_mwc, c_imp = _filter_group(
        imp_b_std, imp_b_lwc, imp_b_mwc,
        imp_e_std, imp_e_lwc, imp_e_mwc, imp_e_mwc_idx, imp_e_pwc_idx,
    )

    return (
        n_std | i_std,
        n_lwc | i_lwc,
        n_mwc | i_mwc,
        {
            "badfiltered_blocks": badfiltered_blocks,
            "badfiltered_excs": badfiltered_excs,
            "canceled_by_exception": c_norm + c_imp,
            "imp_block_std": i_std,
            "imp_block_lwc": i_lwc,
            "norm_exc_std": all_e_std - imp_e_std,
            "norm_exc_lwc": all_e_lwc - imp_e_lwc,
            "norm_exc_mwc": all_e_mwc - imp_e_mwc,
            "norm_exc_pwc": all_e_pwc - imp_e_pwc,
            "imp_exc_std": imp_e_std,
            "imp_exc_lwc": imp_e_lwc,
            "imp_exc_mwc": imp_e_mwc,
            "imp_exc_pwc": imp_e_pwc,
        },
    )


def count_unexpressed_exceptions(final_std_set: set, final_lwc_set: set, cancel_stats: dict) -> int:
    """精确统计无法在纯拦截列表中表达的子域例外，排除被 $important 封锁合法压制的普通例外 (F-05)。"""
    norm_final_std = final_std_set - cancel_stats["imp_block_std"]
    norm_final_lwc = final_lwc_set - cancel_stats["imp_block_lwc"]

    count = 0
    # 普通白名单仅对非 $important 存活父域告警
    for e in cancel_stats["norm_exc_std"]:
        if (
            is_domain_covered_by_set(e, norm_final_std, include_self=False)
            or is_domain_covered_by_set(e, norm_final_lwc, include_self=False)
        ):
            count += 1
    for base in cancel_stats["norm_exc_lwc"]:
        if (
            is_domain_covered_by_set(base, norm_final_std, include_self=True)
            or is_domain_covered_by_set(base, norm_final_lwc, include_self=False)
        ):
            count += 1
    for w in cancel_stats.get("norm_exc_mwc", ()):
        if is_mid_wildcard_covered_by_sets(w, norm_final_std, norm_final_lwc):
            count += 1
    for pat in cancel_stats.get("norm_exc_pwc", ()):
        suf = _partial_wc_fixed_suffix(pat)
        if (
            is_domain_covered_by_set(suf, norm_final_std, include_self=True)
            or is_domain_covered_by_set(suf, norm_final_lwc, include_self=True)
        ):
            count += 1

    # $important 白名单对所有存活父域（含 $important 封锁）告警
    for e in cancel_stats["imp_exc_std"]:
        if (
            is_domain_covered_by_set(e, final_std_set, include_self=False)
            or is_domain_covered_by_set(e, final_lwc_set, include_self=False)
        ):
            count += 1
    for base in cancel_stats["imp_exc_lwc"]:
        if (
            is_domain_covered_by_set(base, final_std_set, include_self=True)
            or is_domain_covered_by_set(base, final_lwc_set, include_self=False)
        ):
            count += 1
    for w in cancel_stats.get("imp_exc_mwc", ()):
        if is_mid_wildcard_covered_by_sets(w, final_std_set, final_lwc_set):
            count += 1
    for pat in cancel_stats.get("imp_exc_pwc", ()):
        suf = _partial_wc_fixed_suffix(pat)
        if (
            is_domain_covered_by_set(suf, final_std_set, include_self=True)
            or is_domain_covered_by_set(suf, final_lwc_set, include_self=True)
        ):
            count += 1

    return count


def has_removable_tld(domain: str, active_remove_tlds) -> bool:
    """O(1) 哈希查找判断顶级后缀是否在剔除集合中。"""
    if not active_remove_tlds:
        return False
    return domain.rsplit(".", 1)[-1] in active_remove_tlds


def bidirectional_dedup(std_set: set, lwc_bases: set, mwc_set: set):
    """普通域、前导全子域通配与中段通配的双向交叉去重。"""
    kept_lwc = {
        base for base in lwc_bases
        if not is_domain_covered_by_set(base, std_set, include_self=True)
    }
    pruned_lwc = len(lwc_bases) - len(kept_lwc)

    kept_std = {
        d for d in std_set
        if not is_domain_covered_by_set(d, kept_lwc, include_self=False)
    }
    pruned_std_by_lwc = len(std_set) - len(kept_std)

    kept_mwc = {
        w for w in mwc_set
        if not is_mid_wildcard_covered_by_sets(w, kept_std, kept_lwc)
    }
    pruned_mwc = len(mwc_set) - len(kept_mwc)

    return kept_std, kept_lwc, kept_mwc, (pruned_lwc, pruned_std_by_lwc, pruned_mwc)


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
            "通配符保留策略：auto（默认，plain 下丢弃全部通配符，"
            "mihomo 下仅保留语义精确的 *.->. 前导通配）；exact（仅前导 *.）；"
            "all（含中段通配）；drop（丢弃全部通配符）"
        ),
    )
    parser.add_argument(
        "--allow-unterminated",
        action="store_true",
        help="放行不带末尾 ^ 的 ||domain 规则（默认严格要求 ^）",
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
        help=f"单域最大允许吞并子域数量熔断阈值（默认 {DEFAULT_MAX_COLLAPSE_COUNT}，0 为仅保留占比熔断）",
    )
    parser.add_argument("--dry-run", action="store_true", help="仅统计并预览，不修改任何文件")
    parser.add_argument("--follow-symlinks", action="store_true", help="跟随符号链接并原子更新目标文件")
    parser.add_argument(
        "--allow-empty",
        action="store_true",
        help="无有效结果时返回退出码 0（原地覆写仍保护原文件不清空；配合 -o 则写出空文件）",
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

    raw_std, raw_lwc, raw_mwc, cancel_stats = apply_badfilters_and_exceptions(
        block_records, exception_records, badfilter_records
    )
    del block_records, exception_records, badfilter_records

    std_after_tld = {d for d in raw_std if not has_removable_tld(d, active_remove_tlds)}
    lwc_after_tld = {d for d in raw_lwc if not has_removable_tld(d, active_remove_tlds)}
    mwc_after_tld = {w for w in raw_mwc if not has_removable_tld(w, active_remove_tlds)}
    tld_removed = (
        (len(raw_std) - len(std_after_tld))
        + (len(raw_lwc) - len(lwc_after_tld))
        + (len(raw_mwc) - len(mwc_after_tld))
    )
    del raw_std, raw_lwc, raw_mwc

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

    final_std_set, final_lwc_set, final_mwc_set, (p_lwc, p_std_by_lwc, p_mwc) = bidirectional_dedup(
        set(std_list), set(lwc_list), mwc_after_tld
    )
    del std_list, lwc_list, mwc_after_tld

    unexpressed_exc = count_unexpressed_exceptions(final_std_set, final_lwc_set, cancel_stats)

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
            write_file_atomic(target_path, (), orig_stat=orig_stat, tmp_prefix=".adblock_clean_")
            print(f"💾 已按 --allow-empty 写出空文件: {target_path}")
            return
        except OSError as e:
            print(f"❌ 写入空文件失败: {e}", file=sys.stderr)
            sys.exit(1)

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
            tmp_prefix=".adblock_clean_",
        )
        print(f"💾 已安全写入: {target_path}")
    except OSError as e:
        print(f"❌ 写入文件失败: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
