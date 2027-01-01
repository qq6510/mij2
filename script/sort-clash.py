#!/usr/bin/env python3
"""Mihomo / Clash 纯域名规则清洗、父子去重与格式化工具（基于 domain_utils）。"""
import argparse
import sys
from collections import Counter

from domain_utils import (
    DEFAULT_MAX_COLLAPSE_COUNT,
    IDEOGRAPHIC_DOTS,
    MAX_DOMAIN_LENGTH,
    SUBDOMAIN_LABEL_RE,
    TLD_LABEL_RE,
    filter_subdomains,
    format_rule,
    is_domain_covered_by_set,
    is_public_suffix,
    iter_lines_bounded,
    normalize_idn_labels,
    resolve_write_target,
    validate_ascii_domain,
    validate_punycode_label,
    write_file_atomic,
)


def classify_clash_wildcard(domain: str, allow_special_tlds: bool = False):
    """校验并分类 Mihomo/Clash 全段通配符域名（F-01 收口）。

    返回:
      - ("leading_wc", base_domain) : 纯前导单级通配（*.example.com -> Mihomo .example.com）
      - ("domain_wc", domain)       : 合法全段中段/尾段通配（如 ntp.*.com / stun.*.* / dc._msdcs.*.*）
      - (None, None)                : 非法或过宽通配（如 rrn-sw-* / www.* / a.*.* / *.a.* / *.*.com / *.com.cn）
    """
    if not domain or len(domain) > MAX_DOMAIN_LENGTH or ".." in domain:
        return None, None

    labels = domain.split(".")
    if len(labels) < 2:
        return None, None

    star_indices = []
    for i, label in enumerate(labels):
        if "*" in label:
            # Mihomo 要求通配符 '*' 必须独占整段，严禁 rrn-sw-* / ** 等局部通配
            if label != "*":
                return None, None
            star_indices.append(i)

    if not star_indices or len(star_indices) == len(labels):
        return None, None

    # 情形 1：纯前导单级通配（*.example.com）
    if star_indices == [0]:
        base = ".".join(labels[1:])
        if not validate_ascii_domain(base, allow_special_tlds=allow_special_tlds) or is_public_suffix(base):
            return None, None
        return "leading_wc", base

    # 拒绝前导连续 *.*（如 *.*.example.com）以及首尾同时通配（如 *.a.* / *.*.a.*）
    if labels[0] == "*" and (labels[1] == "*" or labels[-1] == "*"):
        return None, None

    # 尾段通配安全约束：禁止 www.* / api.* / a.* / a.*.* 等过宽规则；
    # 允许 stun.*.* / dc._msdcs.*.* 等至少 3 段且有长度 >=2 锚点标签的规则
    if labels[-1] == "*":
        if len(labels) < 3 or labels[0] == "*":
            return None, None
        if not any(lbl != "*" and len(lbl) >= 2 for lbl in labels):
            return None, None

    # 校验全部非 '*' 标签
    for i, label in enumerate(labels):
        if label == "*":
            continue
        if i == len(labels) - 1:
            if not TLD_LABEL_RE.match(label) or not validate_punycode_label(label):
                return None, None
        else:
            if not SUBDOMAIN_LABEL_RE.match(label) or not validate_punycode_label(label):
                return None, None

    # 若最右侧 '*' 之前无任何非 '*' 锚点，则右侧固定后缀必须为合法非公共后缀域名
    last_star_idx = star_indices[-1]
    has_prefix_anchor = any(lbl != "*" for lbl in labels[:last_star_idx])
    if not has_prefix_anchor:
        suffix_labels = labels[last_star_idx + 1:]
        if len(suffix_labels) < 2:
            return None, None
        suffix_domain = ".".join(suffix_labels)
        if not validate_ascii_domain(suffix_domain) or is_public_suffix(suffix_domain):
            return None, None

    return "domain_wc", domain


def is_domain_wc_covered_by_sets(domain_wc: str, std_set: set, lwc_bases: set) -> bool:
    """检查非尾通配的 domain_wc（含单标签特殊 TLD 如 time.*.google）是否已被父域覆盖（F-03）。"""
    if not std_set and not lwc_bases:
        return False
    labels = domain_wc.split(".")
    last_star = max(i for i, lbl in enumerate(labels) if lbl == "*")
    suffix_labels = labels[last_star + 1:]
    if not suffix_labels:
        return False
    suffix_domain = ".".join(suffix_labels)
    return (
        is_domain_covered_by_set(suffix_domain, std_set, include_self=True)
        or is_domain_covered_by_set(suffix_domain, lwc_bases, include_self=True)
    )


def extract_domain(raw_line: str, wildcard_mode: str = "drop", allow_special_tlds: bool = False):
    """纯函数解析单行 Mihomo/Clash 域名规则，保持 .domain 与 *.domain 语义一致（F-03）。

    返回: (normalized_value_or_None, status_tag)
      status_tag:
        - "ok"               : 普通整域（+.domain，匹配自身及全部子域）
        - "leading_wc"       : 仅子域通配（.domain 或 *.domain，返回不含前缀的 base_domain）
        - "domain_wc"        : 中段/尾段全段通配（仅 wildcard_mode="all" 时保留）
        - "ignored"          : 空行、注释、payload: 头等预期忽略行
        - "wildcard_skipped" : 按通配策略跳过或非法的通配符规则
        - "public_suffix"    : 命中两级公共后缀黑名单被拦截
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

    # 剥离 YAML 列表符号与成对引号
    domain = line
    if len(domain) >= 2 and domain[0] == "-" and domain[1].isspace():
        domain = domain[1:].lstrip()

    if len(domain) >= 2 and domain[0] == domain[-1] and domain[0] in ("'", '"'):
        domain = domain[1:-1].strip()

    if not domain.isascii():
        domain = domain.translate(IDEOGRAPHIC_DOTS)

    # 区分 '+.'（含根域）与 '.'（仅子域，与 '*.' 语义等价）(F-03)
    is_dot_leading = False
    if domain.startswith("+."):
        domain = domain[2:]
    elif domain.startswith("."):
        is_dot_leading = True
        domain = domain[1:]

    if domain.endswith("."):
        domain = domain[:-1]

    domain = domain.lower()
    if not domain:
        return None, "invalid"

    if not domain.isascii():
        domain, err = normalize_idn_labels(domain)
        if err:
            return None, err

    # 若以 '.' 开头，将其等价归一化为 '*.' 走统一通配符校验与策略分支
    if is_dot_leading:
        domain = f"*.{domain}"

    if "*" in domain:
        wc_kind, value = classify_clash_wildcard(domain, allow_special_tlds=allow_special_tlds)
        if wc_kind is None:
            return None, "wildcard_skipped"
        if wc_kind == "leading_wc":
            if wildcard_mode in ("leading", "all"):
                return value, "leading_wc"
            return None, "wildcard_skipped"
        if wildcard_mode == "all":
            return value, "domain_wc"
        return None, "wildcard_skipped"

    if not validate_ascii_domain(domain, allow_special_tlds=allow_special_tlds):
        return None, "invalid"

    if is_public_suffix(domain):
        return None, "public_suffix"

    return domain, "ok"


def process_file_sync(file_path: str, wildcard_mode: str = "drop", allow_special_tlds: bool = False):
    """流式读取并解析文件，返回 (standard_domains, leading_wc_bases, domain_wc_set, stats)。"""
    standard_domains = set()
    leading_wc_bases = set()
    domain_wc_set = set()
    stats = Counter()

    with open(file_path, "r", encoding="utf-8-sig") as f:
        for raw_line in iter_lines_bounded(f):
            value, status = extract_domain(
                raw_line,
                wildcard_mode=wildcard_mode,
                allow_special_tlds=allow_special_tlds,
            )
            stats[status] += 1
            if status == "ok":
                standard_domains.add(value)
            elif status == "leading_wc":
                leading_wc_bases.add(value)
            elif status == "domain_wc":
                domain_wc_set.add(value)

    return standard_domains, leading_wc_bases, domain_wc_set, stats


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="纯域名规则清洗与父子域名去重工具（零外部依赖加固版）"
    )
    parser.add_argument("input_file", help="输入规则文件路径")
    parser.add_argument("-o", "--output", help="写入到指定新文件（默认原地原子覆写）")
    parser.add_argument(
        "-f",
        "--format",
        choices=("plain", "mihomo"),
        default="plain",
        help="输出格式：plain 为纯域名（默认），mihomo 为 Mihomo domain 格式（+. / . 前缀）",
    )
    parser.add_argument(
        "--wildcard-mode",
        choices=("auto", "drop", "leading", "all"),
        default="auto",
        help=(
            "通配符保留策略：auto（默认，plain 下 drop，mihomo 下 leading 保留 .domain）；"
            "drop（丢弃全部通配）；leading（仅保留 .domain / *.domain）；"
            "all（保留合法全段通配，适配 fake-ip-filter 如 ntp.*.com / stun.*.*）"
        ),
    )
    parser.add_argument(
        "--keep-wildcards",
        action="store_true",
        help="兼容旧版别名：等价于 --wildcard-mode leading（F-05）",
    )
    parser.add_argument(
        "--allow-special-tlds",
        action="store_true",
        help="放行安全白名单内的品牌/内网单标签域（如 google/goog/gle/lan/local/internal）",
    )
    parser.add_argument(
        "--max-collapse",
        type=int,
        default=DEFAULT_MAX_COLLAPSE_COUNT,
        help=f"单域最大允许吞并子域数量熔断阈值（默认 {DEFAULT_MAX_COLLAPSE_COUNT}，0 为仅保留占比熔断）",
    )
    parser.add_argument("--dry-run", action="store_true", help="仅分析并输出统计，不修改任何文件")
    parser.add_argument("--follow-symlinks", action="store_true", help="跟随符号链接并原子更新真实目标文件")
    parser.add_argument(
        "--allow-empty",
        action="store_true",
        help="无有效结果时返回退出码 0（原地覆写仍保护原文件不清空；配合 -o 则写出空文件）",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="强制放行大面积吞并熔断、硬链接断开或只读文件覆盖限制",
    )
    return parser


def resolve_wildcard_mode(wildcard_mode: str, keep_wildcards: bool, out_format: str) -> str:
    """解析有效通配符策略，兼容旧参数 --keep-wildcards。"""
    if keep_wildcards:
        if wildcard_mode == "drop":
            raise ValueError("--keep-wildcards 与 --wildcard-mode drop 冲突，请勿同时指定。")
        if wildcard_mode == "auto":
            return "leading"
        return wildcard_mode
    if wildcard_mode == "auto":
        return "leading" if out_format == "mihomo" else "drop"
    return wildcard_mode


def main():
    args = build_arg_parser().parse_args()
    if args.max_collapse < 0:
        print("❌ 错误：--max-collapse 不能为负数。", file=sys.stderr)
        sys.exit(1)

    try:
        effective_wc_mode = resolve_wildcard_mode(
            args.wildcard_mode, args.keep_wildcards, args.format
        )
    except ValueError as e:
        print(f"❌ 错误：{e}", file=sys.stderr)
        sys.exit(1)

    input_path = args.input_file
    is_inplace = args.output is None
    output_path = input_path if is_inplace else args.output

    print(f"🔍 正在处理文件: {input_path}")

    try:
        std_domains, lwc_bases, domain_wcs, stats = process_file_sync(
            input_path,
            wildcard_mode=effective_wc_mode,
            allow_special_tlds=args.allow_special_tlds,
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

    skip_summary = [
        ("公共后缀拦截", stats["public_suffix"]),
        ("通配符跳过", stats["wildcard_skipped"]),
        ("IDNA不安全字符", stats["idna_unsafe"]),
        ("非纯域名/格式非法", stats["invalid"]),
    ]
    non_zero_skips = [f"{label}: {cnt}" for label, cnt in skip_summary if cnt]
    if non_zero_skips:
        print(f"⚠️ 已过滤规则明细 -> {', '.join(non_zero_skips)}", file=sys.stderr)

    if not std_domains and not lwc_bases and not domain_wcs:
        if is_inplace:
            print("⚠️ 未提取到任何有效域名，原文件保持不变（已防误清空）。", file=sys.stderr)
            sys.exit(0 if args.allow_empty else 1)
        if not args.allow_empty:
            print("⚠️ 未提取到任何有效域名，未生成输出文件。", file=sys.stderr)
            sys.exit(1)
        if args.dry_run:
            print("🧪 Dry-run 模式完成，结果为空，未写入文件。")
            return
        try:
            target_path, orig_stat = resolve_write_target(
                output_path, follow_symlinks=args.follow_symlinks, force=args.force
            )
            write_file_atomic(target_path, (), orig_stat=orig_stat, tmp_prefix=".clash_clean_")
            print(f"💾 已按 --allow-empty 写出空文件: {target_path}")
            return
        except OSError as e:
            print(f"❌ 写入空文件失败: {e}", file=sys.stderr)
            sys.exit(1)

    print(
        f"✅ 初步提取完成 -> 纯域名: {len(std_domains)}"
        + (f", 前导通配: {len(lwc_bases)}" if lwc_bases else "")
        + (f", 全段通配: {len(domain_wcs)}" if domain_wcs else "")
    )

    std_list, std_anomalies = filter_subdomains(
        std_domains, check_mass_collapse=not args.force, max_collapse=args.max_collapse
    )
    lwc_list, lwc_anomalies = filter_subdomains(
        lwc_bases, check_mass_collapse=not args.force, max_collapse=args.max_collapse
    )
    del std_domains, lwc_bases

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
            "如确认该结果符合预期，可调大 --max-collapse（0 为关闭绝对值检查）或传入 --force。",
            file=sys.stderr,
        )
        sys.exit(2)

    # 双向交叉去重：普通父域 <-> 前导通配 -> 全段通配
    std_set = set(std_list)
    final_lwc = {
        base for base in lwc_list if not is_domain_covered_by_set(base, std_set, include_self=True)
    }
    final_std = {
        d for d in std_set if not is_domain_covered_by_set(d, final_lwc, include_self=False)
    }
    final_dwc = {
        w for w in domain_wcs if not is_domain_wc_covered_by_sets(w, final_std, final_lwc)
    }
    del std_list, lwc_list, std_set, domain_wcs

    # 按字典序统一输出，保证 Git Diff 稳定
    combined = (
        [("standard", d) for d in final_std]
        + [("domain_wc", w) for w in final_dwc]
        + [("leading_wc", b) for b in final_lwc]
    )
    type_order = {"standard": 0, "domain_wc": 1, "leading_wc": 2}
    combined.sort(key=lambda item: (item[1], type_order[item[0]]))
    del final_std, final_lwc, final_dwc

    print(
        f"✂️ 去重后最终规则数: {len(combined)}"
        f"（格式: {args.format}, 通配策略: {effective_wc_mode}）"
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
            tmp_prefix=".clash_clean_",
        )
        print(f"💾 处理完成！已安全写入：{target_path}，最终规则数：{len(combined)}")
    except OSError as e:
        print(f"❌ 写入文件失败: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
