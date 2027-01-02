#!/usr/bin/env python3
"""零外部依赖回归测试套件，覆盖 domain_utils / sort-clash / sort-adblock 核心逻辑与审计边界。"""
import importlib.util
import os
import stat
import subprocess
import sys
import tempfile
import time
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT_DIR = os.path.join(REPO_ROOT, "script")
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

import domain_utils as du  # noqa: E402


def _load_script(mod_name: str, filename: str):
    path = os.path.join(SCRIPT_DIR, filename)
    spec = importlib.util.spec_from_file_location(mod_name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


sort_clash = _load_script("sort_clash", "sort-clash.py")
sort_adblock = _load_script("sort_adblock", "sort-adblock.py")


class TestDomainUtils(unittest.TestCase):
    def test_public_suffix_and_validation(self):
        for ps in ("com.cn", "co.uk", "sh.cn", "co.at", "asn.au", "geek.nz", "gov.tw"):
            self.assertTrue(du.is_public_suffix(ps), ps)
        for non_ps in ("example.com", "sina.com.cn", "google.com.cu", "com"):
            self.assertFalse(du.is_public_suffix(non_ps), non_ps)

        self.assertTrue(du.validate_ascii_domain("example.com"))
        self.assertTrue(du.validate_ascii_domain("_dmarc.example.com"))
        self.assertTrue(du.validate_ascii_domain("test.xn--fiqs8s"))
        self.assertFalse(du.validate_ascii_domain("1.2.3.4"))
        self.assertFalse(du.validate_ascii_domain("_.com"))
        self.assertFalse(du.validate_ascii_domain("a.xn--1"))
        self.assertFalse(du.validate_ascii_domain("google", allow_special_tlds=False))
        self.assertTrue(du.validate_ascii_domain("google", allow_special_tlds=True))
        self.assertFalse(du.validate_ascii_domain("com", allow_special_tlds=True))

    def test_idna_safety(self):
        self.assertEqual(du.normalize_idn_labels("测试。中国"), ("xn--0zwm56d.xn--fiqs8s", None))
        self.assertEqual(du.normalize_idn_labels("tnc*.测试.中国"), ("tnc*.xn--0zwm56d.xn--fiqs8s", None))
        self.assertEqual(du.normalize_idn_labels("测试.*.中国"), ("xn--0zwm56d.*.xn--fiqs8s", None))
        self.assertEqual(du.normalize_idn_labels("测试*.example.com"), (None, "invalid"))
        self.assertEqual(du.normalize_idn_labels("straße.de"), (None, "idna_unsafe"))
        self.assertEqual(du.normalize_idn_labels("foo\u200b.com"), (None, "idna_unsafe"))

    def test_subdomain_dedup_hyphen_sibling_and_circuit_breaker(self):
        sample = {"example.com", "my-example.com", "sub.example.com", "a.b.example.com"}
        kept, anomalies = du.filter_subdomains(sample, check_mass_collapse=False)
        self.assertEqual(sorted(kept), ["example.com", "my-example.com"])
        self.assertEqual(anomalies, [])

        # B-05: 绝对吞并阈值在大列表中依然触发
        big = {f"d{i}.other{i}.com" for i in range(2000)} | {"badroot.xx"} | {f"s{i}.badroot.xx" for i in range(520)}
        _, anomalies = du.filter_subdomains(big, check_mass_collapse=True, max_collapse=500)
        self.assertEqual(len(anomalies), 1)
        self.assertEqual(anomalies[0][0], "badroot.xx")

    def test_format_rule_no_double_wildcard(self):
        # F-01: 禁止输出 +.*.xxx
        self.assertEqual(du.format_rule("standard", "example.com", "mihomo"), "+.example.com")
        self.assertEqual(du.format_rule("leading_wc", "example.com", "mihomo"), ".example.com")
        self.assertEqual(du.format_rule("domain_wc", "stun.*.*", "mihomo"), "+.stun.*.*")
        self.assertEqual(
            du.format_rule("domain_wc", "*.xbox.*.microsoft.com", "mihomo"),
            "*.xbox.*.microsoft.com",
        )

    def test_atomic_write_and_symlink_protection(self):
        with tempfile.TemporaryDirectory() as td:
            real_f = os.path.join(td, "real.txt")
            link_f = os.path.join(td, "link.txt")
            with open(real_f, "w", encoding="utf-8") as f:
                f.write("old\n")
            os.symlink(real_f, link_f)

            with self.assertRaises(PermissionError):
                du.resolve_write_target(link_f, follow_symlinks=False)

            target, st = du.resolve_write_target(link_f, follow_symlinks=True)
            du.write_file_atomic(target, ["new.example.com"], orig_stat=st)
            self.assertTrue(os.path.islink(link_f))
            with open(real_f, "r", encoding="utf-8") as f:
                self.assertEqual(f.read(), "new.example.com\n")


class TestSortClash(unittest.TestCase):
    def test_dot_leading_semantic_consistency(self):
        # F-03: .example.com 与 *.example.com 均解析为 leading_wc，不再静默放宽为 +.example.com
        self.assertEqual(
            sort_clash.extract_domain(".example.com", wildcard_mode="leading"),
            ("example.com", "leading_wc"),
        )
        self.assertEqual(
            sort_clash.extract_domain("*.example.com", wildcard_mode="leading"),
            ("example.com", "leading_wc"),
        )
        self.assertEqual(
            sort_clash.extract_domain("+.example.com", wildcard_mode="leading"),
            ("example.com", "ok"),
        )
        self.assertEqual(
            sort_clash.extract_domain(".example.com", wildcard_mode="drop"),
            (None, "wildcard_skipped"),
        )

    def test_f01_overbroad_and_malformed_wildcards_rejected(self):
        rejected = [
            "www.*",
            "api.*",
            "a.*",
            "a.*.*",
            "*.a.*",
            "*.*.a.*",
            "*.*.example.com",
            "*.com",
            "*.com.cn",
            "*",
            "*.*",
            "rrn-sw-*.example.com",
        ]
        for rule in rejected:
            val, st = sort_clash.extract_domain(rule, wildcard_mode="all", allow_special_tlds=True)
            self.assertIsNone(val, f"Should reject {rule}, got {(val, st)}")

        # 合法 fake-ip-filter 全段通配应全部放行
        accepted = [
            ("stun.*.*", "domain_wc"),
            ("stun.*.*.*.*.*", "domain_wc"),
            ("dc._msdcs.*.*", "domain_wc"),
            ("ntp.*.com", "domain_wc"),
            ("time.*.apple.com", "domain_wc"),
            ("xbox.*.*.microsoft.com", "domain_wc"),
            ("*.xbox.*.microsoft.com", "domain_wc"),
        ]
        for rule, exp_st in accepted:
            val, st = sort_clash.extract_domain(rule, wildcard_mode="all", allow_special_tlds=True)
            self.assertEqual((val, st), (rule, exp_st))

    def test_f03_domain_wc_covered_by_special_tld(self):
        self.assertTrue(sort_clash.is_domain_wc_covered_by_sets("time.*.google", {"google"}, set()))
        self.assertTrue(sort_clash.is_domain_wc_covered_by_sets("time.*.foo.google", {"google"}, set()))
        self.assertFalse(sort_clash.is_domain_wc_covered_by_sets("stun.*.*", {"google"}, set()))

    def test_f05_keep_wildcards_alias_and_cli_e2e(self):
        self.assertEqual(sort_clash.resolve_wildcard_mode("auto", False, "mihomo"), "leading")
        self.assertEqual(sort_clash.resolve_wildcard_mode("auto", False, "plain"), "drop")
        self.assertEqual(sort_clash.resolve_wildcard_mode("auto", True, "plain"), "leading")
        with self.assertRaises(ValueError):
            sort_clash.resolve_wildcard_mode("drop", True, "mihomo")

        with tempfile.TemporaryDirectory() as td:
            inp = os.path.join(td, "in.txt")
            out = os.path.join(td, "out.txt")
            with open(inp, "w", encoding="utf-8-sig") as f:
                f.write("\n".join([
                    "payload:",
                    "  - '+.example.com'",
                    "  - '+.sub.example.com'",
                    "  - '.foo.com'",
                    "  - '+.sub.foo.com'",
                    "  - '*.xbox.*.microsoft.com'",
                    "  - 'www.*'",
                    "  - '+.google'",
                    "  - 'time.*.google'",
                    "  - 'DOMAIN-SUFFIX,google.com.cu'",
                ]) + "\n")

            r = subprocess.run(
                [
                    sys.executable,
                    os.path.join(SCRIPT_DIR, "sort-clash.py"),
                    inp,
                    "-f", "mihomo",
                    "--wildcard-mode", "all",
                    "--allow-special-tlds",
                    "-o", out,
                ],
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertEqual(r.returncode, 0)
            with open(out, "r", encoding="utf-8") as f:
                got = [l.strip() for l in f if l.strip()]
            self.assertEqual(
                got,
                ["*.xbox.*.microsoft.com", "+.example.com", ".foo.com", "+.google"],
            )


class TestSortAdblock(unittest.TestCase):
    def test_strict_terminator_and_modifiers(self):
        self.assertEqual(sort_adblock.parse_adblock_line("||ads.co"), ("non_domain", None))
        self.assertEqual(sort_adblock.parse_adblock_line("||github.com/ads/a.js"), ("non_domain", None))
        self.assertEqual(sort_adblock.parse_adblock_line("||example.com^$third-party"), ("non_domain", None))
        self.assertEqual(sort_adblock.parse_adblock_line("||example.com^$all,"), ("invalid", None))
        self.assertEqual(sort_adblock.parse_adblock_line("||example.com^foo"), ("non_domain", None))
        self.assertEqual(sort_adblock.parse_adblock_line("||example.com##.ad"), ("non_domain", None))
        self.assertEqual(sort_adblock.parse_adblock_line("||com.cn^"), ("public_suffix", None))

    def test_badfilter_important_precedence_and_unexpressed_exc(self):
        # F-05: $important 合法压制的普通子域例外不误报 unexpressed_exc
        raw_lines = [
            "||a.example.com^",
            "||a.example.com^$badfilter",
            "||b.example.com^$important",
            "@@||b.example.com^",
            "@@||sub.b.example.com^",
            "||c.example.com^$important",
            "@@||c.example.com^$important",
            "||d.example.com^",
            "@@||d.example.com^$all",
            "||e.example.com^",
            "@@||sub.e.example.com^",
            "||ad.123.f.example.com^",
            "@@||ad.*.f.example.com^",
        ]
        blocks, excs, bads = set(), set(), set()
        for ln in raw_lines:
            st, rec = sort_adblock.parse_adblock_line(ln)
            self.assertEqual(st, "rule", ln)
            rt, is_exc, is_bf, bm, val = rec
            if is_bf:
                bads.add((rt, is_exc, bm, val))
            elif is_exc:
                excs.add((rt, bm, val))
            else:
                blocks.add((rt, bm, val))

        std, lwc, mwc, cstats = sort_adblock.apply_badfilters_and_exceptions(blocks, excs, bads)
        self.assertEqual(std, {"b.example.com", "e.example.com"})
        self.assertEqual(lwc, set())
        self.assertEqual(mwc, set())
        # 仅有 sub.e.example.com 为未表达例外，sub.b.example.com 被 $important 合法压制不计入
        self.assertEqual(sort_adblock.count_unexpressed_exceptions(std, lwc, cstats), 1)

    def test_f02_linear_mid_wildcard_no_redos(self):
        evil_pat = "a.*.a.*.a.*.a.*.example.com"
        idx = sort_adblock.build_mid_wildcard_index([evil_pat])
        evil_dom = ".".join(["a"] * 65) + ".net"
        evil_dom_same = ".".join(["a"] * 62) + ".b.example.com"

        t0 = time.perf_counter()
        for _ in range(500):
            self.assertFalse(sort_adblock.match_mid_wildcard_index(evil_dom, idx))
            self.assertTrue(sort_adblock.match_mid_wildcard_index(evil_dom_same, idx))
        elapsed_ms = (time.perf_counter() - t0) * 1000
        self.assertLess(elapsed_ms, 200.0, f"Matcher too slow: {elapsed_ms:.2f} ms")

    def test_global_cctlds_preservation(self):
        active = sort_adblock.REMOVE_TLD_SET - sort_adblock.GLOBAL_POPULAR_CCTLDS
        for d in ("track.co", "bit.ly", "jump.to", "ads.us", "ads.uk", "ads.de"):
            self.assertFalse(sort_adblock.has_removable_tld(d, active), d)
        for d in ("ads.pl", "ads.br", "ads.tr", "ads.cu"):
            self.assertTrue(sort_adblock.has_removable_tld(d, active), d)



    def test_exception_partial_wildcard_validation_and_block_rejection(self):
        # 黑名单侧继续严格拒绝段内局部通配，防止污染 Mihomo 输出
        for blk in (
            "||tnc*.zijieapi.com^",
            "||mssdk*.zijieapi.com^$important",
            "||tnc*-alisc*.zijieapi.com^",
            "||*.tnc*.zijieapi.com^",
        ):
            self.assertEqual(sort_adblock.parse_adblock_line(blk), ("invalid", None), blk)

        # 白名单侧合法段内通配放行（含 $important 与 $badfilter 撤销）
        for exc, exp_val, exp_bf in (
            ("@@||tnc*.zijieapi.com^$important", "tnc*.zijieapi.com", False),
            ("@@||mssdk*.zijieapi.com^", "mssdk*.zijieapi.com", False),
            ("@@||tnc*-alisc*.zijieapi.com^$important", "tnc*-alisc*.zijieapi.com", False),
            ("@@||*.tnc*.zijieapi.com^$important", "*.tnc*.zijieapi.com", False),
            ("@@||tnc*.*.zijieapi.com^$important", "tnc*.*.zijieapi.com", False),
            ("@@||tnc*.zijieapi.com^$important,badfilter", "tnc*.zijieapi.com", True),
        ):
            st, rec = sort_adblock.parse_adblock_line(exc)
            self.assertEqual(st, "rule", exc)
            self.assertEqual((rec[0], rec[1], rec[2], rec[4]), ("partial_wc", True, exp_bf, exp_val))

        # 白名单侧非法/过宽段内通配必须拒绝
        for bad_exc in (
            "@@||tnc*.com^$important",
            "@@||tnc*.com.cn^$important",
            "@@||tnc**.zijieapi.com^$important",
            "@@||*.*.tnc*.zijieapi.com^$important",
            "@@||-tnc*.zijieapi.com^$important",
            "@@||tnc*-.zijieapi.com^$important",
            "@@||*-*.zijieapi.com^$important",
            "@@||tnc*.zi*api.com^$important",
        ):
            self.assertEqual(sort_adblock.parse_adblock_line(bad_exc), ("invalid", None), bad_exc)

    def test_exception_partial_wildcard_cancellation_and_precedence(self):
        raw_lines = [
            # 被 @@||tnc*.zijieapi.com^$important 精准抵消（含子域、leading_wc、mid_wc）
            "||tnc0-bjlgy.zijieapi.com^",
            "||tnc3-alisc2.zijieapi.com^$important",
            "||sub.tnc3-alisc1.zijieapi.com^",
            "||*.tnc3-aliec2.zijieapi.com^",
            "||ad.*.tnc3-alisc1.zijieapi.com^",
            # 不应被误放行的同根广告域 / 非前缀匹配 / 跨段匹配 / 不同根域
            "||ads3-normal-hl.zijieapi.com^",
            "||not-tnc.zijieapi.com^",
            "||tnc.ads.zijieapi.com^",
            "||tnc3-alisc1.zijieapi.com.queniuyk.com^",
            # 优先级：$important 封锁不能被普通 partial_wc 抵消
            "||mssdk3-normal-hl.zijieapi.com^$important",
            "||mssdk5-normal-lf.zijieapi.com^",
            # $badfilter 撤销 partial_wc 白名单
            "||log5-applog-hl.zijieapi.com^",
            # 规则本体
            "@@||tnc*.zijieapi.com^$important",
            "@@||mssdk*.zijieapi.com^",
            "@@||log5-*.zijieapi.com^",
            "@@||log5-*.zijieapi.com^$badfilter",
            # 父域压制告警检测
            "||shadow.example.com^",
            "@@||tnc*.shadow.example.com^$important",
        ]
        blocks, excs, bads = set(), set(), set()
        for ln in raw_lines:
            st, rec = sort_adblock.parse_adblock_line(ln)
            self.assertEqual(st, "rule", ln)
            rt, is_exc, is_bf, bm, val = rec
            if is_bf:
                bads.add((rt, is_exc, bm, val))
            elif is_exc:
                excs.add((rt, bm, val))
            else:
                blocks.add((rt, bm, val))

        std, lwc, mwc, cstats = sort_adblock.apply_badfilters_and_exceptions(blocks, excs, bads)
        self.assertEqual(
            std,
            {
                "ads3-normal-hl.zijieapi.com",
                "not-tnc.zijieapi.com",
                "tnc.ads.zijieapi.com",
                "tnc3-alisc1.zijieapi.com.queniuyk.com",
                "mssdk3-normal-hl.zijieapi.com",
                "log5-applog-hl.zijieapi.com",
                "shadow.example.com",
            },
        )
        self.assertEqual(lwc, set())
        self.assertEqual(mwc, set())
        self.assertEqual(cstats["badfiltered_excs"], 1)
        self.assertEqual(sort_adblock.count_unexpressed_exceptions(std, lwc, cstats), 1)

    def test_exception_partial_wildcard_no_redos(self):
        evil_pat = "a*a*a*a*a*a*a*a*a*a*a*a*a*a*b.example.com"
        idx = sort_adblock.build_partial_wildcard_index([evil_pat])
        evil_dom = ("a" * 60) + ".example.com"
        good_dom = ("a" * 59) + "b.example.com"

        t0 = time.perf_counter()
        for _ in range(1000):
            self.assertFalse(sort_adblock.match_partial_wildcard_index(evil_dom, idx))
            self.assertTrue(sort_adblock.match_partial_wildcard_index(good_dom, idx))
        elapsed_ms = (time.perf_counter() - t0) * 1000
        self.assertLess(elapsed_ms, 200.0, f"Partial wildcard matcher too slow: {elapsed_ms:.2f} ms")



    def test_non_ascii_partial_wildcard_and_cross_wildcard_cancellation(self):
        # 非 ASCII 标签混含 '*' 必须被拒，ASCII 段内通配 + IDN 固定后缀正常放行
        self.assertEqual(sort_adblock.parse_adblock_line("@@||测试*.example.com^$important"), ("invalid", None))
        st, rec = sort_adblock.parse_adblock_line("@@||tnc*.测试.中国^$important")
        self.assertEqual(st, "rule")
        self.assertEqual((rec[0], rec[4]), ("partial_wc", "tnc*.xn--0zwm56d.xn--fiqs8s"))

        # b_lwc 与 b_mwc 被 e_mwc / e_pwc 抵消 + e_mwc 父域压制告警
        raw_lines = [
            "||*.ad.x.example.com^",
            "||*.b.y.example.com^",
            "@@||ad.*.example.com^",
            "@@||*.b.*.example.com^",
            "||ad.*.tnc3.zijieapi.com^",
            "||ad.*.sub.demo.com^",
            "||ad.*.keep.zijieapi.com^",
            "@@||ad.*.tnc*.zijieapi.com^$important",
            "@@||ad.*.demo.com^",
            "@@||*.ad.*.keep*.zijieapi.com^$important",
            # mwc 白名单被父域压制时应触发未表达例外告警
            "||parent.example.net^",
            "@@||ad.*.parent.example.net^$important",
            "||imp-parent.example.net^$important",
            "@@||ad.*.imp-parent.example.net^",
        ]
        blocks, excs, bads = set(), set(), set()
        for ln in raw_lines:
            st, rec = sort_adblock.parse_adblock_line(ln)
            self.assertEqual(st, "rule", ln)
            rt, is_exc, is_bf, bm, val = rec
            if is_bf:
                bads.add((rt, is_exc, bm, val))
            elif is_exc:
                excs.add((rt, bm, val))
            else:
                blocks.add((rt, bm, val))

        std, lwc, mwc, cstats = sort_adblock.apply_badfilters_and_exceptions(blocks, excs, bads)
        self.assertEqual(std, {"parent.example.net", "imp-parent.example.net"})
        self.assertEqual(lwc, set())
        # *.ad.*.keep*.zijieapi.com 要求前导标签，不能误抵消无前导标签的 ad.*.keep.zijieapi.com
        self.assertEqual(mwc, {"ad.*.keep.zijieapi.com"})
        # 仅 parent.example.net 压制了 $important mwc 例外；imp-parent 的普通例外属合法压制不计入
        self.assertEqual(sort_adblock.count_unexpressed_exceptions(std, lwc, cstats), 1)


class TestBuildScript(unittest.TestCase):
    def test_build_script_syntax_and_no_zero_post_increment(self):
        sh_path = os.path.join(SCRIPT_DIR, "build-combined-rules.sh")
        r = subprocess.run(["bash", "-n", sh_path], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(sh_path, "r", encoding="utf-8") as f:
            content = f.read()
        # 防止 set -e 下 ((loaded_sources++)) 在初值为 0 时返回退出码 1 导致进程中止
        self.assertNotIn("((loaded_sources++))", content)
        self.assertNotIn("((idx++))", content)
        self.assertIn("((++loaded_sources))", content)
        self.assertIn("((++idx))", content)


if __name__ == "__main__":
    unittest.main()
