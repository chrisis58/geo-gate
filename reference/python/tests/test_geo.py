import io
from ipaddress import IPv4Address, IPv4Network
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT))
import extract_city_cidrs as geo

MOCK = (HERE / "mock.txt").read_bytes()


class ExtractionTests(unittest.TestCase):
    def sample(self, city, **options):
        return geo.extract(io.BytesIO(MOCK), city, **options)

    def test_normalized_city_and_bad_lines(self):
        nets, hits, before, skipped = self.sample("杭州市")
        self.assertEqual((hits, before, skipped), (4, 4, 4))
        self.assertEqual(list(map(str, nets)), ["192.0.2.0/25", "203.0.113.128/25"])
        self.assertEqual(self.sample("杭州"), self.sample("杭州市"))

    def test_contains_opt_in(self):
        self.assertRaises(ValueError, self.sample, "杭")
        self.assertEqual(self.sample("杭", contains=True), self.sample("杭州"))
        self.assertRaises(ValueError, self.sample, "浙江省")

    def test_municipalities(self):
        for name in geo.MUNICIPALITIES:
            data = MOCK.decode().replace("北京", name).encode()
            nets, hits, *_ = geo.extract(io.BytesIO(data), name + "市")
            self.assertEqual((hits, str(nets[0])), (3, "203.0.113.0/25"))

    def test_cross_octet_exact_boundaries(self):
        nets, *_ = self.sample("南京")
        first = int(IPv4Address("198.51.100.250"))
        self.assertEqual([int(ip) for net in nets for ip in net], list(range(first, first + 12)))
        self.assertEqual(len(nets), 4)

    def test_whitelist_merges_and_deduplicates(self):
        nets, hits, *_ = self.sample(
            "杭州", allow_ips="192.0.2.128/25, 192.0.2.1, 198.51.100.7,198.51.100.7")
        self.assertEqual(hits, 4)
        self.assertEqual(list(map(str, nets)),
                         ["192.0.2.0/24", "198.51.100.7/32", "203.0.113.128/25"])

    def test_invalid_whitelist(self):
        for bad in ["::1", "0.0.0.0/0", "192.0.2.1/24", "invalid", "1.1.1.1,"]:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.sample("杭州", allow_ips=bad)

    def test_exclude_outside_mainland_and_missing_city(self):
        for fields in ["中国|0|香港|杭州市|甲", "中国|澳门特别行政区|杭州市|乙|CN",
                       "中国|0|台湾省|杭州市|甲", "其他|0|浙江省|杭州市|甲"]:
            with self.subTest(fields=fields), self.assertRaises(ValueError):
                geo.extract([f"192.0.2.2|192.0.2.3|{fields}".encode()], "杭州")
        for city in ["", "  ", "0", "市", "不存在"]:
            self.assertRaises(ValueError, self.sample, city, allow_ips="192.0.2.1")

    def test_bom_and_invalid_utf8(self):
        data = io.BytesIO(b"\xef\xbb\xbf" + MOCK + b"\xff\n")
        self.assertEqual(geo.extract(data, "杭州")[1:], (4, 4, 5))

    def test_full_source_must_be_continuous_and_complete(self):
        head = "0.0.0.0|0.0.0.255|中国|浙江省|杭州市|甲|CN\n".encode()
        tail = b"0.0.1.0|255.255.255.255|Reserved|0|0|0|0\n"
        self.assertEqual(geo.extract([head, tail], "杭州", full=True)[1], 1)
        for data in ([head], [tail], [head, head, tail], [head, b"bad", tail]):
            self.assertRaises(ValueError, geo.extract, data, "杭州", full=True)

    def test_upstream_v2_sample(self):
        with (HERE / "hangzhou-v2.txt").open("rb") as data:
            nets, hits, before, _ = geo.extract(data, "杭州")
        self.assertEqual((hits, before, nets), (6, 12, [IPv4Network("113.214.0.0/15")]))


class RulesTests(unittest.TestCase):
    def rules(self, proto="tcp", mode="enforce"):
        nets = geo.extract(io.BytesIO(MOCK), "杭州")[0]
        return geo.render_nft(nets, 8080, proto, mode)

    def test_batch_scope_and_order(self):
        rules = self.rules()
        self.assertTrue(rules.startswith("# mode=enforce\ncreate table inet geo_gate_filter\n"
                                         "table inet geo_gate_filter {"))
        self.assertIn("chain geo_gate_single", rules)
        self.assertNotIn("delete table", rules)
        self.assertNotIn("flush ruleset", rules)
        self.assertEqual(rules.count("{"), rules.count("}"))
        self.assertEqual(rules.count("chain input"), 1)
        terms = ["set allowed_city_v4", "type ipv4_addr", "flags interval", "auto-merge",
                 "elements = {", "192.0.2.0/25", "203.0.113.128/25", "policy accept",
                 "ct state established,related accept", 'iifname "lo" accept',
                 "tcp dport 8080 ip saddr @allowed_city_v4 accept",
                 "tcp dport 8080 counter drop"]
        positions = [rules.index(term) for term in terms]
        self.assertEqual(positions, sorted(positions))
        self.assertEqual(rules.count("drop"), 1)
        self.assertNotIn("log prefix", rules)

    def test_log_only(self):
        rules = self.rules("udp", "log-only")
        self.assertNotIn("drop", rules)
        self.assertNotIn("tcp", rules)
        self.assertIn("udp dport 8080 limit rate", rules)
        self.assertIn("log prefix", rules)

    def test_parameter_validation(self):
        for port in (0, 65536, None, "80 drop"):
            self.assertRaises(ValueError, geo.render_nft, [], port, "udp", "log-only")
        self.assertRaises(ValueError, self.rules, "tcp; flush ruleset")
        self.assertRaises(ValueError, self.rules, "tcp", "unknown")

    def test_cli_repeated_output_and_failure_preserves_file(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "out.nft"
            cmd = [sys.executable, str(ROOT / "extract_city_cidrs.py"),
                   "--input", str(HERE / "mock.txt"), "--output", str(path)]
            env = dict(os.environ, PROTO="udp", TARGET_PORT="8080", PYTHONUTF8="1")
            def run(city):
                return subprocess.run(cmd + ["--city", city], env=env, capture_output=True)
            for _ in range(2):
                result = run("杭州")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("覆盖IP总数=256", result.stdout.decode())
                self.assertEqual(path.read_bytes(), self.rules("udp", "log-only").encode())
            self.assertNotEqual(run("未知").returncode, 0)
            self.assertEqual(path.read_bytes(), self.rules("udp", "log-only").encode())
            path = path.with_suffix(".txt")
            cmd[-1] = str(path)
            self.assertEqual(run("北京").returncode, 0)
            self.assertEqual(path.read_bytes(), b"203.0.113.0/25\n")

    @unittest.skipUnless(shutil.which("nft"), "未安装 nft，已执行独立结构测试")
    def test_nft_check_only(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "check.nft"
            for proto in ("udp", "tcp"):
                for mode in ("log-only", "enforce"):
                    with self.subTest(proto=proto, mode=mode):
                        path.write_bytes(self.rules(proto, mode).encode())
                        subprocess.run(["nft", "-c", "-f", str(path)], check=True)


if __name__ == "__main__":
    unittest.main()
