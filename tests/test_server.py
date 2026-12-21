"""Offline server tests. No real apply or systemctl calls, even as root."""

import json
import io
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import nullcontext, redirect_stdout, redirect_stderr
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from server import runtime, guard
from server.__main__ import main
from server.policy import load_policy, validate
from server.rules import render, RESET

EXAMPLE = ROOT / "examples/policy.json"
SAMPLE = """0.0.0.0|1.1.1.255|Reserved|0|0|0|0
1.1.2.0|1.1.2.127|中国|浙江省|杭州市|甲|CN
1.1.2.128|1.1.2.255|中国|0|浙江省|杭州|乙
1.1.3.0|1.1.3.255|中国|浙江省|宁波市|甲|CN
1.1.4.0|1.1.4.255|中国|0|0|北京市|乙
1.1.5.0|1.1.5.255|中国|上海市|0|甲|CN
1.1.6.0|1.1.6.255|中国|广东省|广州市|甲|CN
1.1.7.0|1.1.7.255|中国|广东省|深圳市|甲|CN
1.1.8.0|1.1.8.255|中国|江苏省|南京市|甲|CN
1.1.9.0|1.1.9.255|中国|江苏省|苏州市|甲|CN
1.1.10.0|1.1.10.255|中国|新疆|伊犁|甲|CN
1.1.11.0|1.1.11.255|中国|0|台湾省|杭州市|甲
1.1.12.0|255.255.255.255|Reserved|0|0|0|0
"""


class Fixture(unittest.TestCase):
    def setUp(self):
        for sink in (redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO())):
            sink.__enter__()
            self.addCleanup(sink.__exit__, None, None, None)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.db = self.root / "ipv4.txt"
        self.db.write_bytes(SAMPLE.encode())
        self.p = load_policy(EXAMPLE)


class Validation(Fixture):
    def test_schema_rejections(self):
        for key, bad in [
            ("schema_version", True), ("enabled", 1), ("name", " "),
            ("unknown_field", 1), ("rules", {}), ("whitelist", None),
        ]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                validate({**self.p, key: bad})
        for key, bad in [("enabled", "false"), ("source", "https://example.com"),
                         ("time", "24:60"), ("frequency", "* * * * *")]:
            with self.assertRaises(ValueError):
                validate({**self.p, "update": {**self.p["update"], key: bad}})

    def test_rule_rejections(self):
        for key, bad in [
            ("regions", []), ("id", 'x"; drop'), ("protocols", ["tcp\n"]),
            ("ports", ["65536"]), ("ports", ["88-80"]), ("ports", ["1", "1-2"]),
            ("ports", ["443; flush ruleset"]), ("allow_ips", ["::1"]),
            ("allow_ips", ["0.0.0.0/0"]), ("allow_ips", ["10.1.0.1/24"]),
            ("allow_ips", ["0.0.0.0/1", "128.0.0.0/1"]),
            ("allow_ips", ["192.0.2.10"]), ("mode", "drop"),
            ("regions", [{"province": "江苏省", "cities": ["杭州市"]}]),
            ("regions", [{"province": "浙江省", "cities": ["杭州市"], "all_cities": True}]),
        ]:
            with self.subTest(key=key, bad=bad), self.assertRaises(ValueError):
                validate({**self.p, "rules": [{**self.p["rules"][0], key: bad}]})

    def test_conflict_per_protocol(self):
        dns = self.p["rules"][3]
        dns["ports"] = ["442-444"]
        validate(self.p)
        dns["protocols"].append("tcp")
        self.assertRaises(ValueError, validate, self.p)
        dns["enabled"] = False
        validate(self.p)
        dns["id"] = self.p["rules"][0]["id"]
        self.assertRaises(ValueError, validate, self.p)

    def test_duplicate_keys_and_large_file(self):
        path = self.root / "bad.json"
        for raw in [b'{"a":1,"a":2}', b' ' * 2097153, b"\xff"]:
            path.write_bytes(raw)
            self.assertRaises(ValueError, load_policy, path)


class Compiler(Fixture):
    def test_first_deployment_capture_only_owns_one_table(self):
        tables = [{"table": {"family": "inet", "name": "unrelated"}}]
        saved = "table inet geo_port_filter { }\n"
        def listing(args, **kwargs):
            if args == ["nft", "-j", "list", "tables"]:
                return subprocess.CompletedProcess(args, 0, json.dumps({"nftables": tables}))
            self.assertEqual(args, ["nft", "-n", "list", "table", "inet", "geo_port_filter"])
            return subprocess.CompletedProcess(args, 0, saved)
        with patch.object(guard.subprocess, "run", side_effect=listing):
            self.assertEqual(guard.initial_rules(), RESET)
            tables.append({"table": {"family": "inet", "name": "geo_port_filter"}})
            self.assertEqual(guard.initial_rules(), RESET + saved)

    def test_rules_and_scope(self):
        self.p["rules"][0]["name"] = 'test" ; flush ruleset'
        self.p["rules"][0]["allow_ips"] = ["192.0.2.64/26"]
        self.p["whitelist"][0]["enabled"] = False
        text, _ = render(validate(self.p), self.db, True)
        self.assertEqual(text, render(self.p, self.db, True)[0])
        self.assertTrue(text.startswith(RESET))
        self.assertNotIn("flush ruleset", text)
        self.assertNotIn("192.0.2.10", text)
        self.assertNotIn("1.1.11.", text)
        self.assertNotIn("9000", text)
        self.assertIn("1.1.2.0/24", text)
        self.assertEqual(text.count("1.1.2.0/24"), 1)
        self.assertEqual(text.count("@extra_0_v4"), 1)
        self.assertIn("192.0.2.64/26", text)
        self.assertEqual(text.count("@admin_v4 accept"), 4)
        self.assertIn("tcp dport { 8080, 8443 } jump gate_0", text)
        self.assertIn("udp dport 53 jump gate_3", text)
        self.assertEqual(text.count("counter drop"), 3)
        self.assertIn('log prefix "geo-gate rule-004: "', text)
        self.assertNotIn("drop", text.split("chain gate_3")[1])
        self.assertIn("ct state established,related accept", text)
        self.assertIn('iifname "lo" accept', text)

    def test_alias_province_and_both_protocols(self):
        r = self.p["rules"][4]
        r.update(enabled=True, regions=[
            {"province": "新疆维吾尔自治区", "cities": ["伊犁哈萨克自治州"]},
            {"province": "浙江省", "all_cities": True}])
        self.p["rules"] = [r]
        text, _ = render(validate(self.p), self.db)
        self.assertIn("1.1.10.0/24", text)
        self.assertIn("1.1.2.0/23", text)
        self.assertIn("tcp dport 9000-9010 jump gate_0", text)
        self.assertIn("udp dport 9000-9010 jump gate_0", text)
        self.assertNotIn("drop", text)

    def test_partial_match_fails_even_with_admin(self):
        self.p["rules"][0]["regions"][0]["cities"].append("温州市")
        with self.assertRaisesRegex(ValueError, "温州市"):
            render(self.p, self.db, True)

    def test_disabled_only_removes_owned_table(self):
        self.p["enabled"] = False
        self.assertEqual(render(self.p)[0], RESET)
        self.assertFalse(runtime.timer_text(self.p))

    def test_timer(self):
        self.assertIn("OnCalendar=*-*-* 03:00:00", runtime.timer_text(self.p))
        self.p["update"].update(frequency="weekly", time="04:31")
        self.assertIn("OnCalendar=Mon *-*-* 04:31:00", runtime.timer_text(self.p))
        self.p["update"]["enabled"] = False
        self.assertEqual(runtime.timer_text(self.p), "")

    def test_cli_and_atomic_output(self):
        out = self.root / "out.nft"
        args = ["generate", "--policy", str(EXAMPLE), "--input", str(self.db), "--output", str(out)]
        with patch.object(runtime.subprocess, "run", side_effect=AssertionError("no subprocess")):
            self.assertEqual(main(args), 0)
            text = out.read_bytes()
            self.assertNotIn(b"\r", text)
            self.db.write_bytes(b"bad\n")
            self.assertNotEqual(main(args), 0)
            self.assertEqual(out.read_bytes(), text)

    @unittest.skipUnless(shutil.which("nft"), "未检测到 nft")
    def test_nft_check_only(self):
        self.p["rules"][4]["enabled"] = True
        self.p["rules"][4]["allow_ips"] = ["192.0.2.111"]
        data = render(self.p, self.db, True)[0]
        out = self.root / "generated.nft"
        out.write_bytes((data + data + RESET).encode())
        subprocess.run(["nft", "-c", "-f", str(out)], check=True)


class SimulatedDeployment(Fixture):
    """All system boundaries are mocked. Never call systemctl or an applying nft."""
    def setUp(self):
        super().setUp()
        self.policy = self.root / "upload.json"
        self.policy.write_bytes(EXAMPLE.read_bytes())
        for obj, attr, kwargs in [
            (runtime, "locked", {"side_effect": nullcontext}),
            (runtime, "STATE", {"new": self.root}),
            (runtime, "TIMER", {"new": self.root / "test.timer"}),
            (guard, "launch", {}), (guard, "boot", {"return_value": "boot-one"}),
            (guard, "now", {"return_value": 1000.0}),
            (guard, "initial_rules", {"return_value": RESET}),
            (runtime.os, "umask", {}),
            (runtime.subprocess, "run", {"side_effect": AssertionError("real command forbidden")}),
            (runtime, "check", {}), (runtime, "activate", {}), (runtime, "set_timer", {}),
            (runtime, "fetch", {"side_effect": lambda src, out: shutil.copyfile(self.db, out)}),
        ]:
            m = patch.object(obj, attr, **kwargs)
            m.start()
            self.addCleanup(m.stop)
        self.approve()
        self.first = runtime.versions()[0]

    def start(self):
        runtime.deploy("apply", self.policy, self.db)
        return guard.read(self.root)["id"]

    def approve(self):
        runtime.deploy("confirm", token=self.start())

    def test_apply_prints_confirmation_without_session_requirement(self):
        with redirect_stdout(io.StringIO()) as output:
            token = self.start()
        message = output.getvalue()
        self.assertIn("60 秒", message)
        self.assertIn("超时未确认将自动回滚", message)
        self.assertNotIn("SSH", message)
        self.assertEqual(message.strip().splitlines()[-1], f"sudo /usr/local/sbin/geoctl confirm {token}")

    def test_late_confirm_restores_original_at_exact_deadline(self):
        token = self.start()
        self.assertEqual(guard.read(self.root)["deadline"], 1060)
        self.assertEqual(runtime.versions(), [self.first])
        guard.now.return_value = 1060
        with self.assertRaisesRegex(ValueError, "超时"):
            runtime.deploy("confirm", token=token)
        self.assertIsNone(guard.read(self.root))
        self.assertEqual(runtime.versions(), [self.first])
        self.assertEqual(runtime.activate.call_args.args[0].name, "fallback.nft")
        self.assertEqual(runtime.set_timer.call_count, 1)

    def test_confirm_keeps_new_rules_without_loading_twice(self):
        token = self.start()
        with self.assertRaisesRegex(ValueError, "不匹配"):
            runtime.deploy("confirm", token="gen-wrong")
        guard.now.return_value = 1059.99
        runtime.deploy("confirm", token=token)
        guard.now.return_value = 1061
        runtime.watch(token)
        self.assertEqual(runtime.versions(), [self.root / token, self.first])
        self.assertEqual(runtime.activate.call_count, 2)
        self.assertRaises(ValueError, runtime.deploy, "confirm", token=token)

    def test_waiting_blocks_other_writers_and_old_workers(self):
        token = self.start()
        self.assertRaises(ValueError, self.start)
        runtime.deploy("update")
        runtime.fetch.assert_not_called()
        runtime.deploy("rollback")
        second = self.start()
        runtime.watch(token)
        self.assertEqual(guard.read(self.root)["id"], second)
        self.assertEqual(runtime.versions(), [self.first])

    def test_watchdog_must_start_before_apply(self):
        guard.launch.side_effect = OSError("systemd unavailable")
        self.assertRaises(OSError, self.start)
        runtime.activate.assert_called_once()
        self.assertIsNone(guard.read(self.root))
        self.assertEqual(runtime.versions(), [self.first])

    def test_reboot_and_interrupted_apply(self):
        token = self.start()
        guard.boot.return_value = "next-boot"
        runtime.deploy("restore")
        self.assertFalse((self.root / token).exists())
        token = self.start()
        guard.write(self.root, {"id": token, "boot": guard.boot(), "deadline": 0})
        runtime.watch(token)
        self.assertIsNone(guard.read(self.root))
        self.assertEqual(runtime.versions(), [self.first])

    def test_timeout_retry_retains_fallback_on_nft_error(self):
        token = self.start()
        guard.now.return_value += 61
        runtime.activate.side_effect = OSError("busy")
        self.assertRaises(OSError, runtime.watch, token)
        self.assertTrue((self.root / token / "fallback.nft").is_file())
        self.assertEqual(guard.read(self.root)["id"], token)
        runtime.activate.side_effect = None
        runtime.watch(token)
        self.assertIsNone(guard.read(self.root))

    def test_first_install_preserves_preexisting_table(self):
        (self.root / "versions.json").unlink()
        for text in (RESET, RESET + "table inet geo_port_filter { }\n"):
            guard.initial_rules.return_value = text
            token = self.start()
            self.assertEqual((self.root / token / "fallback.nft").read_text(), text)
            guard.now.return_value += 61
            runtime.watch(token)
            self.assertEqual(runtime.versions(), [])
            self.assertIsNone(guard.read(self.root))
            self.assertEqual(runtime.activate.call_args.args[0], self.root / token / "fallback.nft")

    def test_committed_manifest_wins_if_pending_cleanup_interrupted(self):
        token = self.start()
        runtime.commit(self.root / token, [self.first])
        guard.now.return_value += 61
        runtime.watch(token)
        self.assertEqual(runtime.activate.call_count, 2)
        self.assertEqual(runtime.versions()[0].name, token)
        self.assertIsNone(guard.read(self.root))

    def test_timer_never_reads_new_upload_or_reloads_unchanged_data(self):
        self.policy.write_text("{}", encoding="utf-8")
        runtime.deploy("update")
        self.assertEqual(runtime.versions(), [self.first])
        runtime.activate.assert_called_once()
        self.assertEqual(runtime.fetch.call_args.args[0], "github")
        self.db.write_bytes(SAMPLE.replace("甲", "丙").encode())
        runtime.deploy("update")
        latest, older = runtime.versions()
        self.assertEqual(older, self.first)
        self.assertEqual(load_policy(latest / "policy.json"), self.p)
        self.assertEqual(runtime.set_timer.call_count, 1)
        runtime.deploy("rollback")
        self.assertEqual(runtime.versions(), [older, latest])
        runtime.deploy("restore")
        runtime.activate.assert_called_with(older / "rules.nft")

    def test_bad_download_check_and_load_leave_versions_untouched(self):
        for raw in [b"bad", SAMPLE.rsplit("1.1.12.0", 1)[0].encode(),
                    SAMPLE.replace("1.1.2.128", "1.1.2.129").encode()]:
            self.db.write_bytes(raw)
            self.assertRaises(ValueError, runtime.deploy, "update")
            self.assertEqual(runtime.versions(), [self.first])
        self.db.write_bytes(SAMPLE.replace("甲", "丙").encode())
        for mock in (runtime.check, runtime.activate):
            mock.side_effect = OSError("simulated")
            self.assertRaises(OSError, runtime.deploy, "update")
            mock.side_effect = None
            self.assertEqual(runtime.versions(), [self.first])

    def test_disabled_update_no_network(self):
        self.p["update"]["enabled"] = False
        self.policy.write_text(json.dumps(self.p), encoding="utf-8")
        self.approve()
        runtime.set_timer.assert_called_with("")
        runtime.deploy("update")
        runtime.fetch.assert_not_called()

    def test_timer_failure_does_not_activate(self):
        runtime.set_timer.side_effect = [OSError("simulated timer failure"), None]
        self.assertRaises(OSError, self.approve)
        self.assertEqual(runtime.versions(), [self.first])
        self.assertEqual(runtime.activate.call_count, 3)
        self.assertIsNone(guard.read(self.root))

    def test_changed_ranges_rebuild_the_selected_set(self):
        self.db.write_bytes(SAMPLE.replace("1.1.2.127", "1.1.2.63")
                            .replace("1.1.2.128", "1.1.2.64")
                            .replace("|浙江省|杭州|乙", "|浙江省|宁波|乙").encode())
        runtime.deploy("update")
        new, old = runtime.versions()
        self.assertIn("1.1.2.0/26", (new / "rules.nft").read_text())
        self.assertIn("1.1.2.0/24", (old / "rules.nft").read_text())
        self.assertEqual((new / "ipv4.txt").read_bytes(), self.db.read_bytes())

    def test_failed_manifest_switch_restores_prior_batch(self):
        write = runtime.write_atomic
        def disk_error(path, data):
            if path.name == "versions.json":
                raise OSError("full")
            write(path, data)
        with patch.object(runtime, "write_atomic", side_effect=disk_error):
            self.assertRaises(OSError, self.approve)
        self.assertEqual(runtime.activate.call_args.args[0].name, "fallback.nft")
        self.assertEqual(runtime.versions(), [self.first])
