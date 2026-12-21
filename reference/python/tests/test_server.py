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
from server import runtime, guard, firewall, doctor
from server.__main__ import main
from server.policy import load_policy, validate
from server.rules import render, CREATE, EMPTY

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
    def test_doctor_follows_jumps_ignoring_unrelated_and_forward_rules(self):
        def chain(name, hook=None):
            return {"chain": dict(family="inet", table="firewalld", name=name, hook=hook, prio=10)}

        def rule(name, expr):
            return {"rule": dict(family="inet", table="firewalld", chain=name, expr=[expr])}

        def port(number):
            return {"match": {"left": {"payload": {"protocol": "tcp", "field": "dport"}},
                              "right": number}}
        data = [chain("in", "input"), chain("out", "forward"), chain("zone"),
                rule("in", {"jump": {"target": "zone"}}), rule("zone", port({"range": [8079, 8081]})),
                rule("out", port(8443)), rule("zone", port(1234))]
        with redirect_stdout(io.StringIO()) as out:
            doctor.inspect_input(data, self.p)
        self.assertIn("firewalld", out.getvalue())
        self.assertIn("8079-8081", out.getvalue())
        self.assertNotIn("8443", out.getvalue())
        self.assertNotIn("1234", out.getvalue())

    def test_doctor_ufw_multiport_and_range(self):
        with patch.object(doctor, "command", return_value="-A ufw-user-input -p tcp --dports 22,8000:8100 -j DROP"), \
                redirect_stdout(io.StringIO()) as out:
            doctor.ufw_ports("ufw-user-input", {"tcp": [(8080, 8080)]})
        self.assertIn("8000:8100", out.getvalue())
        self.assertIn("DROP", out.getvalue())
        self.assertNotIn("22", out.getvalue())

    def test_foreign_table_never_overwritten(self):
        snapshot = render(self.p, self.db)[0]
        with patch.object(firewall, "exists", return_value=True), \
                patch.object(firewall, "listing", return_value=[]), \
                patch.object(subprocess, "run") as run:
            for contents in (EMPTY, snapshot):
                self.assertRaises(firewall.ForeignTable, firewall.transaction, self.root, contents)
            (self.root / "owner").write_text("f" * 32)
            self.assertRaises(firewall.ForeignTable, firewall.transaction, self.root, EMPTY)
            run.assert_not_called()

    def test_marker_and_replacement_in_same_transaction(self):
        snapshot = render(self.p, self.db)[0]
        with patch.object(firewall, "listing", return_value=[]) as listing, \
                patch.object(subprocess, "run") as run:
            firewall.transaction(self.root, snapshot, check=True)
            self.assertFalse((self.root / "owner").exists())
            self.assertIn("-c", run.call_args.args[0])
            firewall.transaction(self.root, snapshot)
            marker = firewall.owner(self.root)
            self.assertIn("add chain inet geo_gate_filter " + marker, run.call_args.kwargs["input"])
            listing.side_effect = lambda key: [{"family": "inet", "name": "geo_gate_filter"}] \
                if key == "table" else [{"family": "inet", "table": "geo_gate_filter", "name": marker}]
            firewall.transaction(self.root, snapshot)
            expected = f"delete chain inet geo_gate_filter {marker}\ndelete table inet geo_gate_filter\n"
            self.assertTrue(run.call_args.kwargs["input"].startswith(expected + CREATE))
            firewall.transaction(self.root, EMPTY)
            self.assertEqual(run.call_args.kwargs["input"], expected)

    def test_rules_and_scope(self):
        self.p["rules"][0]["name"] = 'test" ; flush ruleset'
        self.p["rules"][0]["allow_ips"] = ["192.0.2.64/26"]
        self.p["whitelist"][0]["enabled"] = False
        text, _ = render(validate(self.p), self.db, True)
        self.assertEqual(text, render(self.p, self.db, True)[0])
        self.assertTrue(text.startswith(CREATE))
        self.assertNotIn("delete table", text)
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
        self.assertEqual(render(self.p)[0], EMPTY)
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
        out.write_bytes(data.encode())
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
            (firewall, "owned", {"return_value": True}),
            (firewall, "fingerprint", {"return_value": "same"}),
            (firewall, "transaction", {}),
            (runtime.os, "umask", {}),
            (runtime.subprocess, "run", {"side_effect": AssertionError("real command forbidden")}),
            (runtime, "check", {}), (runtime, "activate", {}), (runtime, "set_timer", {}),
            (runtime, "fetch", {"side_effect": lambda src, out: shutil.copyfile(self.db, out)}),
        ]:
            m = patch.object(obj, attr, **kwargs)
            m.start()
            self.addCleanup(m.stop)
        (self.root / "live.sha256").write_text("same")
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

    def test_first_install_rollback_removes_only_owned_table(self):
        (self.root / "versions.json").unlink()
        token = self.start()
        self.assertEqual((self.root / token / "fallback.nft").read_text(), EMPTY)
        guard.now.return_value += 61
        runtime.watch(token)
        self.assertEqual(runtime.versions(), [])
        self.assertIsNone(guard.read(self.root))
        self.assertEqual(runtime.activate.call_args.args[0], self.root / token / "fallback.nft")

    def test_disable_persists_and_enable_offline(self):
        for _ in range(2):
            runtime.deploy("disable")
            self.assertTrue(runtime.disabled())
            runtime.set_timer.assert_called_with("")
            firewall.transaction.assert_called_with(self.root, EMPTY)
        runtime.deploy("update")
        runtime.deploy("restore")
        self.assertRaises(ValueError, runtime.deploy, "rollback")
        runtime.activate.assert_called_once()
        runtime.deploy("enable")
        self.assertFalse(runtime.disabled())
        runtime.activate.assert_called_with(self.first / "rules.nft")
        runtime.set_timer.assert_called_with(runtime.timer_text(self.p))
        firewall.owned.return_value = True
        runtime.deploy("enable")
        self.assertEqual(runtime.activate.call_count, 2)
        runtime.fetch.assert_not_called()
        self.assertEqual(runtime.versions(), [self.first])

    def test_reconcile_is_offline_and_only_restores_missing_table(self):
        runtime.activate.reset_mock()
        runtime.deploy("reconcile")
        runtime.activate.assert_not_called()
        firewall.owned.return_value = False
        runtime.deploy("reconcile")
        runtime.activate.assert_called_once_with(self.first / "rules.nft")
        runtime.fetch.assert_not_called()
        runtime.deploy("update")
        self.assertEqual(runtime.activate.call_count, 2)
        self.assertEqual(runtime.versions(), [self.first])

    def test_reconcile_skips_pending_disabled_and_unconfigured(self):
        self.start()
        runtime.activate.reset_mock()
        runtime.deploy("reconcile")
        runtime.activate.assert_not_called()
        runtime.deploy("rollback")
        runtime.deploy("disable")
        firewall.owned.return_value = False
        runtime.activate.reset_mock()
        runtime.deploy("reconcile")
        (self.root / "disabled").unlink()
        (self.root / "versions.json").unlink()
        runtime.deploy("reconcile")
        runtime.activate.assert_not_called()

    def test_reconcile_rejects_drift_and_damaged_snapshot(self):
        runtime.activate.reset_mock()
        firewall.fingerprint.return_value = "changed"
        self.assertRaisesRegex(ValueError, "已变化", runtime.deploy, "reconcile")
        firewall.owned.return_value = False
        (self.first / "rules.nft").write_text("bad")
        self.assertRaisesRegex(ValueError, "校验失败", runtime.deploy, "reconcile")
        runtime.activate.assert_not_called()

    def test_disabled_trial_fallback_and_pending_protection(self):
        runtime.deploy("disable")
        token = self.start()
        for action in ("disable", "enable", "uninstall"):
            self.assertRaisesRegex(ValueError, "待确认", runtime.deploy, action)
        self.assertEqual((self.root / token / "fallback.nft").read_text(), EMPTY)
        runtime.deploy("rollback")
        self.assertTrue(runtime.disabled())
        self.approve()
        self.assertFalse(runtime.disabled())

    def test_disable_or_enable_failure_preserves_flag(self):
        firewall.transaction.side_effect = OSError("busy")
        self.assertRaises(OSError, runtime.deploy, "disable")
        self.assertFalse(runtime.disabled())
        firewall.transaction.side_effect = None
        runtime.deploy("disable")
        runtime.set_timer.side_effect = [OSError("failed"), None]
        self.assertRaises(OSError, runtime.deploy, "enable")
        firewall.transaction.assert_called_with(self.root, EMPTY)
        self.assertTrue(runtime.disabled())

    def test_conflict_blocks_even_with_history(self):
        firewall.owned.side_effect = firewall.ForeignTable("conflict")
        for action in ("disable", "enable", "update", "reconcile"):
            self.assertRaises(firewall.ForeignTable, runtime.deploy, action)
        self.assertRaises(firewall.ForeignTable, self.start)
        firewall.transaction.assert_not_called()
        runtime.fetch.assert_not_called()

    def test_lost_table_cannot_be_confirmed(self):
        token = self.start()
        firewall.owned.return_value = False
        self.assertRaisesRegex(ValueError, "状态已改变", runtime.deploy, "confirm", token=token)
        self.assertEqual(guard.read(self.root)["id"], token)
        self.assertEqual(runtime.versions(), [self.first])

    def test_no_active_rules_cannot_be_enabled(self):
        self.p["enabled"] = False
        self.policy.write_text(json.dumps(self.p), encoding="utf-8")
        firewall.owned.return_value = False
        self.approve()
        runtime.set_timer.assert_called_with("")
        self.assertRaisesRegex(ValueError, "没有启用规则", runtime.deploy, "enable")

    def test_uninstall_and_purge_flags_are_unambiguous(self):
        with patch.object(sys, "platform", "linux"), patch.object(runtime, "deploy") as deploy:
            for flags in ([], ["--purge"]):
                self.assertEqual(main(["uninstall", *flags]), 0)
                self.assertEqual(deploy.call_args.kwargs["purge"], bool(flags))
            with self.assertRaises(SystemExit):
                main(["uninstall", "--pur"])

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
