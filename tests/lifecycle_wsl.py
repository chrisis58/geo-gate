"""Opt-in destructive integration test for an EMPTY GeoGate installation on WSL2.

Run as root in a fresh unshare --net namespace. Uses real installation paths
and systemd. Never run this test where an existing installation is needed.
"""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
EXAMPLE = ROOT / "examples/policy.json"
DB6 = ROOT / "tests/full6.txt"
SAMPLE = (ROOT / "tests/full.txt").read_text()
BINARY = Path(os.environ["GEOGATE_BINARY"]).resolve()

CLI = Path("/usr/local/sbin/geogate")
STATE = Path("/var/lib/geo-gate")
BASE = Path("/opt/geo-gate")
RESTORE = "geo-gate-restore.service"
UPDATE = "geo-gate-update.service"
TIMER = "geo-gate-update.timer"
MONITOR = "geo-gate-reconcile.timer"
UNITS = Path("/etc/systemd/system")
STAMP = Path("/var/lib/systemd/timers/stamp-geo-gate-update.timer")
TABLE = "inet geo_gate_filter"
SYSTEM = ("nsenter", "-t", "1", "-n", "--")
FIXTURE = """table ip filter {
    chain input {
        type filter hook input priority 10; policy accept;
        tcp dport 45882 counter drop
    }
}
table ip6 filter {
    chain input {
        type filter hook input priority 10; policy accept;
        udp dport 45883 counter drop
    }
}
table inet unrelated {
    set offices { type ipv4_addr; elements = { 192.0.2.10 } }
    chain input {
        type filter hook input priority -10; policy accept;
        ip saddr @offices accept
    }
}
"""


def run(*cmd, data=None, fail=False):
    result = subprocess.run(cmd, input=data, text=True, capture_output=True, timeout=40)
    if (result.returncode != 0) != fail:
        raise AssertionError((cmd, result.returncode, result.stdout, result.stderr))
    return result.stdout + result.stderr


def clean(keep=False):
    paths = [CLI, BASE, STAMP, *(UNITS / name for name in (RESTORE, UPDATE, TIMER, MONITOR,
             "geo-gate-reconcile.service")), UNITS / "timers.target.wants" / MONITOR,
             UNITS / "multi-user.target.wants" / RESTORE, UNITS / "timers.target.wants" / TIMER]
    assert all(not os.path.lexists(p) for p in paths), paths
    assert STATE.exists() == keep
    units = run("systemctl", "list-unit-files", "--no-legend")
    assert not any(line.startswith("geo-gate") for line in units.splitlines())


def digest():
    return hashlib.sha256(run(*SYSTEM, "nft", "-s", "list", "ruleset").encode()).hexdigest()


def exercise(directory):
    root_hash = digest()
    run("nft", "-f", "-", data=FIXTURE)
    baseline = run("nft", "-a", "list", "ruleset")
    print("WSL initial SHA256", root_hash)
    # Pin all services, including transient rollback workers, to this network.
    dropin = Path("/run/systemd/system/geo-gate-.service.d")
    dropin.mkdir()
    conf = dropin / "network.conf"
    conf.write_text(f"[Service]\nNetworkNamespacePath=/proc/{os.getpid()}/ns/net\n")

    def verify(label, active=False):
        tables = run("nft", "-a", "list", "ruleset")
        if active:
            own = run("nft", "-a", "list", "table", *TABLE.split())
            assert "geo_gate_owner_" in own
            tables = tables.replace(own, "")
        assert tables.strip() == baseline.strip(), (label, tables[:300])
        assert digest() == root_hash
        print("PASS", label, "existing rules unchanged", flush=True)

    def apply():
        msg = run(CLI, "apply", *args)
        token = msg.strip().split()[-1]
        assert token.startswith("gen-")
        pid = run("systemctl", "show", "-p", "MainPID", "--value", "geo-gate-guard-" + token).strip()
        assert int(pid) > 1
        assert os.readlink(f"/proc/{pid}/ns/net") == os.readlink("/proc/self/ns/net")
        return token

    installer = [BINARY, "install"]
    policy = json.loads(EXAMPLE.read_text())
    policy["ip_stack"] = "dual"
    policy["update"]["enabled"] = True
    future = time.localtime(time.time() + 6 * 3600)
    policy["update"]["time"] = time.strftime("%H:%M", future)
    db = directory / "ipv4.txt"
    db.write_text(SAMPLE)
    upload = directory / "policy.json"
    upload.write_text(json.dumps(policy))
    args = ["--policy", upload, "--input", db, "--input-v6", DB6]
    foreign = f"table {TABLE} {{ chain external {{ tcp dport 82 drop; }}; }}\n"
    try:
        run("systemctl", "daemon-reload")
        run(*installer)
        run(*installer)
        run("systemctl", "is-enabled", RESTORE)
        run("systemctl", "is-active", MONITOR)
        run(CLI, "check", *args)
        verify("install, reinstall and check")
        token = apply()
        verify("apply", True)
        for action in ("enable", "disable", "uninstall"):
            assert "待确认" in run(CLI, action, fail=True)
        run(CLI, "confirm", token)
        assert "运行中规则摘要一致" in run(CLI, "doctor")
        run("systemctl", "is-active", TIMER)
        live = run("nft", "-s", "list", "table", *TABLE.split())
        assert "ip6 saddr" in live and "ip saddr" in live
        state = (STATE / "state.json").read_bytes()
        broken = directory / "truncated.txt"
        broken.write_text(DB6.read_text().splitlines()[0])
        assert "IPv6" in run(CLI, "apply", *args[:-1], broken, fail=True)
        assert "IPv4" in run(CLI, "apply", *args[:3], broken, *args[4:], fail=True)
        assert state == (STATE / "state.json").read_bytes()
        assert live == run("nft", "-s", "list", "table", *TABLE.split())
        verify("dual-stack timer and rejection of either broken database", True)
        run(CLI, "restore")
        verify("atomic restore", True)
        policy["rules"][0]["ports"] = ["48000-48100"]
        upload.write_text(json.dumps(policy))
        trial = apply()
        record = json.loads((STATE / "state.json").read_text())["Pending"]
        deadline = record["Deadline"] / 1e9
        clock = lambda: time.clock_gettime(time.CLOCK_BOOTTIME)
        assert live != run("nft", "-s", "list", "table", *TABLE.split())
        run(CLI, "confirm", token, fail=True)
        run(CLI, "update")
        run(CLI, "reconcile")
        while clock() < deadline + 7 and json.loads((STATE / "state.json").read_text())["Pending"]:
            time.sleep(.04)
        elapsed = 60 + clock() - deadline
        assert 60 <= elapsed < 67
        assert live == run("nft", "-s", "list", "table", *TABLE.split())
        run(CLI, "confirm", trial, fail=True)
        verify(f"autonomous rollback after {elapsed:.3f}s", True)
        trial = apply()
        run(CLI, "confirm", trial)
        run(CLI, "rollback")
        assert live == run("nft", "-s", "list", "table", *TABLE.split())
        verify("manual rollback", True)
        single6 = dict(policy, ip_stack="ipv6", whitelist=[])
        upload.write_text(json.dumps(single6))
        run(CLI, "apply", "--policy", upload, "--input-v6", DB6)
        active6 = run("nft", "-s", "list", "table", *TABLE.split())
        assert "ip6 saddr" in active6 and "ip saddr" not in active6
        run(CLI, "rollback")
        assert live == run("nft", "-s", "list", "table", *TABLE.split())
        upload.write_text(json.dumps(policy))
        verify("IPv6 only and recovery of both families", True)
        # No address database or IP refresh timer should be required here.
        private = dict(policy, rules=[dict(policy["rules"][0], mode="whitelist-only", regions=[])])
        private["whitelist"] = [dict(address="2001:db8::9", enabled=True, comment="",
                                     scope="selected", rule_ids=[private["rules"][0]["id"]])]
        upload.write_text(json.dumps(private))
        assert not run(CLI, "timer", "--policy", upload)
        run(CLI, "check", "--policy", upload)
        private_id = run(CLI, "apply", "--policy", upload).split()[-1]
        run(CLI, "confirm", private_id)
        assert not (UNITS / TIMER).exists()
        assert not list((STATE / private_id).glob("ipv*.txt"))
        private_live = run("nft", "-s", "list", "table", *TABLE.split())
        assert "region_" not in private_live and "ip6 saddr" in private_live and "drop" in private_live
        run(CLI, "update")
        run(CLI, "rollback")
        run("systemctl", "is-active", TIMER)
        assert live == run("nft", "-s", "list", "table", *TABLE.split())
        upload.write_text(json.dumps(policy))
        verify("whitelist only, no database, refresh timer restored on rollback", True)
        # Pause only our timer while deliberately injecting faults.
        run("systemctl", "stop", MONITOR)
        run("nft", "add", "chain", *TABLE.split(), "drift")
        assert "运行中规则已变化" in run(CLI, "doctor", fail=True)
        assert "已变化" in run(CLI, "reconcile", fail=True)
        run("nft", "list", "chain", *TABLE.split(), "drift")
        run(CLI, "restore")
        run("nft", "delete", "table", *TABLE.split())
        assert "专用表丢失" in run(CLI, "doctor", fail=True)
        run("systemctl", "start", MONITOR)
        deadline = time.monotonic() + 75
        while TABLE not in run("nft", "list", "tables") and time.monotonic() < deadline:
            time.sleep(.25)
        assert live == run("nft", "-s", "list", "table", *TABLE.split())
        run(CLI, "doctor")
        verify("real timer repairs only missing table", True)
        run(CLI, "disable")
        run(CLI, "disable")
        assert not (UNITS / TIMER).exists()
        assert "停用" in run(CLI, "status")
        run("systemctl", "start", UPDATE)
        run("systemctl", "start", "geo-gate-reconcile.service")
        run("systemctl", "restart", RESTORE)
        verify("disable twice, real update and boot restore while disabled")
        apply()
        run(CLI, "rollback")
        verify("cancel trial while disabled")
        run(CLI, "enable")
        run(CLI, "enable")
        run("systemctl", "is-active", TIMER)
        assert live == run("nft", "-s", "list", "table", *TABLE.split())
        verify("offline enable twice and restore timer", True)
        saved = json.loads((STATE / "state.json").read_text())["Current"]
        run(CLI, "uninstall")
        clean(keep=True)
        assert json.loads((STATE / "state.json").read_text())["Current"] == saved
        assert (STATE / token / "ipv4.txt").read_bytes() == db.read_bytes()
        assert (STATE / token / "ipv6.txt").read_bytes() == DB6.read_bytes()
        verify("uninstall with data retained")
        run(*installer)
        run("systemctl", "restart", RESTORE)
        verify("reinstall remains disabled")
        run(CLI, "enable")
        verify("recover retained policy", True)
        extra = STATE / "unrelated.txt"
        extra.write_text("keep me")
        assert "取消清理" in run(CLI, "uninstall", "--purge", fail=True)
        assert extra.read_text() == "keep me"
        verify("purge stops before changing anything on unknown data", True)
        extra.unlink()
        run(CLI, "uninstall", "--purge")
        clean()
        verify("purge active installation")

        # Check both a collision detected at install and a later takeover.
        run(*installer)
        run("nft", "-f", "-", data=foreign)
        protected = run("nft", "-a", "list", "ruleset")
        preview = directory / "preview.nft"
        run(CLI, "generate", *args, "--output", preview)
        run("nft", "-f", preview, fail=True)
        run("nft", "-f", "-", data=f"delete chain {TABLE} geo_gate_owner_wrong\ndelete table {TABLE}\n",
            fail=True)
        single = ROOT / "apply_nft_geo.sh"
        if single.exists():
            run("bash", single, "--apply", "--city", "杭州", "--port", "45881",
                "--mode", "enforce", "--input", db, fail=True)
        for cmd in ([CLI, "apply", *args], [CLI, "disable"], installer):
            assert "归属" in run(*cmd, fail=True)
        assert "跳过外部" in run(CLI, "uninstall", "--purge")
        assert protected == run("nft", "-a", "list", "ruleset")
        assert "归属" in run(*installer, fail=True)
        clean()
        assert digest() == root_hash
        print("PASS same-name foreign table retained, WSL SHA256", digest())
        if single.exists():
            # Remove only the collision fixture created here in this fresh namespace.
            run("nft", "-f", "-", data=f"delete chain {TABLE} external\ndelete table {TABLE}\n")
            for mode in ("log-only", "enforce"):
                run("bash", single, "--apply", "--city", "杭州", "--port", "45881",
                    "--mode", mode, "--input", db)
            standalone = run("nft", "-a", "list", "table", *TABLE.split())
            assert "geo_gate_single" in standalone and "counter" in standalone
            assert run("nft", "-a", "list", "ruleset").replace(standalone, "").strip() == baseline.strip()
            assert "归属" in run(*installer, fail=True)
            print("PASS standalone replacement and mutual exclusion")
    finally:
        if CLI.is_file() and CLI.read_bytes() == BINARY.read_bytes():
            if json.loads((STATE / "state.json").read_text()).get("Pending"):
                run(CLI, "rollback")
            run(CLI, "uninstall", "--purge")
        conf.unlink(missing_ok=True)
        dropin.rmdir()
        run("systemctl", "daemon-reload")


if __name__ == "__main__":
    if (not __debug__ or sys.argv[1:] != ["--run"] or os.geteuid() != 0
            or "microsoft" not in os.uname().release.lower()
            or os.readlink("/proc/self/ns/net") == os.readlink("/proc/1/ns/net")
            or run("nft", "list", "tables").strip()):
        sys.exit("Requires disposable WSL2, root, a fresh network namespace and --run")
    clean()
    with tempfile.TemporaryDirectory(dir="/run", prefix="geo-gate-test-") as tmp:
        exercise(Path(tmp))
