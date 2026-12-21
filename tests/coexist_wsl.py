"""Opt-in WSL2 traffic tests. Run each manager in a fresh mount + net namespace."""

import argparse
from contextlib import ExitStack, contextmanager
import tempfile
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess as sp
import sys
import threading
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from lifecycle_wsl import CLI, BINARY, STATE, DB6, EXAMPLE, SAMPLE, TABLE, clean, digest

NET6 = "2001:db8:1::"
HOST = "192.0.2.1"
ALLOWED, OTHER = "192.0.2.2", "192.0.2.3"
OPEN, CLOSED, ONLY = 45881, 45882, 45883
ROOT = Path("/run/gg-test")


def run(*argv, data=None):
    return sp.check_output(argv, input=data, text=True, timeout=25).strip()


@contextmanager
def process(*cmd):
    child = sp.Popen(cmd)
    try:
        yield child
    finally:
        if child.poll() is None:
            child.terminate()
        child.wait(timeout=10)


def ufw():
    # Start with vendor defaults and private copies of all writable files.
    config = ROOT / "ufw"
    shutil.copytree("/etc/ufw", config)
    for name in ("ufw.conf", "user.rules", "user6.rules"):
        shutil.copyfile(Path("/usr/share/ufw") / name, config / name)
    (config / "sysctl.conf").write_text("")
    shutil.copyfile("/etc/default/ufw", ROOT / "defaults")
    run("mount", "--bind", config, "/etc/ufw")
    run("mount", "--bind", ROOT / "defaults", "/etc/default/ufw")
    assert os.path.samefile(config, "/etc/ufw")
    run("ufw", "default", "deny", "incoming")
    for proto in ("tcp", "udp"):
        run("ufw", "allow", f"{OPEN}/{proto}")
        run("ufw", "allow", f"{ONLY}/{proto}")
        run("ufw", "deny", f"{CLOSED}/{proto}")
    run("ufw", "--force", "enable")
    print(run("ufw", "version").splitlines()[0], run("ufw", "status").splitlines()[0])
    return ["ufw", "reload"]


def firewalld(stack, packages):
    if packages:
        lib = packages / "usr/lib"
        os.environ.update(PATH=f"{packages}/usr/sbin:{packages}/usr/bin:" + os.environ["PATH"],
                          PYTHONPATH=str(lib / "python3/dist-packages"),
                          LD_LIBRARY_PATH=str(lib / "x86_64-linux-gnu"),
                          GI_TYPELIB_PATH=str(lib / "x86_64-linux-gnu/girepository-1.0"))
    base = packages or Path("/")
    config = ROOT / "firewalld"
    shutil.copytree(base / "etc/firewalld", config)
    conf = config / "firewalld.conf"
    conf.write_text(conf.read_text().replace("IPv6_rpfilter=yes", "IPv6_rpfilter=no"))
    address = "unix:path=/run/gg-bus"
    os.environ.update(DBUS_SYSTEM_BUS_ADDRESS=address, XDG_RUNTIME_DIR=str(ROOT))
    stack.enter_context(process("dbus-daemon", "--session", "--nofork", "--address=" + address))
    for _ in range(100):
        if Path("/run/gg-bus").exists():
            break
        time.sleep(.05)
    stack.enter_context(process("firewalld", "--nofork", "--nopid", "--log-file=/run/fw.log",
                                f"--system-config={config}", f"--default-config={base / 'usr/lib/firewalld'}"))
    for _ in range(50):
        if sp.run(["firewall-cmd", "--state"], capture_output=True, timeout=10).returncode == 0:
            break
        time.sleep(.1)
    print("firewalld", run("firewall-cmd", "--version"), run("firewall-cmd", "--state"))
    for proto in ("tcp", "udp"):
        run("firewall-cmd", "--permanent", f"--add-port={OPEN}/{proto}")
        run("firewall-cmd", "--permanent", f"--add-port={ONLY}/{proto}")
    run("firewall-cmd", "--reload")
    assert "inet firewalld" in run("nft", "list", "tables")
    return ["firewall-cmd", "--reload"]


def listen(sock):
    with sock:
        while True:
            if sock.type == socket.SOCK_STREAM:
                connection, _ = sock.accept()
                with connection:
                    connection.sendall(b"ok")
            else:
                _, peer = sock.recvfrom(4)
                sock.sendto(b"ok", peer)


def network(stack):
    peer = stack.enter_context(process("unshare", "--net", "sleep", "180"))
    for _ in range(100):
        if os.readlink(f"/proc/{peer.pid}/ns/net") != os.readlink("/proc/self/ns/net"):
            break
        time.sleep(.02)
    else:
        raise RuntimeError("client namespace failed")
    prefix = ["nsenter", "-t", str(peer.pid), "-n", "--"]
    run("ip", "link", "add", "ggsrv", "type", "veth", "peer", "name", "ggclient")
    run("ip", "link", "set", "ggclient", "netns", str(peer.pid))
    run("ip", "addr", "add", HOST + "/24", "dev", "ggsrv")
    run("ip", "-6", "addr", "add", NET6 + "1/64", "dev", "ggsrv", "nodad")
    run("ip", "link", "set", "ggsrv", "up")
    for i in range(2, 9):
        run(*prefix, "ip", "-6", "addr", "add", NET6 + str(i) + "/64", "dev", "ggclient", "nodad")
    for host in (f"192.0.2.{n}" for n in range(2, 9)):
        run(*prefix, "ip", "addr", "add", host + "/24", "dev", "ggclient")
    run(*prefix, "ip", "link", "set", "ggclient", "up")
    for host, family in ((HOST, socket.AF_INET), (NET6 + "1", socket.AF_INET6)):
        for port in (OPEN, CLOSED, ONLY):
            for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
                sock = socket.socket(family, kind)
                sock.bind((host, port))
                if kind == socket.SOCK_STREAM:
                    sock.listen()
                threading.Thread(target=listen, args=(sock,), daemon=True).start()

    def probe(ip, port, ok):
        result = run(*prefix, sys.executable, "-I", "-c", """
import socket, sys
src, host, port = sys.argv[1:]
for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
    with socket.socket(socket.AF_INET6 if ":" in src else socket.AF_INET, kind) as sock:
        sock.settimeout(.5)
        sock.bind((src, 0))
        try:
            sock.connect((host, int(port)))
            if kind == socket.SOCK_DGRAM:
                sock.send(b"?")
            assert sock.recv(4) == b"ok"
            print("pass")
        except (socket.timeout, ConnectionRefusedError, ConnectionResetError):
            print("blocked")
        except OSError as exc:
            if exc.errno not in (13, 113):
                raise
            print("blocked")
""", ip, NET6 + "1" if ":" in ip else HOST, str(port))
        print(ip, port, "TCP/UDP", *result.split())
        assert result.split() == (["pass"] if ok else ["blocked"]) * 2
    return probe


def foreign_rules():
    rules = run("nft", "-s", "-n", "list", "ruleset")
    if TABLE in run("nft", "list", "tables"):
        own = run("nft", "-s", "-n", "list", "table", *TABLE.split())
        rules = rules.replace(own, "")
    return rules.strip()


def exercise(stack, args):
    probe = network(stack)
    probe(ALLOWED, CLOSED, True)
    probe(NET6 + "2", CLOSED, True)
    reload_cmd = ufw() if args.manager == "ufw" else firewalld(stack, args.packages)
    probe(OTHER, OPEN, True)
    probe(ALLOWED, CLOSED, False)
    probe(NET6 + "3", OPEN, True)
    probe(NET6 + "2", CLOSED, False)
    probe(NET6 + "4", ONLY, True)
    probe("192.0.2.4", ONLY, True)
    before = foreign_rules()
    run(CLI, "enable")
    assert before == foreign_rules()
    # /run in this child is a private tmpfs without the system systemd bus.
    diag = sp.run([CLI, "doctor"], capture_output=True, text=True, timeout=15)
    summary = diag.stdout
    print(summary)
    assert "运行中规则摘要一致" in summary, diag.stderr
    assert args.manager in summary.lower()
    for proto in ("tcp", "udp"):
        assert f"相同端口 {proto} {OPEN}" in summary
    probe(ALLOWED, OPEN, True)
    probe("192.0.2.4", OPEN, True)
    probe("192.0.2.5", OPEN, True)
    probe("192.0.2.6", OPEN, False)
    probe(OTHER, OPEN, False)
    probe(ALLOWED, CLOSED, False)
    assert before == foreign_rules()
    # Global allow, reserved, first/last city IP, unknown city, rule-only allow.
    for host, ok in [(2, True), (3, False), (4, True), (5, True), (6, False), (7, True)]:
        probe(NET6 + str(host), OPEN, ok)
    probe(NET6 + "2", CLOSED, False)
    # Only rule: global passes, city alone fails, selected grants stay scoped.
    for net in ("192.0.2.", NET6):
        probe(net + "7", OPEN, True)
        probe(net + "8", OPEN, True)
        for n, ok in [(2, True), (3, False), (4, False), (6, True), (7, False), (8, True)]:
            probe(net + str(n), ONLY, ok)
    run(*reload_cmd)
    print("after manager reload, GeoGate present:", TABLE in run("nft", "list", "tables"))
    reloaded = foreign_rules()
    run(CLI, "reconcile")
    probe(ALLOWED, OPEN, True)
    probe(OTHER, OPEN, False)
    probe(ALLOWED, CLOSED, False)
    probe(NET6 + "4", OPEN, True)
    probe(NET6 + "3", OPEN, False)
    probe(NET6 + "4", ONLY, False)
    probe("192.0.2.6", ONLY, True)
    run("nft", "delete", "table", *TABLE.split())
    run(CLI, "reconcile")
    assert reloaded == foreign_rules()
    probe(OTHER, OPEN, False)
    probe(NET6 + "3", OPEN, False)
    probe(NET6 + "7", ONLY, False)
    run(CLI, "disable")
    probe(NET6 + "4", ONLY, True)
    probe(NET6 + "3", OPEN, True)
    probe(NET6 + "2", CLOSED, False)
    assert reloaded == foreign_rules()
    probe(OTHER, OPEN, True)
    probe(ALLOWED, CLOSED, False)
    print("PASS", args.manager, "reload, recovery, disable, original rules intact")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("manager", choices=("ufw", "firewalld"))
    parser.add_argument("--packages", type=Path)
    args = parser.parse_args()
    if (not __debug__ or os.geteuid() != 0 or "microsoft" not in os.uname().release.lower()
            or any(os.readlink(f"/proc/self/ns/{ns}") == os.readlink(f"/proc/1/ns/{ns}")
                   for ns in ("net", "mnt"))
            or run("nft", "list", "tables") or run("findmnt", "-n", "-o", "PROPAGATION", "/") != "private"):
        sys.exit("Requires WSL2 root and fresh private network and mount namespaces")
    if os.environ.get("GEOGATE_TEST_CHILD") == "1":
        run("mount", "-t", "tmpfs", "-o", "mode=755", "tmpfs", "/run")
        ROOT.mkdir(mode=0o700)
        with ExitStack() as stack:
            exercise(stack, args)
    else:
        clean()
        baseline = digest()
        override = Path("/run/systemd/system/geo-gate-.service.d")
        override.mkdir()
        conf = override / "network.conf"
        conf.write_text(f"[Service]\nNetworkNamespacePath=/proc/{os.getpid()}/ns/net\n")
        try:
            run(BINARY, "install")
            with tempfile.TemporaryDirectory(dir="/run") as tmp:
                policy = json.loads(EXAMPLE.read_text())
                policy["rules"] = policy["rules"][:1]
                policy["rules"][0].update(protocols=["tcp", "udp"], ports=[f"{OPEN}-{CLOSED}"], mode="enforce")
                policy["whitelist"] = [dict(address=ALLOWED, enabled=True, comment="")]
                policy["ip_stack"] = "dual"
                policy["whitelist"].append(dict(address=NET6 + "2", enabled=True, comment=""))
                geo = policy["rules"][0]["id"]
                policy["rules"].append(dict(id="private", name="Private", protocols=["tcp", "udp"],
                                            ports=[str(ONLY)], mode="whitelist-only", regions=[], enabled=True))
                for net in ("192.0.2.", NET6):
                    for n, ids in [(3, ["private"]), (6, ["private"]), (7, [geo]), (8, [geo, "private"])]:
                        policy["whitelist"].append(dict(address=net + str(n), enabled=n != 3,
                                                        scope="selected", rule_ids=ids, comment=""))
                policy["update"]["enabled"] = False
                db = Path(tmp) / "ips"
                db.write_text(SAMPLE.replace("1.1.12.0|255.255.255.255",
                    "1.1.12.0|192.0.2.3|Reserved|0|0|0|0\n"
                    "192.0.2.4|192.0.2.5|中国|浙江省|杭州市|电信|CN\n"
                    "192.0.2.6|255.255.255.255"))
                upload = Path(tmp) / "policy.json"
                upload.write_text(json.dumps(policy))
                token = run(CLI, "apply", "--policy", upload, "--input", db, "--input-v6", DB6).split()[-1]
                run(CLI, "confirm", token)
                run(CLI, "disable")
            sp.run(["unshare", "--mount", "--propagation", "private", sys.executable,
                    "-I", "-B", "-u", __file__, *sys.argv[1:]],
                   check=True, env=dict(os.environ, GEOGATE_TEST_CHILD="1"))
        finally:
            if CLI.is_file() and CLI.read_bytes() == BINARY.read_bytes():
                if json.loads((STATE / "state.json").read_text()).get("Pending"):
                    run(CLI, "rollback")
                run(CLI, "uninstall", "--purge")
            conf.unlink()
            override.rmdir()
            run("systemctl", "daemon-reload")
        clean()
        assert digest() == baseline
