"""Opt-in WSL2 traffic tests. Run each manager in a fresh mount + net namespace."""

import argparse
from contextlib import ExitStack, contextmanager, redirect_stdout
import io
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
from test_server import SAMPLE, EXAMPLE
from server import doctor, firewall, runtime
from server.rules import TABLE

HOST = "192.0.2.1"
ALLOWED, OTHER = "192.0.2.2", "192.0.2.3"
OPEN, CLOSED = 45881, 45882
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
    run("ip", "link", "set", "ggsrv", "up")
    for host in (ALLOWED, OTHER):
        run(*prefix, "ip", "addr", "add", host + "/24", "dev", "ggclient")
    run(*prefix, "ip", "link", "set", "ggclient", "up")
    for port in (OPEN, CLOSED):
        for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
            sock = socket.socket(socket.AF_INET, kind)
            sock.bind((HOST, port))
            if kind == socket.SOCK_STREAM:
                sock.listen()
            threading.Thread(target=listen, args=(sock,), daemon=True).start()

    def probe(ip, port, ok):
        result = run(*prefix, sys.executable, "-I", "-c", """
import socket, sys
src, host, port = sys.argv[1:]
for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
    with socket.socket(socket.AF_INET, kind) as sock:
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
""", ip, HOST, str(port))
        print(ip, port, "TCP/UDP", *result.split())
        assert result.split() == (["pass"] if ok else ["blocked"]) * 2
    return probe


def foreign_rules():
    rules = run("nft", "-s", "-n", "list", "ruleset")
    if firewall.exists(TABLE):
        own = run("nft", "-s", "-n", "list", "table", *TABLE.split())
        rules = rules.replace(own, "")
    return rules.strip()


def exercise(stack, args):
    probe = network(stack)
    probe(ALLOWED, CLOSED, True)
    reload_cmd = ufw() if args.manager == "ufw" else firewalld(stack, args.packages)
    probe(OTHER, OPEN, True)
    probe(ALLOWED, CLOSED, False)
    before = foreign_rules()
    runtime.STATE = ROOT / "state"
    runtime.TIMER = ROOT / "unused.timer"
    directory = runtime.STATE / "gen-coexist"
    directory.mkdir(parents=True, mode=0o700)
    policy = json.loads(EXAMPLE.read_text())
    policy["rules"] = policy["rules"][:1]
    policy["rules"][0].update(protocols=["tcp", "udp"], ports=[str(OPEN), str(CLOSED)], mode="enforce")
    policy["whitelist"] = [dict(address=ALLOWED, enabled=True, comment="")]
    policy["update"]["enabled"] = False
    db = ROOT / "ips"
    db.write_text(SAMPLE)
    runtime.build(policy, directory, db)
    runtime.commit(directory, [])
    runtime.deploy("enable")
    assert before == foreign_rules()
    with redirect_stdout(io.StringIO()) as summary:
        doctor.inspect_input(json.loads(run("nft", "-j", "-n", "list", "ruleset"))["nftables"], policy)
    print(summary.getvalue())
    assert args.manager in summary.getvalue().lower()
    for proto in ("tcp", "udp"):
        assert f"相同端口 {proto} {OPEN}" in summary.getvalue()
    probe(ALLOWED, OPEN, True)
    probe(OTHER, OPEN, False)
    probe(ALLOWED, CLOSED, False)
    assert before == foreign_rules()
    run(*reload_cmd)
    print("after manager reload, GeoGate present:", firewall.owned(runtime.STATE))
    reloaded = foreign_rules()
    runtime.deploy("reconcile")
    probe(ALLOWED, OPEN, True)
    probe(OTHER, OPEN, False)
    probe(ALLOWED, CLOSED, False)
    run("nft", "delete", "table", *TABLE.split())
    runtime.deploy("reconcile")
    assert reloaded == foreign_rules()
    probe(OTHER, OPEN, False)
    runtime.deploy("disable")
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
    run("mount", "-t", "tmpfs", "-o", "mode=755", "tmpfs", "/run")
    ROOT.mkdir(mode=0o700)
    with ExitStack() as stack:
        exercise(stack, args)
