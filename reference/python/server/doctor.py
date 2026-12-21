"""Read-only diagnostics. Never run deploy(), acquire a writer lock or start units."""

from collections import defaultdict
import json
import re
import shlex
import shutil
import subprocess
import sys

from . import firewall, guard, runtime
from .installation import LINK, MONITOR
from .policy import active_rules, load_policy, port_ranges, require
from .rules import TABLE


def command(*args):
    return subprocess.run(args, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          encoding="utf-8", timeout=15).stdout.strip()


def spans(value):
    if type(value) is int:
        yield value, value
    elif isinstance(value, dict):
        if "range" in value and all(type(n) is int for n in value["range"]):
            yield tuple(value["range"])
        for member in value.get("set", []):
            yield from spans(member)


def ufw_ports(name, ports):
    # iptables-nft may expose --dport as an opaque {"xt": null} expression.
    program = "ip6tables" if name.startswith("ufw6-") else "iptables"
    try:
        listing = command(program, "-S", name)
    except (OSError, subprocess.SubprocessError):
        print(f"[注意] 无法展开 {name}，请检查 UFW 端口规则")
        return
    for line in listing.splitlines():
        args = shlex.split(line)
        options = dict(zip(args, args[1:]))
        proto = options.get("-p")
        for port in options.get("--dport", options.get("--dports", "")).split(","):
            if not re.fullmatch(r"\d+(:\d+)?", port):
                continue
            span = list(map(int, port.split(":")))
            if any(a <= span[-1] and span[0] <= b for a, b in ports.get(proto, [])):
                print(f"[注意] UFW {name} 涉及相同端口 {proto} {port}，动作 {options.get('-j', '未知')}")


def inspect_input(objects, policy):
    """Walk other input chains and jumps. Port overlaps are hints, not verdicts."""
    ports = defaultdict(list)
    for rule in active_rules(policy) if policy else []:
        for proto in rule["protocols"]:
            ports[proto].extend(port_ranges(rule["ports"]))
    todo, visited, managers = [], set(), set()
    rules = defaultdict(list)
    for obj in objects:
        entry = obj.get("chain") or obj.get("rule")
        if not entry:
            continue
        family, table = entry["family"], entry["table"]
        if f"{family} {table}" == TABLE:
            continue
        if table == "firewalld":
            managers.add("firewalld")
        if "rule" in obj:
            rules[family, table, entry["chain"]].append(entry["expr"])
            continue
        name = entry["name"]
        if name.startswith(("ufw-", "ufw6-")):
            managers.add("UFW")
        if entry.get("hook") == "input":
            todo.append((family, table, name))
            default = entry.get("policy", "accept")
            label = "注意" if default == "drop" else "信息"
            print(f"[{label}] 其他入站链 {family} {table} {name} 优先级 {entry['prio']} 默认 {default}")
    print("[信息] 内核规则特征", "、".join(sorted(managers)) or "未识别 UFW 或 firewalld")
    while todo:
        family, table, name = todo.pop()
        if (family, table, name) in visited:
            continue
        visited.add((family, table, name))
        if ports and name in ("ufw-user-input", "ufw6-user-input"):
            ufw_ports(name, ports)
            continue
        for expr in rules[family, table, name]:
            for item in expr:
                for jump in ("jump", "goto"):
                    if jump in item:
                        todo.append((family, table, item[jump]["target"]))
                match = item.get("match", {})
                left = match.get("left")
                payload = left.get("payload", {}) if isinstance(left, dict) else {}
                proto = payload.get("protocol")
                if payload.get("field") != "dport" or not ports.get(proto):
                    continue
                for lo, hi in spans(match["right"]):
                    if any(a <= hi and lo <= b for a, b in ports[proto]):
                        print(f"[注意] {family} {table} {name} 涉及相同端口 {proto} {lo}-{hi}，请核查条件和动作")


def diagnose():
    errors = []

    def report(reason):
        errors.append(reason)
        print("[异常]", reason)

    print("[信息] Python", sys.version.split()[0], sys.platform)
    if sys.platform != "linux" or sys.version_info < (3, 9):
        report("需要 Linux 和 Python 3.9+")
    for tool in ("nft", "systemctl", "systemd-run"):
        if not shutil.which(tool):
            report(f"找不到 {tool}")
    try:
        print("[信息]", command("nft", "--version"))
        print("[信息] systemd", command("systemctl", "show", "--property=SystemState", "--value"))
    except (OSError, subprocess.SubprocessError) as exc:
        report(f"无法查询运行环境：{exc}")
    installed = LINK.is_file()
    if not installed:
        print("[注意] 未检测到已安装的 geoctl，无法自动恢复")
    policy = None
    try:
        history = runtime.versions()
        pending = guard.read(runtime.STATE)
        stopped = runtime.disabled()
        if history:
            policy = load_policy(history[0] / "policy.json")
            runtime.snapshot(history[0] / "rules.nft")
            print("[正常] 本地快照", history[0].name, "有效规则", len(active_rules(policy)))
        else:
            print("[信息] 尚无已确认策略")
        if stopped:
            print("[信息] 已停用")
        if pending:
            print("[注意] 策略待确认", pending["id"], "暂停自动修复")
        present = firewall.owned(runtime.STATE)
        print("[信息]", TABLE, "本机管理" if present else "不存在")
        if not pending:
            expected = bool(policy and active_rules(policy) and not stopped)
            require(not expected or present, "专用表丢失，可执行 geoctl reconcile")
            require(expected or not present, "当前应无专用表，请检查停用状态")
            if present:
                saved = (runtime.STATE / "live.sha256").read_text(encoding="ascii").strip()
                require(saved == firewall.fingerprint(), "运行中规则与加载时不同，请核查后执行 geoctl restore")
                print("[正常] 运行中规则摘要一致")
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        report(str(exc))
    try:
        objects = json.loads(command("nft", "-j", "-n", "list", "ruleset"))["nftables"]
        inspect_input(objects, policy)
    except (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError) as exc:
        report(f"读取 nftables 失败，请检查权限和内核支持：{exc}")
    if installed:
        checks = [("is-enabled", "geo-gate-restore.service"),
                  ("is-enabled", MONITOR), ("is-active", MONITOR)]
        if policy and not runtime.disabled() and runtime.calendar(policy):
            checks.append(("is-active", runtime.TIMER.name))
        for operation, unit in checks:
            try:
                print("[正常]", unit, command("systemctl", operation, unit))
            except (OSError, subprocess.SubprocessError):
                report(f"systemctl {operation} {unit} 未通过")
    return int(bool(errors))
