"""Stateful operations. Only explicit Linux deployment commands call activate()."""

import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
from contextlib import contextmanager
from urllib.request import urlopen

from extract_city_cidrs import SOURCES, write_atomic
from .policy import active_rules, load_policy, require
from .rules import RESET, render

STATE = Path("/var/lib/geo-gate")
TIMER = Path("/etc/systemd/system/geo-gate-update.timer")


def calendar(policy):
    u = policy["update"]
    if not u["enabled"] or not active_rules(policy):
        return ""
    day = "Mon " if u["frequency"] == "weekly" else ""
    return f'{day}*-*-* {u["time"]}:00'


def timer_text(policy):
    when = calendar(policy)
    if not when:
        return ""
    return f"""[Unit]
Description=Refresh GeoGate address database and firewall

[Timer]
OnCalendar={when}
Persistent=true
AccuracySec=1min
Unit=geo-gate-update.service

[Install]
WantedBy=timers.target
"""


def set_timer(text):
    def ctl(*args):
        subprocess.run(["systemctl", *args], check=True, timeout=90)

    if not text:
        if TIMER.exists():
            ctl("disable", "--now", TIMER.name)
            TIMER.unlink()
            ctl("daemon-reload")
        return
    write_atomic(TIMER, text)
    TIMER.chmod(0o644)
    ctl("daemon-reload")
    ctl("enable", TIMER.name)
    ctl("restart", TIMER.name)


def fetch(source, path):
    with urlopen(SOURCES[source], timeout=60) as stream, path.open("wb") as out:
        require(stream.geturl().startswith("https://"), "数据源重定向至非 HTTPS 地址")
        while True:
            chunk = stream.read(256 * 1024)
            if not chunk:
                break
            require(out.tell() + len(chunk) <= 128 * 1024 * 1024, "下载超出 128 MiB 上限")
            out.write(chunk)


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(256 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def build(policy, directory, local=None, strict=True, previous=None):
    """Produce a self-contained generation before touching the live firewall."""
    write_atomic(directory / "policy.json", json.dumps(policy, ensure_ascii=False, indent=2) + "\n")
    db = directory / "ipv4.txt"
    if active_rules(policy):
        if local is None:
            fetch(policy["update"]["source"], db)
            strict = True
        else:
            shutil.copyfile(local, db)
        if previous and (previous / db.name).exists() and sha256(db) == sha256(previous / db.name):
            return None
    text, stats = render(policy, db, strict)
    write_atomic(directory / "rules.nft", text)
    print(stats)
    return directory / "rules.nft"


def check(path):
    subprocess.run(["nft", "-c", "-f", str(path)], check=True)


def activate(path):
    subprocess.run(["nft", "-f", str(path)], check=True)


@contextmanager
def locked():
    import fcntl
    STATE.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (STATE / "lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def versions():
    manifest = STATE / "versions.json"
    if not manifest.exists():
        return []
    names = json.loads(manifest.read_text(encoding="utf-8"))
    require(isinstance(names, list) and 1 <= len(names) <= 2 and
            all(isinstance(n, str) and re.fullmatch(r"gen-[a-z0-9_]+", n) for n in names),
            "本地版本清单损坏")
    return [STATE / name for name in names]


def publish(candidate, old, schedule):
    """Single kernel transaction, then publish the manifest; undo if disk commit fails."""
    rules = candidate / "rules.nft"
    check(rules)
    old_timer = TIMER.read_text(encoding="utf-8") if schedule and TIMER.exists() else ""
    policy = load_policy(candidate / "policy.json")
    history = [candidate] + old[:1]
    manifest = json.dumps([d.name for d in history]) + "\n"
    fallback = STATE / "remove.nft"
    if not old:
        write_atomic(fallback, RESET)
        check(fallback)
    try:
        if schedule:
            set_timer(timer_text(policy))
        activate(rules)
        try:
            write_atomic(STATE / "versions.json", manifest)
        except OSError:
            activate(old[0] / "rules.nft" if old else fallback)
            raise
    except Exception:
        if schedule:
            set_timer(old_timer)
        raise
    for stale in old[1:]:
        if stale not in history:
            shutil.rmtree(stale, ignore_errors=True)
    print("已生效", candidate.name)
    if schedule:
        print("定时更新", calendar(policy) or "已关闭")


def deploy(action, policy_path=None, local=None):
    """Serialise apply, update, restore and rollback across timer and operator."""
    os.umask(0o077)
    with locked():
        old = versions()
        require(old or action == "apply", "没有已生效策略，请先执行 apply")
        if action == "restore":
            rules = old[0] / "rules.nft"
            check(rules)
            activate(rules)
            return
        if action == "rollback":
            require(len(old) > 1, "没有上一成功版本")
            publish(old[1], old, True)
            return
        updating = action == "update"
        policy = load_policy(old[0] / "policy.json" if updating else policy_path)
        if updating and not calendar(policy):
            print("未启用更新或没有启用规则，跳过")
            return
        candidate = Path(tempfile.mkdtemp(dir=STATE, prefix="gen-"))
        try:
            if not build(policy, candidate, local, previous=old[0] if updating else None):
                print("地址库未变化，保留现有规则与计数器")
                return
            publish(candidate, old, not updating)
        finally:
            if candidate not in versions():
                shutil.rmtree(candidate, ignore_errors=True)
