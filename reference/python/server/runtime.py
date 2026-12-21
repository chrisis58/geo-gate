"""Linux deployments, scheduled updates and supervised rollback."""

import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from urllib.request import urlopen

from extract_city_cidrs import SOURCES, write_atomic
from . import firewall, guard
from .policy import active_rules, load_policy, require
from .rules import EMPTY, render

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


def verify_timer():
    require(not TIMER.is_symlink() and (not TIMER.exists() or
            TIMER.read_text(encoding="utf-8").startswith(
                "[Unit]\nDescription=Refresh GeoGate address database and firewall\n")),
            f"定时器文件已被占用：{TIMER}")


def set_timer(text):
    verify_timer()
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
    write_atomic(directory / "rules.sha256", sha256(directory / "rules.nft") + "\n")
    print(stats)
    return directory / "rules.nft"


def snapshot(path):
    data = path.read_bytes()
    if path.name == "rules.nft":
        expected = path.with_suffix(".sha256").read_text(encoding="ascii").strip()
        require(hashlib.sha256(data).hexdigest() == expected, "规则快照校验失败，拒绝加载")
    return data.decode("utf-8")


def check(path):
    firewall.transaction(STATE, snapshot(path), check=True)


def activate(path):
    text = snapshot(path)
    firewall.transaction(STATE, text)
    # A failed diagnostic read after an atomic commit must not turn that
    # successful kernel change into an apparent deployment failure.
    try:
        if text != EMPTY:
            write_atomic(STATE / "live.sha256", firewall.fingerprint() + "\n")
    except (OSError, subprocess.SubprocessError) as exc:
        print(f"无法记录运行中规则摘要，请执行 geoctl doctor：{exc}", file=sys.stderr)


@contextmanager
def locked():
    import fcntl
    require(not STATE.is_symlink(), "拒绝使用符号链接作为部署目录")
    STATE.mkdir(mode=0o700, parents=True, exist_ok=True)
    require(STATE.stat().st_uid == os.geteuid() and not (STATE.stat().st_mode & 0o022),
            "部署目录所有者或权限不安全")
    with (STATE / "lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        require(os.path.samestat(os.fstat(lock.fileno()), (STATE / "lock").stat()),
                "部署目录已更换，请重新执行")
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


def commit(candidate, old):
    history = [candidate] + old[:1]
    write_atomic(STATE / "versions.json", json.dumps([d.name for d in history]) + "\n")
    for stale in old[1:]:
        if stale not in history:
            shutil.rmtree(stale, ignore_errors=True)


def publish(candidate, old, schedule):
    """Immediate publication only for refresh or a previously approved version."""
    rules = candidate / "rules.nft"
    check(rules)
    old_timer = TIMER.read_text(encoding="utf-8") if schedule and TIMER.exists() else ""
    try:
        if schedule:
            set_timer(timer_text(load_policy(candidate / "policy.json")))
        activate(rules)
        try:
            commit(candidate, old)
        except OSError:
            activate(old[0] / "rules.nft")
            raise
    except Exception:
        if schedule:
            set_timer(old_timer)
        raise
    print("已生效", candidate.name)


def pending(old):
    """Called under lock. A committed manifest wins if confirm was interrupted."""
    record = guard.read(STATE)
    if record and old and old[0].name == record["id"]:
        (STATE / "disabled").unlink(missing_ok=True)
        (STATE / "pending.json").unlink()
        return None
    return record


def revert(record):
    directory = STATE / record["id"]
    # Keep pending.json until restoration succeeds. systemd can retry on failure.
    activate(directory / "fallback.nft")
    if "old_timer" in record:
        set_timer(record["old_timer"])
    (STATE / "pending.json").unlink()
    shutil.rmtree(directory, ignore_errors=True)
    print("已撤销未确认策略，恢复试用前规则", record["id"])


def trial(candidate, old):
    check(candidate / "rules.nft")
    fallback = candidate / "fallback.nft"
    if old and not disabled():
        write_atomic(fallback, snapshot(old[0] / "rules.nft"))
    else:
        write_atomic(fallback, EMPTY)
    check(fallback)
    # Deadline zero means the applying process died before recording success.
    # The separate worker must acquire the same lock before it can revert.
    record = {"id": candidate.name, "boot": guard.boot(), "deadline": 0}
    guard.write(STATE, record)
    try:
        guard.launch(candidate)
    except BaseException:
        (STATE / "pending.json").unlink()
        raise
    try:
        activate(candidate / "rules.nft")
        record["deadline"] = guard.now() + guard.SECONDS
        guard.write(STATE, record)
    except BaseException:
        revert(record)
        raise
    print(f"策略 {candidate.name} 已临时生效。")
    print(f"请在 {guard.SECONDS} 秒内执行以下命令确认，超时未确认将自动回滚。\n")
    print("sudo /usr/local/sbin/geoctl confirm", candidate.name)


def confirm(record, old, token):
    require(record is not None, "没有待确认策略")
    require(record["id"] == token, "版本号不匹配，请用 geoctl status 查看待确认版本")
    candidate = STATE / token
    policy = load_policy(candidate / "policy.json")
    schedule = timer_text(policy)
    require(firewall.owned(STATE) == bool(active_rules(policy)),
            "试用期间专用表状态已改变，拒绝确认")
    if guard.remaining(record) <= 0:
        revert(record)
        raise ValueError("确认已超时，已恢复试用前规则")
    # A crash while reconfiguring systemd must also undo the schedule.
    record["old_timer"] = TIMER.read_text(encoding="utf-8") if TIMER.exists() else ""
    guard.write(STATE, record)
    try:
        set_timer(schedule)
        commit(candidate, old)
    except Exception:
        if candidate not in versions():
            revert(record)
        raise
    (STATE / "disabled").unlink(missing_ok=True)
    (STATE / "pending.json").unlink()
    (candidate / "fallback.nft").unlink(missing_ok=True)
    (candidate / "watch.ready").unlink(missing_ok=True)
    print("已确认策略并同步更新计划", token)


def watch(token):
    record = guard.read(STATE)
    if not record or record["id"] != token:
        return
    (STATE / token / "watch.ready").touch()
    while True:
        # Sleep outside the lock. A late worker must never undo a later apply.
        record = guard.read(STATE)
        if not record or record["id"] != token:
            return
        wait = guard.remaining(record)
        if wait > 0:
            time.sleep(min(wait, 1))
            continue
        with locked():
            record = pending(versions())
            if not record or record["id"] != token:
                return
            if guard.remaining(record) <= 0:
                revert(record)
                return


def disabled():
    return (STATE / "disabled").exists()


def disable():
    """Persist the stop across restore, updates, reboot and reinstallation."""
    firewall.owned(STATE)
    was_disabled = disabled()
    previous = TIMER.read_text(encoding="utf-8") if TIMER.exists() else ""
    write_atomic(STATE / "disabled", "disabled\n")
    try:
        set_timer("")
        firewall.transaction(STATE, EMPTY)
    except Exception:
        if not was_disabled:
            (STATE / "disabled").unlink(missing_ok=True)
        if previous:
            set_timer(previous)
        raise
    print("已停用地域限制和定时更新，保留已确认策略")


def enable(current):
    policy = load_policy(current / "policy.json")
    require(active_rules(policy), "已确认策略没有启用规则，请用 apply 部署有效策略")
    if not disabled() and firewall.owned(STATE):
        print("地域限制已启用")
        return
    rules = current / "rules.nft"
    check(rules)
    activate(rules)
    try:
        set_timer(timer_text(policy))
        (STATE / "disabled").unlink(missing_ok=True)
    except Exception:
        if disabled():
            firewall.transaction(STATE, EMPTY)
            set_timer("")
        raise
    print("已恢复已确认策略及其更新计划", current.name)


def reconcile(current, policy):
    """Under lock, restore a missing table, never overwrite a changed one."""
    if not active_rules(policy):
        return
    rules = current / "rules.nft"
    snapshot(rules)
    if firewall.owned(STATE):
        expected = (STATE / "live.sha256").read_text(encoding="ascii").strip()
        require(firewall.fingerprint() == expected,
                "运行中规则已变化，请核查后执行 geoctl restore")
        return
    check(rules)
    activate(rules)
    print("已离线恢复丢失的专用表", current.name)


def deploy(action, policy_path=None, local=None, token=None, purge=False):
    """Serialise operator actions, timed refresh and timeout recovery."""
    os.umask(0o077)
    with locked():
        old = versions()
        record = pending(old)
        if action == "reconcile":
            if not record and old and not disabled():
                reconcile(old[0], load_policy(old[0] / "policy.json"))
            return
        if action == "confirm":
            confirm(record, old, token)
            return
        if action in ("uninstall", "disable", "enable"):
            require(not record, "存在待确认策略，请先 confirm 或 rollback")
            if action == "uninstall":
                from .installation import uninstall
                uninstall(purge)
            elif action == "disable":
                disable()
            else:
                require(old, "没有已确认策略，请先 apply")
                enable(old[0])
            return
        if record:
            if action in ("restore", "rollback") or guard.remaining(record) <= 0:
                revert(record)
                if action == "apply":
                    raise ValueError("上次试用已过期并撤销，本次尚未部署，请重新运行 apply")
                return
            if action == "update":
                print("等待人工确认，本次更新跳过")
                return
            raise ValueError("已有待确认策略，请先 confirm 或 rollback")
        if disabled() and action != "apply":
            if action in ("restore", "update"):
                print("GeoGate 已停用，跳过")
                return
            raise ValueError("已停用，请先 enable 或 apply")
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
        if updating:
            reconcile(old[0], policy)
            if not calendar(policy):
                print("未启用更新或没有启用规则，跳过")
                return
        else:
            firewall.owned(STATE)
        candidate = Path(tempfile.mkdtemp(dir=STATE, prefix="gen-"))
        try:
            if not build(policy, candidate, local, previous=old[0] if updating else None):
                print("地址库未变化，保留现有规则与计数器")
                return
            if updating:
                publish(candidate, old, False)
            else:
                trial(candidate, old)
        finally:
            record = guard.read(STATE)
            if candidate not in versions() and (not record or record["id"] != candidate.name):
                shutil.rmtree(candidate, ignore_errors=True)
