"""Install and remove only GeoGate's own files and systemd units."""

import os
from pathlib import Path
import re
import shutil
import subprocess

from extract_city_cidrs import write_atomic
from . import firewall, guard, runtime
from .policy import require

SOURCE = Path(__file__).resolve().parents[1]
BASE = Path("/opt/geo-gate")
LINK = Path("/usr/local/sbin/geoctl")
STAMP = Path("/var/lib/systemd/timers/stamp-geo-gate-update.timer")
MONITOR = "geo-gate-reconcile.timer"
SERVICES = ("geo-gate-restore.service", "geo-gate-update.service", "geo-gate-reconcile.service", MONITOR)
FILES = ("geoctl", "extract_city_cidrs.py", "IP2REGION-LICENSE.txt",
         "server/regions.json", "server/AREA-LICENSE.txt",
         *(f"server/{part}.py" for part in (
             "__init__", "__main__", "doctor", "firewall", "guard", "installation", "policy", "rules", "runtime")),
         *(f"server/systemd/{name}" for name in SERVICES))


def ctl(*args):
    subprocess.run(["systemctl", *args], check=True, timeout=90)


def verify_paths(installed):
    require(os.geteuid() == 0, "请使用 root")
    for path in (BASE, BASE / "server", BASE / "server/systemd", runtime.STATE):
        require(not path.is_symlink(), f"拒绝使用符号链接目录 {path}")
        if path.exists():
            info = path.stat()
            require(info.st_uid == 0 and not (info.st_mode & 0o022),
                    f"目录所有者或权限不安全：{path}")
    if installed:
        require(LINK.is_symlink() and os.readlink(LINK) == str(BASE / "geoctl")
                and (BASE / "server/installation.py").is_file(), "无法确认安装归属")
    else:
        require(not LINK.exists() and not LINK.is_symlink(), f"{LINK} 已被占用")
        require(not BASE.exists() or not any(BASE.iterdir()), f"{BASE} 已被占用")
    for name in SERVICES:
        path = runtime.TIMER.parent / name
        if path.is_symlink() or path.exists():
            require(installed and not path.is_symlink() and
                    path.read_bytes() == (BASE / "server/systemd" / name).read_bytes(),
                    f"服务文件已被修改或占用：{path}")
    runtime.verify_timer()


def install():
    require(SOURCE != BASE, "请从解压目录安装")
    verify_paths((BASE / "server/installation.py").is_file())
    firewall.owned(runtime.STATE)
    with runtime.locked():
        require(not guard.read(runtime.STATE), "请先确认或撤销待确认策略")
        for name in FILES:
            path = BASE / name
            path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
            write_atomic(path, (SOURCE / name).read_text(encoding="utf-8"))
            path.chmod(0o755 if name == "geoctl" else 0o644)
        LINK.parent.mkdir(parents=True, exist_ok=True)
        if not LINK.is_symlink():
            LINK.symlink_to(BASE / "geoctl")
        for name in SERVICES:
            path = runtime.TIMER.parent / name
            write_atomic(path, (BASE / "server/systemd" / name).read_text(encoding="utf-8"))
            path.chmod(0o644)
        ctl("daemon-reload")
        ctl("enable", SERVICES[0])
        ctl("enable", "--now", MONITOR)
        print("已安装，未加载防火墙规则。")
        if runtime.disabled():
            print("保留停用状态。可通过 geoctl enable 恢复最近已确认策略。")


def verify_purge():
    # Only remove directories and files that belong to GeoGate.
    for path in runtime.STATE.iterdir():
        if not path.is_symlink() and path.is_file() and path.name in (
                "lock", "owner", "disabled", "versions.json", "live.sha256"):
            continue
        require(not path.is_symlink() and path.is_dir() and
                re.fullmatch("gen-[a-z0-9_]+", path.name), f"发现非 GeoGate 文件，取消清理：{path}")
        for child in path.iterdir():
            require(not child.is_symlink() and child.is_file() and child.name in ("policy.json", "rules.nft", "ipv4.txt",
                    "rules.sha256", "fallback.nft", "watch.ready"), f"发现未知文件，取消清理：{child}")


def uninstall(purge):
    """Called under the deployment lock, with no unconfirmed trial."""
    verify_paths(True)
    if purge:
        verify_purge()
    try:
        runtime.disable()
    except firewall.ForeignTable as exc:
        # Another tool took this name. Leave its table untouched.
        print(f"跳过外部规则表：{exc}")
        runtime.set_timer("")
        write_atomic(runtime.STATE / "disabled", "disabled\n")
    ctl("disable", "--now", SERVICES[0], MONITOR)
    ctl("stop", SERVICES[1], SERVICES[2])
    for name in SERVICES:
        (runtime.TIMER.parent / name).unlink(missing_ok=True)
    ctl("daemon-reload")
    STAMP.unlink(missing_ok=True)
    LINK.unlink()
    for name in FILES:
        (BASE / name).unlink(missing_ok=True)
    for path in (BASE / "server/systemd", BASE / "server", BASE):
        if path.is_dir() and not any(path.iterdir()):
            path.rmdir()
    if purge:
        shutil.rmtree(runtime.STATE)
        print("已卸载并清除本地策略、IP 库和历史版本")
    else:
        print("已卸载，保留数据", runtime.STATE)
