"""Out-of-session confirmation watchdog. Never depend on a live SSH client."""

import json
import math
from pathlib import Path
import re
import subprocess
import sys
import time

from extract_city_cidrs import write_atomic
from .policy import require
from .rules import TABLE, RESET

SECONDS = 60
CTL = Path(__file__).resolve().parents[1] / "geoctl"


def boot():
    return Path("/proc/sys/kernel/random/boot_id").read_text().strip()


def now():
    return time.clock_gettime(time.CLOCK_BOOTTIME)


def remaining(record):
    if record["boot"] != boot():
        return 0
    return max(0, record["deadline"] - now())


def read(state):
    try:
        raw = (state / "pending.json").read_text(encoding="utf-8")
    except FileNotFoundError:
        return None
    data = json.loads(raw)
    require(isinstance(data, dict) and isinstance(data.get("id"), str)
            and re.fullmatch(r"gen-[a-z0-9_]+", data["id"]) and isinstance(data.get("boot"), str)
            and type(data.get("deadline")) in (int, float) and math.isfinite(data["deadline"]),
            "待确认状态损坏，请检查 pending.json")
    return data


def write(state, record):
    write_atomic(state / "pending.json", json.dumps(record) + "\n")


def initial_rules():
    """First deployment may be migrating from an older standalone ruleset."""
    def nft(*args):
        return subprocess.run(["nft", *args], check=True, capture_output=True,
                              encoding="utf-8", timeout=15).stdout

    tables = json.loads(nft("-j", "list", "tables"))["nftables"]
    family, name = TABLE.split()
    for item in tables:
        table = item.get("table", {})
        if table.get("family") == family and table.get("name") == name:
            return RESET + nft("-n", "list", "table", family, name)
    return RESET


def launch(directory):
    # A transient service survives closing the terminal. Confirm that our Python
    # worker actually started and can see the same state before changing nft.
    subprocess.run([
        "systemd-run", "--quiet", "--collect", "--unit=geo-gate-guard-" + directory.name,
        "--property=Type=exec", "--property=Restart=on-failure", "--property=RestartSec=2s",
        sys.executable, "-I", str(CTL), "_watch", directory.name,
    ], check=True, timeout=10)
    until = time.monotonic() + 8
    while not (directory / "watch.ready").exists():
        require(time.monotonic() < until, "回滚进程未就绪，拒绝应用新规则")
        time.sleep(0.05)
