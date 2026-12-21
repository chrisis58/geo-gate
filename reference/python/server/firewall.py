"""Build a guarded, single nft transaction for this installation's table."""

import hashlib
import json
import re
import secrets
import subprocess

from extract_city_cidrs import write_atomic
from .policy import require
from .rules import CREATE, EMPTY, TABLE


class ForeignTable(ValueError):
    pass


def fingerprint():
    """Numeric, stateless output excludes changing counters and object handles."""
    result = subprocess.run(["nft", "-n", "-s", "list", "table", *TABLE.split()],
                            check=True, stdout=subprocess.PIPE, timeout=15)
    return hashlib.sha256(result.stdout).hexdigest()


def owner(state):
    path = state / "owner"
    if not path.exists():
        return None
    key = path.read_text(encoding="ascii").strip()
    require(re.fullmatch("[a-f0-9]{32}", key), "GeoGate 归属标识损坏")
    return "geo_gate_owner_" + key


def listing(kind):
    result = subprocess.run(["nft", "-j", "list", kind + "s"], check=True,
                            stdout=subprocess.PIPE, encoding="utf-8", timeout=15)
    return [item[kind] for item in json.loads(result.stdout)["nftables"] if kind in item]


def exists(table):
    family, name = table.split()
    return any(t["family"] == family and t["name"] == name for t in listing("table"))


def owned(state):
    """Return False for an absent table. Never infer ownership from its name."""
    family, name = TABLE.split()
    if not exists(TABLE):
        return False
    marker = owner(state)
    if marker and any(c["family"] == family and c["table"] == name and c["name"] == marker
                      for c in listing("chain")):
        return True
    raise ForeignTable(f"{TABLE} 已被占用，归属标记不匹配，拒绝覆盖或删除")


def transaction(state, snapshot, check=False):
    if snapshot == EMPTY:
        body = ""
    else:
        require(snapshot.startswith(CREATE), "无法识别规则快照")
        body = snapshot[len(CREATE):]
    require(not body or body.startswith(f"table {TABLE} {{\n"), "规则快照表名异常")

    present = owned(state)
    marker = owner(state)
    batch = ""
    if present:
        # Both deletions must succeed in the same transaction. A foreign table
        # that replaced ours since the lookup has no matching marker chain.
        batch = f"delete chain {TABLE} {marker}\ndelete table {TABLE}\n"
    if body:
        if not marker:
            key = secrets.token_hex(16)
            if not check:
                write_atomic(state / "owner", key + "\n")
            marker = "geo_gate_owner_" + key
        # Exclusive creation also catches a table that appeared after lookup.
        batch += CREATE + body + f"add chain {TABLE} {marker}\n"
    if batch:
        args = ["nft", "-c"] if check else ["nft"]
        subprocess.run([*args, "-f", "-"], input=batch, encoding="utf-8",
                       check=True, timeout=30)
