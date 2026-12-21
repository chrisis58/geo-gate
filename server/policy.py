"""Validate the Web v1 format independently, without a JSON Schema dependency."""

import json
import re
from ipaddress import IPv4Network, collapse_addresses
from pathlib import Path

from extract_city_cidrs import SOURCES

REGIONS = json.loads(Path(__file__).with_name("regions.json").read_text(encoding="utf-8"))
MAX_POLICY = 2 * 1024 * 1024


def require(condition, message):
    if not condition:
        raise ValueError(message)


def unique_object(pairs):
    obj = {}
    for key, value in pairs:
        require(key not in obj, f"JSON 字段重复：{key}")
        obj[key] = value
    return obj


def fields(obj, required, optional=()):
    require(isinstance(obj, dict), "策略字段必须是对象")
    keys = set(required.split())
    require(keys <= obj.keys(), f"缺少字段 {sorted(keys - obj.keys())}")
    extra = obj.keys() - keys - set(optional)
    require(not extra, f"未知字段 {sorted(extra)}")
    if "enabled" in obj:
        require(type(obj["enabled"]) is bool, "enabled 必须为布尔值")
    if "name" in obj:
        name = obj["name"]
        require(isinstance(name, str) and name.strip() and len(name) <= 64, "名称无效")


def items(value, label, limit, minimum=0, strings=False):
    require(isinstance(value, list) and minimum <= len(value) <= limit, f"{label} 数组长度异常")
    if strings:
        require(all(isinstance(v, str) for v in value), f"{label} 只允许字符串")
        require(len(value) == len(set(value)), f"{label} 中有重复值")
    return value


def addresses(values):
    nets = set()
    for value in values:
        require(isinstance(value, str) and re.fullmatch(r"[0-9.]+(?:/[1-9][0-9]?)?", value),
                "白名单仅允许 IPv4 或前缀长度为 1–32 的 CIDR")
        network = IPv4Network(value, strict=True)
        require(network not in nets, f"重复白名单地址 {network}")
        nets.add(network)
    require(all(n.prefixlen for n in collapse_addresses(nets)), "拒绝放行整个 IPv4 空间")


def port_ranges(ports):
    spans = []
    for port in items(ports, "ports", 64, 1, True):
        require(re.fullmatch(r"[1-9][0-9]{0,4}(-[1-9][0-9]{0,4})?", port), "非法端口格式")
        numbers = list(map(int, port.split("-")))
        require(numbers[0] <= numbers[-1] <= 65535, f"端口越界或倒置：{port}")
        spans.append((numbers[0], numbers[-1]))
    return sorted(spans)


def disjoint(spans, label):
    ordered = sorted(spans)
    for prev, curr in zip(ordered, ordered[1:]):
        require(prev[1] < curr[0], f"{label} 端口重叠：{prev} / {curr}")


def validate(p):
    fields(p, "schema_version name enabled whitelist rules update")
    require(type(p["schema_version"]) is int and p["schema_version"] == 1, "仅支持策略版本 1")
    update = p["update"]
    fields(update, "enabled source frequency time")
    require(isinstance(update["source"], str) and update["source"] in SOURCES, "未知 IP 数据源")
    require(update["frequency"] in ("daily", "weekly"), "更新频率必须为 daily 或 weekly")
    require(isinstance(update["time"], str) and
            re.fullmatch(r"(?:[01][0-9]|2[0-3]):[0-5][0-9]", update["time"]), "无效更新时间")
    for entry in items(p["whitelist"], "whitelist", 1000):
        fields(entry, "address enabled comment")
        require(isinstance(entry["comment"], str) and len(entry["comment"]) <= 120, "白名单备注无效")
    addresses(e["address"] for e in p["whitelist"])
    admin = active_ips(p)
    ids = set()
    used = {"tcp": [], "udp": []}
    for rule in items(p["rules"], "rules", 200):
        fields(rule, "id name enabled ports protocols regions mode", ("allow_ips",))
        rid = rule["id"]
        require(isinstance(rid, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,64}", rid), "规则 ID 无效")
        require(rid not in ids, f"重复规则 ID：{rid}")
        ids.add(rid)
        require(rule["mode"] in ("log-only", "enforce"), f"{rid} 模式无效")
        spans = port_ranges(rule["ports"])
        disjoint(spans, rid)
        for proto in items(rule["protocols"], "protocols", 2, 1, True):
            require(proto in used, "协议仅允许 tcp 或 udp")
            if rule["enabled"]:
                used[proto].extend(spans)
        if "allow_ips" in rule:
            addresses(admin + items(rule["allow_ips"], "allow_ips", 100, strings=True))
        seen = set()
        for g in items(rule["regions"], "regions", 31, 1):
            fields(g, "province", ("all_cities", "cities"))
            province = g["province"]
            require(isinstance(province, str) and province in REGIONS and province not in seen,
                    f"{rid} 省份无效或重复")
            seen.add(province)
            if "all_cities" in g:
                require(g["all_cities"] is True and "cities" not in g, "整省和城市不能同时指定")
            else:
                for city in items(g.get("cities"), "cities", 100, 1, True):
                    require(city in REGIONS[province], f"{rid} 未知地区：{province}/{city}")
    for proto, spans in used.items():
        disjoint(spans, proto)
    return p


def active_ips(p):
    return [e["address"] for e in p["whitelist"] if e["enabled"]]


def active_rules(p):
    return [r for r in p["rules"] if p["enabled"] and r["enabled"]]


def load_policy(path):
    with Path(path).open("rb") as f:
        raw = f.read(MAX_POLICY + 1)
    require(len(raw) <= MAX_POLICY, "策略文件超过 2 MiB")
    p = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=unique_object)
    return validate(p)
