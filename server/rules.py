"""Resolve all selected regions in one pass and compile one nftables batch."""

from collections import defaultdict
from ipaddress import IPv4Address, IPv4Network, collapse_addresses, summarize_address_range

from extract_city_cidrs import EXCLUDED, MUNICIPALITIES, city_key
from .policy import REGIONS, active_ips, active_rules, port_ranges, require

TABLE = "inet geo_gate_filter"
# Offline previews never delete an existing table. Only geoctl can replace it.
CREATE = f"create table {TABLE}\n"
EMPTY = "# GeoGate: no active rules\n"

# Resolve exact names within a province. Never match an arbitrary substring.
PROVINCES = {name: name for name in REGIONS}
PROVINCES.update({p[:-1]: p for p in REGIONS if p.endswith(("省", "市"))})
for short in ("广西", "西藏", "宁夏", "新疆", "内蒙古"):
    PROVINCES[short] = next(p for p in REGIONS if p.startswith(short))

ALIASES = {}
for province, cities in REGIONS.items():
    lookup = {c: c for c in cities}
    for city in cities:
        for suffix in ("市", "地区", "盟"):
            if city.endswith(suffix):
                lookup[city[:-len(suffix)]] = city
        if city.endswith("自治州"):
            # The free text database usually drops ethnic designations.
            long_names = ("西双版纳", "黔西南", "黔东南", "博尔塔拉", "巴音郭楞", "克孜勒苏")
            short = next((k for k in long_names if city.startswith(k)), city[:2])
            lookup[short] = city
    ALIASES[province] = lookup
ALIASES["海南省"].update({"乐东县": "乐东黎族自治县", "陵水县": "陵水黎族自治县"})


def location(row):
    if row[2] != "中国" or any(v.startswith(EXCLUDED) for v in row[3:5]):
        return None, None
    raw, city = row[3:5] if row[6] == "CN" else row[4:6]
    if city.startswith(EXCLUDED):
        return None, None
    if raw in ("", "0") and city_key(city) in MUNICIPALITIES:
        raw = city
    province = PROVINCES.get(raw)
    if not province:
        return None, None
    if city_key(province) in MUNICIPALITIES:
        return province, province
    return province, ALIASES[province].get(city)


def targets(rule):
    for group in rule["regions"]:
        province = group["province"]
        for city in group.get("cities", [""]):
            yield province, city


def collect(path, wanted, strict):
    data = defaultdict(list)
    expected = skipped = 0
    with path.open("rb") as f:
        for i, raw in enumerate(f, 1):
            if not raw.strip():
                continue
            try:
                row = [x.strip() for x in raw.decode("utf-8-sig" if i == 1 else "utf-8").split("|")]
                require(len(row) == 7, "需要 7 列")
                province, city = location(row)
                keys = [(province, c) for c in ("", city) if (province, c) in wanted]
                if not strict and not keys:
                    continue
                start, end = IPv4Address(row[0]), IPv4Address(row[1])
                require(start <= end, "区间倒置")
                if strict:
                    require(int(start) == expected, "全库区间有缺口或重叠")
                    expected = int(end) + 1
            except ValueError as exc:
                if strict:
                    raise ValueError(f"地址库第 {i} 行无效：{exc}") from exc
                skipped += 1
                continue
            if keys:
                blocks = list(summarize_address_range(start, end))
                for key in keys:
                    data[key].extend(blocks)
    if strict:
        require(expected == 2**32, "地址库不完整，未覆盖 IPv4 末尾")
    missing = wanted - data.keys()
    require(not missing, "以下地区没有有效网段：" + "、".join(c or p for p, c in sorted(missing)))
    return data, skipped


def named_set(name, networks):
    nets = list(collapse_addresses(networks))
    require(nets and nets[0].prefixlen, f"{name} 为空或覆盖全部 IPv4")
    elements = ",\n            ".join(map(str, nets))
    text = f"""    set {name} {{
        type ipv4_addr
        flags interval
        auto-merge
        elements = {{
            {elements}
        }}
    }}
"""
    return text, len(nets)


def render(policy, database=None, strict=False):
    rules = active_rules(policy)
    if not rules:
        return EMPTY, "无启用规则，生效后将移除专用表"
    wanted = {key for r in rules for key in targets(r)}
    data, skipped = collect(database, wanted, strict)
    sets, chains, dispatch = [], [], []
    count = 0

    def add_set(name, nets):
        nonlocal count
        text, size = named_set(name, nets)
        sets.append(text)
        count += size

    names = {}
    for i, key in enumerate(sorted(wanted)):
        names[key] = f"region_{i}_v4"
        add_set(names[key], data[key])
    admins = active_ips(policy)
    if admins:
        add_set("admin_v4", map(IPv4Network, admins))

    for i, rule in enumerate(rules):
        chain = f"gate_{i}"
        refs = ["admin_v4"] if admins else []
        if rule.get("allow_ips"):
            refs.append(f"extra_{i}_v4")
            add_set(refs[-1], map(IPv4Network, rule["allow_ips"]))
        refs.extend(names[k] for k in targets(rule))
        # Each jump is scoped to the selected destination ports. No free text is
        # interpolated into the batch. Only prevalidated identifiers enter logs.
        lines = [f"    chain {chain} {{"]
        lines.extend(f"        ip saddr @{s} accept" for s in refs)
        if rule["mode"] == "enforce":
            lines.append("        counter drop")
        else:
            lines.append(f'        limit rate 5/second burst 10 packets log prefix "geo-gate {rule["id"]}: "')
        chains.append("\n".join(lines + ["    }\n"]))
        ports = [str(a) if a == b else f"{a}-{b}" for a, b in port_ranges(rule["ports"])]
        match = ports[0] if len(ports) == 1 else "{ " + ", ".join(ports) + " }"
        for proto in rule["protocols"]:
            dispatch.append(f"        {proto} dport {match} jump {chain}")
    base = [
        "    chain input {", "        type filter hook input priority 0; policy accept;",
        "        ct state established,related accept", '        iifname "lo" accept',
        *dispatch, "    }", "}", "",
    ]
    batch = CREATE + f"table {TABLE} {{\n" + "".join(sets + chains) + "\n".join(base)
    return batch, f"启用规则={len(rules)} 地区集合={len(wanted)} 集合内CIDR合计={count} 异常跳过={skipped}"
