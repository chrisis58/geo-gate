#!/usr/bin/env python3
"""从 ip2region 生成 IPv4 CIDR 列表或完整 nftables 批次。不会调用 nft。"""

import argparse
from contextlib import contextmanager
from http.client import HTTPException
from ipaddress import IPv4Address, IPv4Network, collapse_addresses, summarize_address_range
import os
from pathlib import Path
import sys
from tempfile import NamedTemporaryFile
from urllib.request import urlopen


SOURCES = {
    "github": "https://raw.githubusercontent.com/lionsoul2014/ip2region/master/data/ipv4_source.txt",
    "gitee": "https://gitee.com/lionsoul/ip2region/raw/master/data/ipv4_source.txt",
    "github-v2": "https://raw.githubusercontent.com/lionsoul2014/ip2region/v2.7.0/data/ip.merge.txt",
}
MUNICIPALITIES = {"北京", "天津", "上海", "重庆"}
EXCLUDED = ("香港", "澳门", "澳門", "台湾", "臺灣", "台灣")


def city_key(name):
    return name[:-1] if name.endswith("市") else name


def matches(fields, target, contains):
    # 旧库为 国家|区域|省|市|ISP，新库为 国家|省|市|ISP|国家代码。
    country, region, province, city, last = fields[2:]
    if country != "中国":
        return False
    if last == "CN":
        province, city = region, province
    if any(part.startswith(EXCLUDED) for part in (region, province, city)):
        return False
    names = [city_key(city)]
    if city_key(province) in MUNICIPALITIES:
        names.append(city_key(province))
    return any(target in n if contains else target == n for n in names)


def parse_allow_ips(value):
    if not value.strip():
        return []
    nets = [IPv4Network(item.strip(), strict=True) for item in value.split(",")]
    if any(net.prefixlen == 0 for net in nets):
        raise ValueError("兜底白名单不能为全网 /0")
    return nets


def extract(lines, city, allow_ips="", contains=False, full=False):
    """逐行读取二进制文件。远程全库额外校验连续性，防止截断后误更新。"""
    target = city_key(city.strip())
    if target in {"", "0"}:
        raise ValueError("请指定有效城市名")
    allowed = parse_allow_ips(allow_ips)
    blocks = []
    hits = skipped = expected = 0
    for number, raw in enumerate(lines, 1):
        if not raw.strip():
            continue
        try:
            row = raw.decode("utf-8-sig" if number == 1 else "utf-8")
            fields = [s.strip() for s in row.split("|")]
            if len(fields) != 7:
                raise ValueError("需要 7 列")
            selected = matches(fields, target, contains)
            if not selected and not full:
                continue
            start, end = map(IPv4Address, fields[:2])
            if start > end:
                raise ValueError("IP 区间倒置")
            if full:
                if int(start) != expected:
                    raise ValueError("IPv4 区间不连续")
                expected = int(end) + 1
        except ValueError as exc:
            if full:
                raise ValueError(f"全库第 {number} 行异常，停止更新，原因为 {exc}") from exc
            skipped += 1
            continue
        if selected:
            hits += 1
            blocks.extend(summarize_address_range(start, end))
    if full and expected != 2**32:
        raise ValueError("未覆盖至 255.255.255.255，全库可能被截断")
    if not hits:
        raise ValueError("没有有效的大陆城市区间，保留原文件，请检查城市和数据格式")
    networks = list(collapse_addresses(blocks + allowed))
    if networks[0].prefixlen == 0:
        raise ValueError("拒绝输出覆盖全网的放行集合")
    return networks, hits, len(blocks), skipped


def render_nft(networks, port, proto, mode):
    if not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValueError("生成 .nft 时需用 --port 或 TARGET_PORT 指定 1–65535 的端口")
    if proto not in ("tcp", "udp") or mode not in ("log-only", "enforce"):
        raise ValueError("无效的协议或模式")
    elements = ",\n            ".join(map(str, networks))
    service = f"{proto} dport {port}"
    action = ('limit rate 5/second burst 10 packets log prefix "geo-port denied: "'
              if mode == "log-only" else "counter drop")
    # add 在表已存在时也成功。删除和重建同属一个批次，避免遗留旧元素。
    return f"""# mode={mode}
add table inet geo_port_filter
delete table inet geo_port_filter
table inet geo_port_filter {{
    set allowed_city_v4 {{
        type ipv4_addr
        flags interval
        auto-merge
        elements = {{
            {elements}
        }}
    }}

    chain input {{
        type filter hook input priority 0; policy accept;
        ct state established,related accept
        iifname "lo" accept
        {service} ip saddr @allowed_city_v4 accept
        {service} {action}
    }}
}}
"""


@contextmanager
def open_data(args):
    if args.input:
        with args.input.open("rb") as data:
            yield data
    else:
        with urlopen(SOURCES[args.source], timeout=60) as data:
            yield data


def write_atomic(path, content):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = NamedTemporaryFile(mode="w", encoding="utf-8", newline="\n",
                             dir=path.parent, delete=False)
    try:
        with tmp:
            tmp.write(content)
        os.replace(tmp.name, path)
    finally:
        Path(tmp.name).unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    src = parser.add_mutually_exclusive_group(required=True)
    src.add_argument("--input", type=Path, help="本地 ip.merge.txt 或 ipv4_source.txt")
    src.add_argument("--source", choices=SOURCES, help="直接读取在线全库")
    parser.add_argument("--city", required=True)
    parser.add_argument("--match", choices=("exact", "contains"), default="exact")
    parser.add_argument("--allow-ips", default="", help="逗号分隔的 IPv4 或标准网络地址")
    parser.add_argument("--output", type=Path, required=True, help=".nft 输出整表，其他后缀输出 CIDR")
    parser.add_argument("--port", type=int, default=os.getenv("TARGET_PORT"))
    parser.add_argument("--proto", choices=("tcp", "udp"), default=os.getenv("PROTO", "tcp"))
    parser.add_argument("--mode", choices=("log-only", "enforce"), default="log-only")
    args = parser.parse_args()
    try:
        if args.input and args.input.resolve() == args.output.resolve():
            raise ValueError("输入和输出不能是同一个文件")
        with open_data(args) as data:
            nets, hits, before, skipped = extract(
                data, args.city, args.allow_ips, args.match == "contains", bool(args.source))
        if args.output.suffix.lower() == ".nft":
            content = render_nft(nets, args.port, args.proto, args.mode)
        else:
            content = "".join(f"{net}\n" for net in nets)
        write_atomic(args.output, content)
        print(f"原始命中行数={hits} 拆分CIDR数={before} 合并后CIDR总数={len(nets)} "
              f"覆盖IP总数={sum(n.num_addresses for n in nets)} 异常跳过={skipped}")
    except (ValueError, OSError, HTTPException) as exc:
        print(f"生成失败，{exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
