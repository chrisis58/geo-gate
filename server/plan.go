package main

import (
	"bufio"
	"cmp"
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"math/bits"
	"net/netip"
	"slices"
	"strings"
	"unicode/utf8"
)

const tableName = "geo_gate_filter"

type location struct{ province, city string }

var provinces = map[string]string{}
var aliases = map[location]string{}
var metro = []string{"北京市", "上海市", "天津市", "重庆市"}

func initAliases() {
	for p, cities := range areas {
		provinces[p] = p
		provinces[strings.TrimRight(p, "省市")] = p
		for _, s := range []string{"内蒙古", "广西", "新疆", "宁夏", "西藏"} {
			if strings.HasPrefix(p, s) {
				provinces[s] = p
			}
		}
		for _, city := range cities {
			aliases[location{p, city}] = city
			for _, suffix := range []string{"市", "地区", "盟"} {
				aliases[location{p, strings.TrimSuffix(city, suffix)}] = city
			}
			if strings.HasSuffix(city, "自治州") {
				short := string([]rune(city)[:2])
				for _, s := range []string{"西双版纳", "黔西南", "黔东南", "博尔塔拉", "巴音郭楞", "克孜勒苏"} {
					if strings.HasPrefix(city, s) {
						short = s
					}
				}
				aliases[location{p, short}] = city
			}
		}
	}
	aliases[location{"海南省", "乐东县"}] = "乐东黎族自治县"
	aliases[location{"海南省", "陵水县"}] = "陵水黎族自治县"
}

func classify(v []string) location {
	if v[2] != "中国" {
		return location{}
	}
	for _, x := range v[3:6] {
		for _, s := range []string{"香港", "澳门", "澳門", "台湾", "臺灣", "台灣"} {
			if strings.HasPrefix(x, s) {
				return location{}
			}
		}
	}
	p, c := v[4], v[5]
	if v[6] == "CN" {
		p, c = v[3], v[4]
	}
	if (p == "" || p == "0") && slices.Contains(metro, provinces[c]) {
		p = c
	}
	p = provinces[p]
	if slices.Contains(metro, p) {
		return location{p, p}
	}
	return location{p, aliases[location{p, c}]}
}

func merge(in []Span) ([]Span, error) {
	slices.SortFunc(in, func(a, b Span) int { return cmp.Compare(a.Lo, b.Lo) })
	out := in[:0]
	for _, x := range in {
		n := len(out)
		if n == 0 || uint64(x.Lo) > uint64(out[n-1].Hi)+1 {
			out = append(out, x)
		} else {
			out[n-1].Hi = max(out[n-1].Hi, x.Hi)
		}
	}
	if len(out) == 1 && out[0] == (Span{0, math.MaxUint32}) {
		return nil, fmt.Errorf("拒绝放行全部 IPv4 地址")
	}
	return out, nil
}

func cidrs(list []Span) (out []string) {
	for _, x := range list {
		for start := uint64(x.Lo); start <= uint64(x.Hi); {
			k := min(bits.TrailingZeros32(uint32(start)), bits.Len64(uint64(x.Hi)-start+1)-1)
			var b [4]byte
			binary.BigEndian.PutUint32(b[:], uint32(start))
			out = append(out, netip.PrefixFrom(netip.AddrFrom4(b), 32-k).String())
			start += uint64(1) << k
		}
	}
	return
}

func targets(r Rule) (out []location) {
	for _, g := range r.Regions {
		if g.All != nil {
			out = append(out, location{g.Province, ""})
		}
		for _, c := range g.Cities {
			out = append(out, location{g.Province, c})
		}
	}
	return
}

func collect(reader io.Reader, data map[location][]Span, strict bool) error {
	var next uint64
	scan := bufio.NewScanner(reader)
	for i := 1; scan.Scan(); i++ {
		line := strings.TrimSpace(strings.TrimPrefix(scan.Text(), "\ufeff"))
		if line == "" {
			continue
		}
		fields := strings.Split(line, "|")
		if len(fields) != 7 || !utf8.ValidString(line) {
			if strict {
				return fmt.Errorf("第 %d 行格式错误", i)
			}
			continue
		}
		for j, f := range fields {
			fields[j] = strings.TrimSpace(f)
		}
		a, _ := netip.ParseAddr(fields[0])
		b, _ := netip.ParseAddr(fields[1])
		if !a.Is4() || !b.Is4() || a.Compare(b) > 0 || strict && uint64(ipv4(a)) != next {
			if strict {
				return fmt.Errorf("地址库第 %d 行无效、重叠或有缺口", i)
			}
			continue
		}
		span := Span{ipv4(a), ipv4(b)}
		next = uint64(span.Hi) + 1
		loc := classify(fields)
		if _, ok := data[loc]; ok {
			data[loc] = append(data[loc], span)
		}
		if loc.city != "" {
			key := location{loc.province, ""}
			if _, ok := data[key]; ok {
				data[key] = append(data[key], span)
			}
		}
	}
	if err := scan.Err(); err != nil {
		return err
	}
	if strict && next != 1<<32 {
		return fmt.Errorf("IPv4 全库不完整")
	}
	return nil
}

type networkSet struct {
	Name   string
	Ranges []Span
}

type gate struct {
	ID, Mode               string
	Protocols, Ports, Sets []string
}

type plan struct {
	Sets  []networkSet
	Gates []gate
}

func compile(p Policy, db io.Reader, strict bool) (plan, error) {
	var out plan
	rules := p.active()
	if len(rules) == 0 {
		return out, nil
	}
	wanted := map[location][]Span{}
	for _, r := range rules {
		for _, k := range targets(r) {
			wanted[k] = nil
		}
	}
	if err := collect(db, wanted, strict); err != nil {
		return out, err
	}
	var keys []location
	for k := range wanted {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b location) int {
		return cmp.Or(strings.Compare(a.province, b.province), strings.Compare(a.city, b.city))
	})
	names := map[location]string{}
	for i, k := range keys {
		spans, err := merge(wanted[k])
		if err != nil {
			return out, err
		}
		if len(spans) == 0 {
			return out, fmt.Errorf("地区没有有效网段 %s/%s", k.province, k.city)
		}
		names[k] = fmt.Sprintf("region_%d_v4", i)
		out.Sets = append(out.Sets, networkSet{names[k], spans})
	}
	admins, e := addresses(p.admins())
	if e != nil {
		return out, e
	}
	if len(admins) > 0 {
		out.Sets = append(out.Sets, networkSet{"admin_v4", admins})
	}
	for i, r := range rules {
		g := gate{ID: r.ID, Mode: r.Mode, Protocols: r.Protocols, Ports: r.Ports}
		if len(admins) > 0 {
			g.Sets = append(g.Sets, "admin_v4")
		}
		if len(r.Extra) > 0 {
			name := fmt.Sprintf("extra_%d_v4", i)
			extras, err := addresses(r.Extra)
			if err != nil {
				return out, err
			}
			g.Sets = append(g.Sets, name)
			out.Sets = append(out.Sets, networkSet{name, extras})
		}
		for _, k := range targets(r) {
			g.Sets = append(g.Sets, names[k])
		}
		out.Gates = append(out.Gates, g)
	}
	return out, nil
}

func (p plan) preview() string {
	if len(p.Gates) == 0 {
		return "# GeoGate: no active rules\n"
	}
	var b, dispatch strings.Builder
	fmt.Fprintf(&b, "create table inet %s\ntable inet %s {\n", tableName, tableName)
	for _, s := range p.Sets {
		fmt.Fprintf(&b, "    set %s {\n        type ipv4_addr\n        flags interval\n        auto-merge\n        elements = {\n            %s\n        }\n    }\n", s.Name, strings.Join(cidrs(s.Ranges), ",\n            "))
	}
	for i, g := range p.Gates {
		fmt.Fprintf(&b, "    chain gate_%d {\n", i)
		for _, name := range g.Sets {
			fmt.Fprintf(&b, "        ip saddr @%s accept\n", name)
		}
		if g.Mode == "enforce" {
			b.WriteString("        counter drop\n")
		} else {
			fmt.Fprintf(&b, "        limit rate 5/second burst 10 packets log prefix \"geo-gate %s: \"\n", g.ID)
		}
		b.WriteString("    }\n")
		ports := g.Ports[0]
		if len(g.Ports) > 1 {
			ports = "{ " + strings.Join(g.Ports, ", ") + " }"
		}
		for _, proto := range g.Protocols {
			fmt.Fprintf(&dispatch, "        %s dport %s jump gate_%d\n", proto, ports, i)
		}
	}
	b.WriteString("    chain input {\n        type filter hook input priority 0; policy accept;\n        ct state established,related accept\n        iifname \"lo\" accept\n")
	return b.String() + dispatch.String() + "    }\n}\n"
}
