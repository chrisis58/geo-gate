package main

import (
	"bufio"
	"cmp"
	"fmt"
	"io"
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

type regions map[location][]Span

func collect(f family, reader io.Reader, data regions, strict bool) error {
	next := f.zero()
	// Official ipv6_source.txt starts with Reserved at 1:1::. The omitted
	// leading space is never added to any geographic set.
	officialStart := netip.MustParseAddr("1:1::")
	first := true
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
		if first && f == v6 && a == officialStart && fields[2] == "Reserved" {
			next = a
		}
		first = false
		if a.BitLen() != f.zero().BitLen() || b.BitLen() != a.BitLen() || a.Zone() != "" || b.Zone() != "" || b.Less(a) || strict && a != next {
			if strict {
				return fmt.Errorf("地址库第 %d 行无效、重叠或有缺口", i)
			}
			continue
		}
		span := Span{a, b}
		next = b.Next()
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
	if strict && next.IsValid() {
		return fmt.Errorf("IPv%d 全库不完整", f)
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

func (p Policy) wanted() regions {
	wanted := regions{}
	for _, r := range p.active() {
		for _, k := range targets(r) {
			wanted[k] = nil
		}
	}
	return wanted
}

func compile(p Policy, data map[family]regions) (plan, error) {
	var out plan
	rules := p.active()
	if len(rules) == 0 {
		return out, nil
	}
	var keys []location
	for k := range p.wanted() {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b location) int {
		return cmp.Or(strings.Compare(a.province, b.province), strings.Compare(a.city, b.city))
	})
	names := map[location][]string{}
	for _, f := range p.families() {
		for i, k := range keys {
			spans, err := merge(data[f][k])
			if err != nil {
				return out, err
			}
			if len(spans) == 0 {
				return out, fmt.Errorf("IPv%d 地区没有有效网段 %s/%s", f, k.province, k.city)
			}
			name := fmt.Sprintf("region_%d_v%d", i, f)
			names[k] = append(names[k], name)
			out.Sets = append(out.Sets, networkSet{name, spans})
		}
	}
	addList := func(base string, values []string) ([]string, error) {
		lists, err := addresses(values)
		if err != nil {
			return nil, err
		}
		var refs []string
		for _, f := range []family{v4, v6} {
			if spans := lists[f]; len(spans) > 0 {
				name := fmt.Sprintf("%s_v%d", base, f)
				refs = append(refs, name)
				out.Sets = append(out.Sets, networkSet{name, spans})
			}
		}
		return refs, nil
	}
	admins, e := addList("admin", p.admins())
	if e != nil {
		return out, e
	}
	for i, r := range rules {
		extra, err := addList(fmt.Sprintf("extra_%d", i), p.selected(r))
		if err != nil {
			return out, err
		}
		g := gate{ID: r.ID, Mode: r.Mode, Protocols: r.Protocols, Ports: r.Ports, Sets: append(slices.Clone(admins), extra...)}
		for _, k := range targets(r) {
			g.Sets = append(g.Sets, names[k]...)
		}
		out.Gates = append(out.Gates, g)
	}
	return out, nil
}

func (p Policy) families() []family {
	switch p.IPStack {
	case "dual":
		return []family{v4, v6}
	case "ipv6":
		return []family{v6}
	default:
		return []family{v4}
	}
}

func (p plan) preview() string {
	if len(p.Gates) == 0 {
		return "# GeoGate: no active rules\n"
	}
	var b, dispatch strings.Builder
	fmt.Fprintf(&b, "create table inet %s\ntable inet %s {\n", tableName, tableName)
	keywords := map[string]string{}
	for _, s := range p.Sets {
		f := familyOf(s.Ranges[0].Lo)
		keywords[s.Name] = "ip"
		if f == v6 {
			keywords[s.Name] = "ip6"
		}
		fmt.Fprintf(&b, "    set %s {\n        type ipv%d_addr\n        flags interval\n        auto-merge\n        elements = {\n            %s\n        }\n    }\n", s.Name, f, strings.Join(cidrs(s.Ranges), ",\n            "))
	}
	for i, g := range p.Gates {
		fmt.Fprintf(&b, "    chain gate_%d {\n", i)
		for _, name := range g.Sets {
			fmt.Fprintf(&b, "        %s saddr @%s counter accept\n", keywords[name], name)
		}
		if g.Mode != "log-only" {
			b.WriteString("        counter drop\n")
		} else {
			fmt.Fprintf(&b, "        counter limit rate 5/second burst 10 packets log prefix \"geo-gate %s: \"\n", g.ID)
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
