package main

import (
	"encoding/json"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
)

func TestIPv6Ranges(t *testing.T) {
	maxAddr := "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"
	cases := []struct {
		lo, hi string
		want   []string
	}{
		{"::", "::", []string{"::/128"}},
		{"2001:db8::", "2001:db8::ffff:ffff:ffff:ffff", []string{"2001:db8::/64"}},
		{"2001:db8::fffe", "2001:db8::1:2", []string{"2001:db8::fffe/127", "2001:db8::1:0/127", "2001:db8::1:2/128"}},
		{"2001:db8::ffff:ffff:ffff:ffff", "2001:db8:0:1::1", []string{"2001:db8::ffff:ffff:ffff:ffff/128", "2001:db8:0:1::/127"}},
		{"8000::", maxAddr, []string{"8000::/1"}},
	}
	for _, c := range cases {
		if got := cidrs([]Span{span(c.lo, c.hi)}); !slices.Equal(got, c.want) {
			t.Errorf("%v got %v", c, got)
		}
	}
	list, err := merge([]Span{span("2001:db8:0:1::", maxAddr), span("2001:db8::", "2001:db8::ffff:ffff:ffff:ffff")})
	if err != nil || len(list) != 1 {
		t.Fatal(list, err)
	}
	items := boundaries(list)
	if len(items) != 2 || len(items[1].Key) != 16 || !items[0].IntervalEnd || items[1].IntervalEnd {
		t.Fatal(items)
	}
}

func TestMixedAddresses(t *testing.T) {
	p := example(t)
	if p.IPStack != "ipv4" {
		t.Fatal("legacy default")
	}
	p.Whitelist = append(p.Whitelist, Admin{Address: "2001:db8::10", Enabled: true, Scope: "all"})
	p.Rules[0].Extra = []string{"::1", "2001:db8:2::/64", "192.0.2.100"}
	if err := p.validate(); err != nil {
		t.Fatal(err)
	}
	for _, list := range [][]string{{"2001:0db8::10/128"}, {"::/1", "8000::/1"}, {"::/0"}, {"::ffff:192.0.2.10"}, {"fe80::1%eth0"}, {"2001:db8::1/64"}, {"::/129"}} {
		p.Rules[0].Extra = list
		if p.validate() == nil {
			t.Fatal("accepted", list)
		}
	}
	var legacy Span
	if err := json.Unmarshal([]byte(`{"Lo":1,"Hi":255}`), &legacy); err != nil || legacy != span("0.0.0.1", "0.0.0.255") {
		t.Fatal(legacy, err)
	}
}

func TestDualStack(t *testing.T) {
	p, e := loadPolicy("../examples/dual-stack.json")
	if e != nil {
		t.Fatal(e)
	}
	db := inputs{"../tests/full.txt", "../tests/full6.txt"}
	sn, _, err := build(p, db, "", true)
	if err != nil {
		t.Fatal(err)
	}
	preview := sn.Plan.preview()
	for _, want := range []string{"ip6 saddr @admin_v6", "ip saddr @admin_v4", "ip6 saddr @extra_0_v6", "type ipv6_addr", "2001:db8:1::4/127", "ip6 saddr @region_0_v6", "ip saddr @region_0_v4"} {
		if !strings.Contains(preview, want) {
			t.Error(want)
		}
	}
	for _, input := range []inputs{{v4: db.v4}, {v6: db.v6}, {db.v6, db.v4}} {
		if _, _, err = build(p, input, "", true); err == nil {
			t.Fatal("bad input", input)
		}
	}
	p.IPStack = "ipv6"
	sn, _, err = build(p, inputs{v6: db.v6}, "", true)
	if err != nil || strings.Contains(sn.Plan.preview(), "region_0_v4") || !strings.Contains(sn.Plan.preview(), "admin_v4") {
		t.Fatal(err)
	}
	p.Update.Source = "github-v2"
	if p.validate() == nil {
		t.Fatal("legacy database with ipv6")
	}
	p.IPStack = "auto"
	p.Update.Source = "github"
	if p.validate() == nil {
		t.Fatal("unknown stack")
	}
}

func TestIPv6Coverage(t *testing.T) {
	b, err := os.ReadFile("../tests/full6.txt")
	if err != nil {
		t.Fatal(err)
	}
	data := string(b)
	for _, bad := range []string{"", strings.Replace(data, "1:1::", "1:2::", 1), strings.Replace(data, "::3|", "::2|", 1), strings.Replace(data, "::3|", "::4|", 1), strings.Replace(data, "ffff|Reserved", "fffe|Reserved", 1), data + data} {
		if collect(v6, strings.NewReader(bad), regions{}, true) == nil {
			t.Fatal("incomplete or overlapping database")
		}
	}
	province, city := location{"浙江省", ""}, location{"浙江省", "杭州市"}
	wanted := regions{province: nil, city: nil}
	if err = collect(v6, strings.NewReader(data), wanted, true); err != nil {
		t.Fatal(err)
	}
	matches := func(k location, ip string) bool {
		a := netip.MustParseAddr(ip)
		return slices.ContainsFunc(wanted[k], func(s Span) bool { return !a.Less(s.Lo) && !s.Hi.Less(a) })
	}
	if matches(city, "::2") || matches(city, "2001:db8:1::6") || !matches(province, "2001:db8:1::6") || !matches(city, "2001:db8:1::5") {
		t.Fatal("unknown geography")
	}
}
