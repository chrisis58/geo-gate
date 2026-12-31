package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"reflect"
	"strings"
	"testing"
)

func example(t *testing.T) Policy {
	t.Helper()
	p, e := loadPolicy("../examples/policy.json")
	if e != nil {
		t.Fatal(e)
	}
	return p
}

func sample(t *testing.T) string {
	t.Helper()
	b, e := os.ReadFile("../tests/full.txt")
	if e != nil {
		t.Fatal(e)
	}
	return string(b)
}

func TestSchema(t *testing.T) {
	b, e := json.Marshal(example(t))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = parsePolicy(append([]byte{239, 187, 191}, b...)); e != nil {
		t.Fatal(e)
	}
	for _, prefix := range []string{`"name":"twice",`, `"Enabled":true,`, `"other":1,`, `"enabled":null,`} {
		t.Run(prefix, func(t *testing.T) {
			if _, e := parsePolicy(append([]byte("{"+prefix), b[1:]...)); e == nil {
				t.Fatal("accepted")
			}
		})
	}
	for i, payload := range [][]byte{bytes.Repeat([]byte{' '}, policyMax+1), append([]byte{255}, b...), append(b, '1'), bytes.Replace(b, []byte(`"enabled":true,`), nil, 1), bytes.Replace(b, []byte(`"schema_version":1`), []byte(`"schema_version":true`), 1)} {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			if _, e := parsePolicy(payload); e == nil {
				t.Fatal("accepted")
			}
		})
	}
}

func TestPolicy(t *testing.T) {
	for name, mutate := range map[string]func(*Policy){
		"version":             func(p *Policy) { p.Version = 2 },
		"blank":               func(p *Policy) { p.Name = " " },
		"unsupported source":  func(p *Policy) { p.Update.Source = "https://example.com" },
		"invalid time":        func(p *Policy) { p.Update.Time = "24:60" },
		"frequency":           func(p *Policy) { p.Update.Frequency = "hourly" },
		"ID":                  func(p *Policy) { p.Rules[0].ID = "x;drop" },
		"duplicate":           func(p *Policy) { p.Rules[0].ID = p.Rules[1].ID },
		"mode":                func(p *Policy) { p.Rules[0].Mode = "drop" },
		"protocol":            func(p *Policy) { p.Rules[0].Protocols = []string{"http"} },
		"duplicate protocols": func(p *Policy) { p.Rules[0].Protocols = []string{"tcp", "tcp"} },
		"nested overlap":      func(p *Policy) { p.Rules[0].Ports = []string{"80-443", "80"} },
		"overlap":             func(p *Policy) { p.Rules[0].Ports = []string{"79-81"} },
		"regions":             func(p *Policy) { p.Rules[0].Regions = nil },
		"city":                func(p *Policy) { p.Rules[0].Regions[0].Cities = []string{"南京市"} },
		"ambiguous region":    func(p *Policy) { yes := true; p.Rules[0].Regions[0].All = &yes },
		"dupe address":        func(p *Policy) { p.Rules[0].Extra = []string{"192.0.2.10"} },
		"invalid prefix":      func(p *Policy) { p.Whitelist[0].Address = "10.1.1.1/24" },
		"cover all":           func(p *Policy) { p.Rules[0].Extra = []string{"0.0.0.0/1", "128.0.0.0/1"} },
		"IPv6 host bits":      func(p *Policy) { p.Whitelist[0].Address = "::1/64" },
	} {
		t.Run(name, func(t *testing.T) {
			p := example(t)
			mutate(&p)
			if e := p.validate(); e == nil {
				t.Fatal("accepted")
			}
		})
	}
	for _, port := range []string{"0", "99999", "65536", "10-1", "-1", "001", "123;flush ruleset", "80\n", "1-65536"} {
		t.Run("port "+port, func(t *testing.T) {
			p := example(t)
			p.Rules[0].Ports = []string{port}
			if e := p.validate(); e == nil {
				t.Fatal("accepted")
			}
		})
	}
	p := example(t)
	p.Rules[3].Ports = []string{"443"}
	if e := p.validate(); e != nil {
		t.Fatal(e)
	}
}

func span(a, b string) Span { return Span{netip.MustParseAddr(a), netip.MustParseAddr(b)} }
func compile4(p Policy, r io.Reader, strict bool) (plan, error) {
	data := p.wanted()
	if len(p.active()) > 0 {
		if err := collect(v4, r, data, strict); err != nil {
			return plan{}, err
		}
	}
	return compile(p, map[family]regions{v4: data})
}

func TestRanges(t *testing.T) {
	x, e := merge([]Span{span("0.0.0.128", "0.0.1.0"), span("0.0.0.0", "0.0.0.130"), span("0.0.2.0", "0.0.2.0"), span("0.0.1.1", "0.0.1.255"), span("0.0.0.2", "0.0.0.5")})
	if e != nil || !reflect.DeepEqual(cidrs(x), []string{"0.0.0.0/23", "0.0.2.0/32"}) {
		t.Fatal(x, e)
	}
	if !reflect.DeepEqual(cidrs([]Span{span("255.255.255.254", "255.255.255.255")}), []string{"255.255.255.254/31"}) {
		t.Fatal("IPv4 end")
	}
	if _, e := merge([]Span{span("0.0.0.0", "255.255.255.255")}); e == nil {
		t.Fatal("/0")
	}
}

func TestDatabase(t *testing.T) {
	p := example(t)
	p.Rules[4].Enabled = true
	p.Rules[4].Extra = []string{"192.0.2.54"}
	text := sample(t)
	s, e := compile4(p, strings.NewReader(text), true)
	if e != nil {
		t.Fatal(e)
	}
	preview := s.preview()
	for _, v := range []string{"create table inet geo_gate_filter", "flags interval", "1.1.2.0/24", "1.1.3.0/24", "1.1.4.0/24", "1.1.5.0/24", "@extra_4_v4 counter accept", "tcp dport 9000-9010", "udp dport 9000-9010", "ct state established,related accept", "counter limit rate 5/second"} {
		t.Run(v, func(t *testing.T) {
			if !strings.Contains(preview, v) {
				t.Fatal("missing")
			}
		})
	}
	for _, v := range []string{"flush ruleset", "delete table", "1.1.11."} {
		if strings.Contains(preview, v) {
			t.Fatal(v)
		}
	}
	if strings.Count(preview, "counter drop") != 3 || strings.Count(preview, "1.1.2.0/24") != 1 {
		t.Fatal(preview)
	}
	for _, bad := range []string{"", text + "bad\n", strings.Replace(text, "1.1.2.127", "1.1.2.126", 1), strings.Replace(text, "1.1.2.128", "1.1.2.127", 1), strings.Replace(text, "255.255.255.255", "255.255.255.254", 1)} {
		if _, e := compile4(p, strings.NewReader(bad), true); e == nil {
			t.Fatal("accepted invalid data")
		}
	}
	if _, e := compile4(p, strings.NewReader("bad\n"+text), false); e != nil {
		t.Fatal(e)
	}
	p.Rules[0].Regions[0].Cities = append(p.Rules[0].Regions[0].Cities, "温州市")
	if _, e := compile4(p, strings.NewReader(text), true); e == nil {
		t.Fatal("missing region")
	}
	p.Enabled = false
	if plan, e := compile4(p, nil, true); e != nil || len(plan.Gates) > 0 {
		t.Fatal(e)
	}
}

func TestSnapshots(t *testing.T) {
	saved := stateDir
	stateDir = t.TempDir()
	defer func() { stateDir = saved }()
	p := example(t)
	v, sn, e := stage(p, inputs{v4: "../tests/full.txt"})
	if e != nil {
		t.Fatal(e)
	}
	got, e := load(v)
	if e != nil || !reflect.DeepEqual(sn, got) {
		t.Fatal(e)
	}
	if e = os.WriteFile(here(v.ID, "snapshot.json"), []byte("{}"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = load(v); e == nil {
		t.Fatal("accepted modified snapshot")
	}
	discard(v)
	if exists(here(v.ID)) {
		t.Fatal("cleanup")
	}
}
