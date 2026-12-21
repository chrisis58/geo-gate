package main

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func scopedPolicy(t *testing.T) Policy {
	t.Helper()
	p, err := loadPolicy("../examples/scoped-whitelist.json")
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestScopedWhitelist(t *testing.T) {
	p := scopedPolicy(t)
	p.Rules[0].Name = "renamed"
	p.Whitelist = append(p.Whitelist, Admin{Scope: "selected", RuleIDs: []string{"admin"}, Address: "2001:db8::99", Enabled: false})
	sn, _, err := build(p, inputs{"../tests/full.txt", "../tests/full6.txt"}, "", true)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(sn.Plan.Gates[0].Sets, []string{"admin_v4", "extra_0_v6", "region_0_v4", "region_0_v6"}) ||
		!slices.Equal(sn.Plan.Gates[1].Sets, []string{"admin_v4", "extra_1_v4", "extra_1_v6"}) {
		t.Fatal(sn.Plan.Gates)
	}
	if strings.Contains(sn.Plan.preview(), "2001:db8::99") || strings.Count(sn.Plan.preview(), "counter drop") != 2 {
		t.Fatal(sn.Plan.preview())
	}
	p.Rules[0].Enabled = false
	if timerText(p) != "" {
		t.Fatal("unexpected database timer")
	}
	sn, digest, err := build(p, inputs{v4: "does-not-exist"}, "", true)
	if err != nil || digest != "" || strings.Contains(sn.Plan.preview(), "region_") || !strings.Contains(sn.Plan.preview(), "counter drop") {
		t.Fatal(sn, err)
	}
	if !slices.Equal(sn.Plan.Gates[0].Sets, []string{"admin_v4", "extra_0_v4", "extra_0_v6"}) {
		t.Fatal(sn.Plan.Gates)
	}
}

func TestScopeValidation(t *testing.T) {
	for name, mutate := range map[string]func(*Policy){
		"empty scope":        func(p *Policy) { p.Whitelist[0].Scope = "" },
		"invalid scope":      func(p *Policy) { p.Whitelist[0].Scope = "any" },
		"all with list":      func(p *Policy) { p.Whitelist[0].RuleIDs = []string{"db"} },
		"unscoped with list": func(p *Policy) { p.Whitelist[0].Scope = ""; p.Whitelist[0].RuleIDs = []string{"db"} },
		"missing list":       func(p *Policy) { p.Whitelist[1].RuleIDs = nil },
		"orphan disabled":    func(p *Policy) { p.Whitelist[1].Enabled = false; p.Whitelist[1].RuleIDs = []string{"deleted"} },
		"duplicate":          func(p *Policy) { p.Whitelist[1].RuleIDs = []string{"db", "db"} },
		"any region":         func(p *Policy) { p.Rules[1].Regions = p.Rules[0].Regions },
		"last address": func(p *Policy) {
			p.Whitelist[0].Enabled = false
			p.Whitelist[1].RuleIDs = []string{"admin"}
			p.Whitelist[2].Enabled = false
		},
		"v6 full":       func(p *Policy) { p.Whitelist[1].Address = "::/1"; p.Whitelist[2].Address = "8000::/1" },
		"combined full": func(p *Policy) { p.Whitelist[0].Address = "0.0.0.0/1"; p.Whitelist[2].Address = "128.0.0.0/1" },
	} {
		t.Run(name, func(t *testing.T) {
			p := scopedPolicy(t)
			mutate(&p)
			if p.validate() == nil {
				t.Fatal("accepted")
			}
		})
	}
	p := scopedPolicy(t)
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	for _, replacement := range []string{`"scope":""`, `"rule_ids":["db"]`, `"scope":"all","rule_ids":[]`} {
		if _, err := parsePolicy([]byte(strings.Replace(string(raw), `"scope":"all"`, replacement, 1))); err == nil {
			t.Fatal(replacement)
		}
	}
	p.Whitelist[1].Address = "::/1"
	p.Whitelist[1].RuleIDs = []string{"admin"}
	p.Whitelist[2].Address = "8000::/1"
	if err := p.validate(); err != nil {
		t.Fatal("distinct grants do not combine", err)
	}
	p.Whitelist = nil
	p.Rules[1].Enabled = false
	if err := p.validate(); err != nil {
		t.Fatal("disabled draft", err)
	}
}

func TestLegacyWhitelist(t *testing.T) {
	p := example(t)
	if len(p.admins()) != 2 {
		t.Fatal(p.Whitelist)
	}
	p.Rules[1].Extra = []string{"2001:db8::2"}
	if len(p.selected(p.Rules[0])) != 0 || !slices.Equal(p.selected(p.Rules[1]), p.Rules[1].Extra) {
		t.Fatal("legacy grant changed scope")
	}
}
