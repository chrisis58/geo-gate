package main

import (
	"encoding/json"
	"strings"
	"testing"

	nft "github.com/google/nftables"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"
)

func acceptRule(setName string, ctr *expr.Counter) *nft.Rule {
	exprs := []expr.Any{&expr.Lookup{SourceRegister: 1, SetName: setName}}
	if ctr != nil {
		exprs = append(exprs, ctr)
	}
	exprs = append(exprs, accept())
	return &nft.Rule{Exprs: exprs}
}

func dropRule(ctr *expr.Counter) *nft.Rule {
	var exprs []expr.Any
	if ctr != nil {
		exprs = append(exprs, ctr)
	}
	exprs = append(exprs, &expr.Verdict{Kind: expr.VerdictDrop})
	return &nft.Rule{Exprs: exprs}
}

func logRule(id string, ctr *expr.Counter) *nft.Rule {
	var exprs []expr.Any
	if ctr != nil {
		exprs = append(exprs, ctr)
	}
	exprs = append(exprs,
		&expr.Limit{Type: expr.LimitTypePkts, Rate: 5, Unit: expr.LimitTimeSecond, Burst: 10},
		&expr.Log{Key: 1 << unix.NFTA_LOG_PREFIX, Data: []byte("geo-gate " + id + ": ")},
	)
	return &nft.Rule{Exprs: exprs}
}

func TestStatsAggregation(t *testing.T) {
	sn := snapshot{
		Policy: Policy{
			Name: "生产环境",
			Rules: []Rule{
				{ID: "ssh", Name: "SSH 运维"},
				{ID: "web", Name: "业务入口"},
				{ID: "api", Name: "灰度接口"},
				{ID: "pub", Name: "无白名单"},
			},
		},
		Plan: plan{
			Gates: []gate{
				{ID: "ssh", Mode: whitelistOnly, Protocols: []string{"tcp"}, Ports: []string{"22"}},
				{ID: "web", Mode: "enforce", Protocols: []string{"tcp"}, Ports: []string{"80", "443"}},
				{ID: "api", Mode: "log-only", Protocols: []string{"tcp", "udp"}, Ports: []string{"8080"}},
				{ID: "pub", Mode: "enforce", Protocols: []string{"tcp"}, Ports: []string{"9000"}},
			},
		},
	}
	gateRules := [][]*nft.Rule{
		{
			acceptRule("admin_v4", &expr.Counter{Packets: 100, Bytes: 12000}),
			acceptRule("extra_0_v6", &expr.Counter{Packets: 28, Bytes: 4794}),
			dropRule(&expr.Counter{Packets: 4512, Bytes: 277197}),
		},
		{
			acceptRule("admin_v4", &expr.Counter{Packets: 19, Bytes: 1229}),
			acceptRule("region_0_v4", &expr.Counter{Packets: 18000, Bytes: 1120000}),
			acceptRule("region_0_v6", &expr.Counter{Packets: 420, Bytes: 33434}),
			dropRule(&expr.Counter{Packets: 31805, Bytes: 1992294}),
		},
		{
			acceptRule("admin_v4", &expr.Counter{Packets: 0, Bytes: 0}),
			acceptRule("region_1_v4", &expr.Counter{Packets: 640, Bytes: 39322}),
			logRule("api", &expr.Counter{Packets: 95, Bytes: 5837}),
		},
		{
			acceptRule("region_2_v4", &expr.Counter{Packets: 5, Bytes: 300}),
			dropRule(&expr.Counter{Packets: 2, Bytes: 120}),
		},
	}

	got := buildStatsReport(statsReport{State: "active", Version: "gen-0123456789abcdef", PolicyName: "生产环境"}, sn, gateRules)
	if got.LegacyTable {
		t.Fatal("unexpected legacy flag")
	}
	if len(got.Rules) != 4 {
		t.Fatalf("expected 4 rules, got %d", len(got.Rules))
	}
	if got.Rules[0].WhitelistAccept == nil || got.Rules[0].WhitelistAccept.Packets != 128 || got.Rules[0].RegionAccept != nil {
		t.Fatalf("ssh counters: %+v", got.Rules[0])
	}
	if got.Rules[1].RegionAccept == nil || got.Rules[1].RegionAccept.Packets != 18420 || got.Rules[1].Unmatched.Packets != 31805 {
		t.Fatalf("web counters: %+v", got.Rules[1])
	}
	if got.Rules[2].WhitelistAccept == nil || got.Rules[2].WhitelistAccept.Packets != 0 || got.Rules[2].Unmatched.Packets != 95 {
		t.Fatalf("api counters: %+v", got.Rules[2])
	}
	if got.Rules[3].WhitelistAccept != nil {
		t.Fatalf("expected nil whitelist for pub, got %+v", got.Rules[3].WhitelistAccept)
	}
	if got.Totals.WhitelistAccept == nil || got.Totals.WhitelistAccept.Packets != 147 {
		t.Fatalf("total whitelist: %+v", got.Totals.WhitelistAccept)
	}
	if got.Totals.RegionAccept == nil || got.Totals.RegionAccept.Packets != 19065 {
		t.Fatalf("total region: %+v", got.Totals.RegionAccept)
	}
	if got.Totals.Unmatched == nil || got.Totals.Unmatched.Packets != 36414 {
		t.Fatalf("total unmatched: %+v", got.Totals.Unmatched)
	}

	text, err := formatStats(got, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`策略 "生产环境" (gen-0123456789abcdef) · 运行中`,
		"128 包 (16.4 KB)",
		"18,420 包 (1.1 MB)",
		"95* 包 (5.7 KB)",
		"合计",
		"* 表示 log-only 仅记录日志未实际丢包",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("missing %q in:\n%s", want, text)
		}
	}
	if strings.Contains(text, "旧版生成") {
		t.Fatalf("unexpected legacy notice:\n%s", text)
	}

	raw, err := formatStats(got, true)
	if err != nil {
		t.Fatal(err)
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
		t.Fatalf("invalid json: %v\n%s", err, raw)
	}
	if parsed["state"] != "active" {
		t.Fatalf("state=%v", parsed["state"])
	}
}

func TestStatsLegacyTable(t *testing.T) {
	sn := snapshot{
		Policy: Policy{
			Name: "升级前策略",
			Rules: []Rule{
				{ID: "web", Name: "业务"},
				{ID: "api", Name: "灰度"},
			},
		},
		Plan: plan{
			Gates: []gate{
				{ID: "web", Mode: "enforce", Protocols: []string{"tcp"}, Ports: []string{"443"}},
				{ID: "api", Mode: "log-only", Protocols: []string{"tcp"}, Ports: []string{"8080"}},
			},
		},
	}
	gateRules := [][]*nft.Rule{
		{
			acceptRule("admin_v4", nil),
			acceptRule("region_0_v4", nil),
			dropRule(&expr.Counter{Packets: 500, Bytes: 30000}),
		},
		{
			acceptRule("region_0_v4", nil),
			logRule("api", nil),
		},
	}

	got := buildStatsReport(statsReport{State: "active", Version: "gen-1111111111111111", PolicyName: "升级前策略"}, sn, gateRules)
	if !got.LegacyTable {
		t.Fatal("expected legacy flag")
	}
	if got.Rules[0].WhitelistAccept != nil || got.Rules[0].RegionAccept != nil || got.Rules[0].Unmatched == nil || got.Rules[0].Unmatched.Packets != 500 {
		t.Fatalf("unexpected web legacy stats: %+v", got.Rules[0])
	}
	if got.Rules[1].Unmatched != nil {
		t.Fatalf("expected nil log-only counter on legacy table: %+v", got.Rules[1])
	}
	if got.Totals.WhitelistAccept != nil || got.Totals.RegionAccept != nil {
		t.Fatalf("expected nil totals for missing columns: %+v", got.Totals)
	}
	text, err := formatStats(got, false)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(text, "当前运行表由旧版生成") || !strings.Contains(text, "sudo geogate restore") {
		t.Fatalf("missing legacy hint:\n%s", text)
	}
	raw, err := formatStats(got, true)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(raw, `"legacy_table": true`) || !strings.Contains(raw, `"whitelist_accept": null`) {
		t.Fatalf("unexpected legacy json:\n%s", raw)
	}
}

func TestStatsStatesAndFormatting(t *testing.T) {
	remZero := int64(0)
	cases := []struct {
		name     string
		report   statsReport
		wantText string
		wantJSON string
	}{
		{
			name:     "undeployed",
			report:   statsReport{State: "undeployed"},
			wantText: "尚未部署策略\n",
			wantJSON: `"rules": []`,
		},
		{
			name:     "disabled",
			report:   statsReport{State: "disabled", Version: "gen-0123456789abcdef"},
			wantText: "已停用，当前无运行中规则表\n",
			wantJSON: `"state": "disabled"`,
		},
		{
			name:     "empty",
			report:   statsReport{State: "empty", Version: "gen-0123456789abcdef", PolicyName: "空策略"},
			wantText: `策略 "空策略" (gen-0123456789abcdef) · 当前没有启用规则`,
			wantJSON: `"state": "empty"`,
		},
		{
			name:     "pending-zero",
			report:   statsReport{State: "pending", Version: "gen-0123456789abcdef", PolicyName: "试用策略", RemainingSeconds: &remZero},
			wantText: "试用中（剩余 0 秒），当前没有启用规则",
			wantJSON: `"remaining_seconds": 0`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			txt, err := formatStats(tc.report, false)
			if err != nil || !strings.Contains(txt, tc.wantText) {
				t.Fatalf("text=%q err=%v", txt, err)
			}
			js, err := formatStats(tc.report, true)
			if err != nil || !strings.Contains(js, tc.wantJSON) {
				t.Fatalf("json=%q err=%v", js, err)
			}
		})
	}

	single := statsReport{
		State:      "active",
		Version:    "gen-0123456789abcdef",
		PolicyName: "单规则",
		Rules: []ruleStats{{
			ID:        "ssh",
			Name:      "SSH",
			Protocols: []string{"tcp"},
			Ports:     []string{"22"},
			Mode:      whitelistOnly,
			Unmatched: &counterStat{Packets: 10, Bytes: 600},
		}},
	}
	txt, err := formatStats(single, false)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(txt, "合计") || strings.Contains(txt, "log-only") {
		t.Fatalf("unexpected footer/total for single enforce rule:\n%s", txt)
	}
	for _, line := range strings.Split(strings.TrimSuffix(txt, "\n"), "\n") {
		if strings.HasSuffix(line, " ") {
			t.Fatalf("trailing space in line %q", line)
		}
	}
	if formatCount(0) != "0" || formatCount(999) != "999" || formatCount(1000) != "1,000" || formatCount(1234567) != "1,234,567" {
		t.Fatal("formatCount mismatch")
	}
	if formatBytes(512) != "512 B" || formatBytes(1536) != "1.5 KB" || formatBytes(2<<20) != "2.0 MB" {
		t.Fatal("formatBytes mismatch")
	}
}

func TestStatsNetlink(t *testing.T) {
	isolated(t)
	oldDir := stateDir
	stateDir = t.TempDir()
	defer func() { stateDir = oldDir }()

	// Undeployed state returns cleanly without touching nftables.
	report, err := collectStats()
	if err != nil || report.State != "undeployed" {
		t.Fatalf("undeployed: %+v err=%v", report, err)
	}

	p := example(t)
	p.IPStack = "dual"
	v, sn, err := stage(p, inputs{"../tests/full.txt", "../tests/full6.txt"})
	if err != nil {
		t.Fatal(err)
	}
	s := state{Owner: token(16), Current: v}
	if s.Live, err = activate(s, sn.Plan); err != nil {
		t.Fatal(err)
	}
	defer replace(plan{}, s.Owner)
	if err = s.save(); err != nil {
		t.Fatal(err)
	}

	report, err = collectStats()
	if err != nil {
		t.Fatal(err)
	}
	if report.State != "active" || report.LegacyTable || len(report.Rules) != len(sn.Plan.Gates) {
		t.Fatalf("unexpected active report: %+v", report)
	}
	for _, r := range report.Rules {
		if r.WhitelistAccept == nil || r.RegionAccept == nil || r.Unmatched == nil {
			t.Fatalf("expected all counters on fresh table for %s: %+v", r.ID, r)
		}
	}

	// Active table tampered externally must be rejected instead of reporting mismatched counters.
	c, err := kernel()
	if err != nil {
		t.Fatal(err)
	}
	c.AddChain(&nft.Chain{Table: table, Name: "tampered"})
	if err := c.Flush(); err != nil {
		t.Fatal(err)
	}
	if _, err := collectStats(); err == nil {
		t.Fatal("expected tampered table error")
	}

	// Pending trial version reports trial state and remaining seconds.
	p2 := scopedPolicy(t)
	v2, sn2, err := stage(p2, inputs{"../tests/full.txt", "../tests/full6.txt"})
	if err != nil {
		t.Fatal(err)
	}
	live2, err := activate(s, sn2.Plan)
	if err != nil {
		t.Fatal(err)
	}
	s.Pending = &pending{Next: v2, Boot: boot(), Deadline: now() + int64(window), Live: live2}
	if err := s.save(); err != nil {
		t.Fatal(err)
	}
	report, err = collectStats()
	if err != nil {
		t.Fatal(err)
	}
	if report.State != "pending" || report.Version != v2.ID || report.RemainingSeconds == nil || *report.RemainingSeconds <= 0 {
		t.Fatalf("unexpected pending report: %+v", report)
	}
	if len(report.Rules) != 2 || report.Rules[1].RegionAccept != nil || report.Rules[1].WhitelistAccept == nil {
		t.Fatalf("unexpected scoped whitelist stats: %+v", report.Rules)
	}
	s.Pending = nil

	// Empty policy (no active rules) reports empty without requiring the kernel table.
	pEmpty := example(t)
	pEmpty.Enabled = false
	vEmpty, snEmpty, err := stage(pEmpty, inputs{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := activate(s, snEmpty.Plan); err != nil {
		t.Fatal(err)
	}
	s.Current = vEmpty
	s.Live = ""
	if err := s.save(); err != nil {
		t.Fatal(err)
	}
	report, err = collectStats()
	if err != nil || report.State != "empty" || len(report.Rules) != 0 {
		t.Fatalf("unexpected empty report: %+v err=%v", report, err)
	}

	// Disabled state reports cleanly even after removing table.
	s.Current = v
	s.Live = live2
	s.Disabled = true
	if err := s.save(); err != nil {
		t.Fatal(err)
	}
	report, err = collectStats()
	if err != nil || report.State != "disabled" {
		t.Fatalf("disabled: %+v err=%v", report, err)
	}

	// Missing table while active must error rather than return stale data.
	s.Disabled = false
	if err := s.save(); err != nil {
		t.Fatal(err)
	}
	if _, err := collectStats(); err == nil {
		t.Fatal("expected missing table error")
	}
}
