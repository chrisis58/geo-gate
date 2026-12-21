package main

import (
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"

	nft "github.com/google/nftables"
)

func isolated(t *testing.T) {
	if os.Getenv("GEOGATE_TEST_NETNS") != "yes" {
		t.Skip("需要专用测试网络命名空间")
	}
	a, e := os.Readlink("/proc/self/ns/net")
	b, f := os.Readlink("/proc/1/ns/net")
	if e != nil || f != nil || a == b {
		t.Fatal("非隔离网络")
	}
	c, e := kernel()
	if e != nil {
		t.Fatal(e)
	}
	tables, e := c.ListTables()
	if e != nil || len(tables) > 0 {
		t.Fatal("测试网络非空", e)
	}
}

func TestNetlink(t *testing.T) {
	isolated(t)
	owner := strings.Repeat("a", 32)
	p, e := loadPolicy("../examples/policy.json")
	if e != nil {
		t.Fatal(e)
	}
	p.Rules[4].Enabled = true
	db := os.Getenv("GEOGATE_TEST_DB")
	if db == "" {
		db = "../tests/full.txt"
	}
	db6 := os.Getenv("GEOGATE_TEST_DB6")
	if db6 == "" {
		db6 = "../tests/full6.txt"
	}
	p.IPStack = "dual"
	sn, _, e := build(p, inputs{db, db6}, "", true)
	plan1 := sn.Plan
	if e != nil {
		t.Fatal(e)
	}
	t.Log(len(plan1.Sets), len(plan1.preview()))
	c, e := kernel()
	if e != nil {
		t.Fatal(e)
	}
	if err := replace(plan1, owner); err != nil {
		t.Fatal("首次写入", err)
	}
	h, e := fingerprint(c)
	if e != nil {
		t.Fatal("读取", e)
	}
	t.Log(h)
	if err := replace(plan1, owner); err != nil {
		t.Fatal("重复替换", err)
	}
	if h2, e := fingerprint(c); e != nil || h != h2 {
		t.Fatal("摘要", h2, e)
	}
	if err := replace(plan{}, strings.Repeat("b", 32)); !errors.Is(err, foreign) {
		t.Fatal("外部表", err)
	}
	if err := replace(plan{}, owner); err != nil {
		t.Fatal("移除", err)
	}
	c.AddTable(table)
	c.AddChain(&nft.Chain{Table: table, Name: "foreign"})
	if err := c.Flush(); err != nil {
		t.Fatal(err)
	}
	for _, existed := range []bool{false, true} {
		if err := queue(c, plan1, owner, existed); err != nil {
			t.Fatal(err)
		}
		if err := c.Flush(); err == nil {
			t.Fatal("并发覆盖外部表", existed)
		}
		if _, err := c.ListChain(table, "foreign"); err != nil {
			t.Fatal("外部表被改动", err)
		}
	}

	c.DelTable(table)
	if err := c.Flush(); err != nil {
		t.Fatal(err)
	}
}

type mockDB map[string]string

func (db mockDB) RoundTrip(req *http.Request) (*http.Response, error) {
	body, ok := db[req.URL.String()]
	if !ok {
		return nil, errors.New("unavailable database")
	}
	return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
}

// Run the timer's actual update path in the isolated kernel with repeatable
// upstream responses. No public network or systemd configuration is needed.
func TestDualRefresh(t *testing.T) {
	isolated(t)
	oldDir, transport := stateDir, http.DefaultTransport
	defer func() { stateDir = oldDir; http.DefaultTransport = transport }()
	stateDir = t.TempDir()
	p := example(t)
	p.IPStack = "dual"
	ipv6, err := os.ReadFile("../tests/full6.txt")
	if err != nil {
		t.Fatal(err)
	}
	url4 := sources["github"]
	url6 := strings.Replace(url4, "ipv4_source", "ipv6_source", 1)
	db := mockDB{url4: sample(t), url6: string(ipv6)}
	http.DefaultTransport = db
	v, sn, err := stage(p, inputs{})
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
	check := func(fail bool) state {
		t.Helper()
		if e := deploy("update", options{}); (e != nil) != fail {
			t.Fatalf("expected failure %v, got %v", fail, e)
		}
		got, e := readState()
		if e != nil {
			t.Fatal(e)
		}
		if h, e := liveHash(); e != nil || h != got.Live {
			t.Fatal("kernel drift", e)
		}
		return got
	}
	if check(false) != s {
		t.Fatal("rewrote unchanged databases")
	}
	delete(db, url6)
	if check(true) != s {
		t.Fatal("lost last known good on IPv6 failure")
	}
	db[url6] = strings.Replace(string(ipv6), "::3|", "::2|", 1)
	if check(true) != s {
		t.Fatal("partial update")
	}
	db[url6] = strings.Replace(string(ipv6), "浙江省|0", "浙江省|杭州市", 1)
	next := check(false)
	if next.Previous != v || next.Current.DBHash == v.DBHash || next.Live == s.Live {
		t.Fatal("IPv6-only change ignored")
	}
	if check(false) != next {
		t.Fatal("unexpected second publish")
	}
	delete(db, url4)
	if check(true) != next {
		t.Fatal("lost dual stack on IPv4 failure")
	}
}
