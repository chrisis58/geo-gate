package main

import (
	"errors"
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
	f, e := os.Open(db)
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	plan1, e := compile(p, f, true)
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
}
