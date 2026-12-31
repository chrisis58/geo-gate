package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	nft "github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

var foreign = errors.New("inet " + tableName + " 归属不匹配，拒绝覆盖或删除")
var table = &nft.Table{Family: nft.TableFamilyINet, Name: tableName}

func marker(owner string) string { return "geo_gate_owner_" + owner }

func kernel() (*nft.Conn, error) {
	return nft.New(nft.WithSockOptions(func(c *netlink.Conn) error {
		// One atomic transaction may contain many thousands of interval boundaries.
		if err := c.SetReadBuffer(16 << 20); err != nil {
			return err
		}
		if err := c.SetWriteBuffer(32 << 20); err != nil {
			return err
		}
		return c.SetDeadline(time.Now().Add(20 * time.Second))
	}))
}

func ours(t *nft.Table) bool { return t.Family == table.Family && t.Name == tableName }
func owned(c *nft.Conn, owner string) (bool, error) {
	ts, err := c.ListTablesOfFamily(table.Family)
	if err != nil {
		return false, err
	}
	if !slices.ContainsFunc(ts, ours) {
		return false, nil
	}
	if owner == "" {
		return false, foreign
	}
	chains, err := c.ListChainsOfTableFamily(table.Family)
	if err != nil {
		return false, err
	}
	for _, ch := range chains {
		if ours(ch.Table) && ch.Name == marker(owner) {
			return true, nil
		}
	}
	return false, foreign
}

func boundaries(ranges []Span) []nft.SetElement {
	var vals []nft.SetElement
	add := func(x netip.Addr, end bool) {
		vals = append(vals, nft.SetElement{Key: x.AsSlice(), IntervalEnd: end})
	}
	if !ranges[0].Lo.IsUnspecified() {
		add(familyOf(ranges[0].Lo).zero(), true)
	}
	for _, r := range ranges {
		add(r.Lo, false)
		if next := r.Hi.Next(); next.IsValid() {
			add(next, true)
		}
	}
	return vals
}

func equal(data []byte) *expr.Cmp    { return &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: data} }
func meta(k expr.MetaKey) *expr.Meta { return &expr.Meta{Key: k, Register: 1} }
func payload(base expr.PayloadBase, offset, size uint32) *expr.Payload {
	return &expr.Payload{DestRegister: 1, Base: base, Offset: offset, Len: size}
}

func accept() *expr.Verdict { return &expr.Verdict{Kind: expr.VerdictAccept} }
func portMatch(port string) expr.Any {
	lo, hi := portPair(port)
	start := binary.BigEndian.AppendUint16(nil, uint16(lo))
	if lo == hi {
		return equal(start)
	}
	return &expr.Range{Op: expr.CmpOpEq, Register: 1, FromData: start, ToData: binary.BigEndian.AppendUint16(nil, uint16(hi))}
}

func queue(c *nft.Conn, p plan, owner string, present bool) error {
	// The marker deletion is part of the same transaction as the table deletion.
	// Exclusive create protects against a foreign table appearing after lookup.
	if present {
		c.DelChain(&nft.Chain{Table: table, Name: marker(owner)})
		c.DelTable(table)
	}
	if len(p.Gates) == 0 {
		return nil
	}
	c.CreateTable(table)
	c.AddChain(&nft.Chain{Table: table, Name: marker(owner)})
	sets := map[string]*nft.Set{}
	for i, s := range p.Sets {
		set := &nft.Set{Table: table, Name: s.Name, ID: uint32(i + 1), KeyType: nft.TypeIPAddr, Interval: true, AutoMerge: true}
		if s.Ranges[0].Lo.Is6() {
			set.KeyType = nft.TypeIP6Addr
		}
		if err := c.AddSet(set, nil); err != nil {
			return err
		}
		// Limit each nested attribute to less than 64 KiB, but flush only once.
		for part := range slices.Chunk(boundaries(s.Ranges), 1024) {
			if err := c.SetAddElements(set, part); err != nil {
				return err
			}
		}
		sets[s.Name] = set
	}
	policy := nft.ChainPolicyAccept
	input := c.AddChain(&nft.Chain{Table: table, Name: "input", Type: nft.ChainTypeFilter,
		Hooknum: nft.ChainHookInput, Priority: nft.ChainPriorityFilter, Policy: &policy})
	add := func(ch *nft.Chain, terms ...expr.Any) { c.AddRule(&nft.Rule{Table: table, Chain: ch, Exprs: terms}) }
	zero := make([]byte, 4)
	add(input, &expr.Ct{Key: expr.CtKeySTATE, Register: 1},
		&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 4, Mask: binaryutil.NativeEndian.PutUint32(expr.CtStateBitESTABLISHED | expr.CtStateBitRELATED), Xor: zero},
		&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: zero}, accept())
	lo := make([]byte, unix.IFNAMSIZ)
	copy(lo, "lo")
	add(input, meta(expr.MetaKeyIIFNAME), equal(lo), accept())
	for i, g := range p.Gates {
		gate := c.AddChain(&nft.Chain{Table: table, Name: fmt.Sprintf("gate_%d", i)})
		for _, name := range g.Sets {
			s := sets[name]
			if s == nil {
				return fmt.Errorf("缺失地址集合 %s", name)
			}
			proto, offset := byte(unix.NFPROTO_IPV4), uint32(12)
			if s.KeyType == nft.TypeIP6Addr {
				proto, offset = unix.NFPROTO_IPV6, 8
			}
			add(gate, meta(expr.MetaKeyNFPROTO), equal([]byte{proto}),
				payload(expr.PayloadBaseNetworkHeader, offset, s.KeyType.Bytes),
				&expr.Lookup{SourceRegister: 1, SetName: name, SetID: s.ID},
				&expr.Counter{}, accept())
		}
		if g.Mode != "log-only" {
			add(gate, &expr.Counter{}, &expr.Verdict{Kind: expr.VerdictDrop})
		} else {
			add(gate, &expr.Counter{},
				&expr.Limit{Type: expr.LimitTypePkts, Rate: 5, Unit: expr.LimitTimeSecond, Burst: 10},
				&expr.Log{Key: 1 << unix.NFTA_LOG_PREFIX, Data: []byte("geo-gate " + g.ID + ": ")})
		}
		for _, proto := range g.Protocols {
			var num byte = unix.IPPROTO_TCP
			if proto == "udp" {
				num = unix.IPPROTO_UDP
			}
			for _, port := range g.Ports {
				add(input, meta(expr.MetaKeyL4PROTO), equal([]byte{num}), payload(expr.PayloadBaseTransportHeader, 2, 2),
					portMatch(port), &expr.Verdict{Kind: expr.VerdictJump, Chain: gate.Name})
			}
		}
	}
	return nil
}

func replace(p plan, owner string) error {
	if len(owner) != 32 {
		return fmt.Errorf("无效归属标识")
	}
	c, err := kernel()
	if err != nil {
		return err
	}
	present, err := owned(c, owner)
	if err != nil {
		return err
	}
	if err = queue(c, p, owner, present); err != nil {
		return err
	}
	return c.Flush()
}

// Hash only this table. Exclude volatile counters, sort unordered objects,
// and preserve rule order and expression types.
func fingerprint(c *nft.Conn) (string, error) {
	h := sha256.New()
	enc := json.NewEncoder(h)
	chains, err := c.ListChainsOfTableFamily(table.Family)
	if err != nil {
		return "", err
	}
	slices.SortFunc(chains, func(a, b *nft.Chain) int { return strings.Compare(a.Name, b.Name) })
	for _, ch := range chains {
		if !ours(ch.Table) {
			continue
		}
		if err = enc.Encode(ch); err != nil {
			return "", err
		}
		rules, e := c.GetRules(table, ch)
		if e != nil {
			return "", e
		}
		for _, r := range rules {
			fmt.Fprintf(h, "rule:%x\n", r.UserData)
			for _, x := range r.Exprs {
				fmt.Fprintf(h, "%T:", x)
				if _, ok := x.(*expr.Counter); ok {
					continue
				}
				if e = enc.Encode(x); e != nil {
					return "", e
				}
			}
		}
	}
	sets, err := c.GetSets(table)
	if err != nil {
		return "", err
	}
	slices.SortFunc(sets, func(a, b *nft.Set) int { return strings.Compare(a.Name, b.Name) })
	for _, set := range sets {
		if err = enc.Encode(set); err != nil {
			return "", err
		}
		items, e := c.GetSetElements(set)
		if e != nil {
			return "", e
		}
		slices.SortFunc(items, func(a, b nft.SetElement) int { return bytes.Compare(a.Key, b.Key) })
		for _, v := range items {
			fmt.Fprintf(h, "%x:%x:%t:%x\n", v.Key, v.KeyEnd, v.IntervalEnd, v.Val)
		}
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
