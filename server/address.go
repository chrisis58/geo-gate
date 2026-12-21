package main

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

type family int

const (
	v4 family = 4
	v6 family = 6
)

func (f family) zero() netip.Addr {
	if f == v6 {
		return netip.IPv6Unspecified()
	}
	return netip.IPv4Unspecified()
}
func familyOf(a netip.Addr) family {
	if a.Is6() {
		return v6
	}
	return v4
}

type Span struct{ Lo, Hi netip.Addr }

// Pre-dual-stack snapshots stored IPv4 endpoints as unsigned integers.
func (s *Span) UnmarshalJSON(data []byte) error {
	type plain Span
	if err := json.Unmarshal(data, (*plain)(s)); err == nil {
		if !s.Lo.IsValid() || s.Lo.BitLen() != s.Hi.BitLen() || s.Hi.Less(s.Lo) {
			return fmt.Errorf("快照地址区间无效")
		}
		return nil
	}
	var old struct{ Lo, Hi uint32 }
	if err := json.Unmarshal(data, &old); err != nil {
		return err
	}
	addr := func(n uint32) netip.Addr {
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], n)
		return netip.AddrFrom4(b)
	}
	*s = Span{addr(old.Lo), addr(old.Hi)}
	return nil
}

// last returns the inclusive upper endpoint of an aligned prefix.
func last(a netip.Addr, prefix int) netip.Addr {
	b := a.As16()
	for i, n := 15, a.BitLen()-prefix; n > 0; i, n = i-1, n-8 {
		b[i] |= 0xff >> max(0, 8-n)
	}
	end := netip.AddrFrom16(b)
	if a.Is4() {
		return end.Unmap()
	}
	return end
}

func merge(in []Span) ([]Span, error) {
	slices.SortFunc(in, func(a, b Span) int { return a.Lo.Compare(b.Lo) })
	out := in[:0]
	for _, x := range in {
		n := len(out)
		if n == 0 || (out[n-1].Hi.Less(x.Lo) && out[n-1].Hi.Next() != x.Lo) {
			out = append(out, x)
		} else if out[n-1].Hi.Less(x.Hi) {
			out[n-1].Hi = x.Hi
		}
	}
	if len(out) == 1 && out[0].Lo.IsUnspecified() && !out[0].Hi.Next().IsValid() {
		return nil, fmt.Errorf("拒绝放行全部 IPv%d 地址", familyOf(out[0].Lo))
	}
	return out, nil
}

func cidrs(list []Span) (out []string) {
	for _, x := range list {
		for a := x.Lo; a.IsValid() && !x.Hi.Less(a); {
			// Find the largest aligned block that fits without overflowing at the last IP.
			lo, hi := 0, a.BitLen()
			for lo < hi {
				m := (lo + hi) / 2
				if netip.PrefixFrom(a, m).Masked().Addr() != a || x.Hi.Less(last(a, m)) {
					lo = m + 1
				} else {
					hi = m
				}
			}
			out = append(out, netip.PrefixFrom(a, lo).String())
			a = last(a, lo).Next()
		}
	}
	return
}

func addresses(values []string) (map[family][]Span, error) {
	out := map[family][]Span{}
	seen := map[netip.Prefix]bool{}
	for _, s := range values {
		var p netip.Prefix
		if strings.Contains(s, "/") {
			p, _ = netip.ParsePrefix(s)
		} else if a, e := netip.ParseAddr(s); e == nil && a.Zone() == "" {
			p = netip.PrefixFrom(a, a.BitLen())
		}
		if !p.IsValid() || p.Addr().Is4In6() || p.Bits() <= 0 || p != p.Masked() {
			return nil, fmt.Errorf("非法 IPv4/IPv6 地址或 CIDR %q", s)
		}
		if seen[p] {
			return nil, fmt.Errorf("白名单地址重复 %s", s)
		}
		seen[p] = true
		f := familyOf(p.Addr())
		out[f] = append(out[f], Span{p.Addr(), last(p.Addr(), p.Bits())})
	}
	for f, list := range out {
		spans, err := merge(list)
		if err != nil {
			return nil, err
		}
		out[f] = spans
	}
	return out, nil
}
