package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"

	nft "github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/google/nftables/xt"
	"golang.org/x/sys/unix"
)

func overlaps(p Policy, proto string, lo, hi uint16) bool {
	for _, rule := range p.active() {
		for _, pr := range rule.Protocols {
			if pr != proto {
				continue
			}
			for _, port := range rule.Ports {
				a, b := portPair(port)
				if a <= int(hi) && b >= int(lo) {
					return true
				}
			}
		}
	}
	return false
}

func matchPorts(terms []expr.Any) (proto string, lo, hi uint16, action string) {
	var protocol, port bool
	action = "核查条件"
	for _, term := range terms {
		switch x := term.(type) {
		case *expr.Meta:
			protocol = x.Key == expr.MetaKeyL4PROTO
			port = false
		case *expr.Payload:
			protocol = x.Base == expr.PayloadBaseNetworkHeader && x.Len == 1 && (x.Offset == 9 || x.Offset == 6)
			port = x.Base == expr.PayloadBaseTransportHeader && x.Offset == 2 && x.Len == 2
		case *expr.Cmp:
			if protocol && len(x.Data) == 1 {
				switch x.Data[0] {
				case unix.IPPROTO_TCP:
					proto = "tcp"
				case unix.IPPROTO_UDP:
					proto = "udp"
				}
			}
			if port && len(x.Data) == 2 {
				lo = binary.BigEndian.Uint16(x.Data)
				hi = lo
			}
		case *expr.Range:
			if port && len(x.FromData) == 2 && len(x.ToData) == 2 {
				lo = binary.BigEndian.Uint16(x.FromData)
				hi = binary.BigEndian.Uint16(x.ToData)
			}
		case *expr.Match:
			switch m := x.Info.(type) {
			case *xt.Tcp:
				proto = "tcp"
				lo, hi = m.DstPorts[0], m.DstPorts[1]
			case *xt.Udp:
				proto = "udp"
				lo, hi = m.DstPorts[0], m.DstPorts[1]
			}
		case *expr.Verdict:
			switch x.Kind {
			case expr.VerdictDrop:
				action = "DROP"
			case expr.VerdictAccept:
				action = "ACCEPT"
			}
		case *expr.Reject:
			action = "REJECT"
		}
	}
	return
}

func otherInputs(c *nft.Conn, p Policy) error {
	chains, e := c.ListChains()
	if e != nil {
		return e
	}
	var todo []*nft.Chain
	seen := map[string]bool{}
	ufw, fw := false, false
	for _, ch := range chains {
		if ours(ch.Table) {
			continue
		}
		if strings.HasPrefix(ch.Name, "ufw-") || strings.HasPrefix(ch.Name, "ufw6-") {
			ufw = true
		}
		if ch.Table.Name == "firewalld" {
			fw = true
		}
		if ch.Hooknum == nil || *ch.Hooknum != *nft.ChainHookInput {
			continue
		}
		policy := "accept"
		if ch.Policy != nil && *ch.Policy == nft.ChainPolicyDrop {
			policy = "drop"
		}
		var prio int
		if ch.Priority != nil {
			prio = int(*ch.Priority)
		}
		fmt.Printf("[注意] 其他入站链 %s/%s，优先级 %d，默认 %s\n", ch.Table.Name, ch.Name, prio, policy)
		todo = append(todo, ch)
	}
	fmt.Printf("[信息] UFW=%t firewalld=%t（按内核规则特征识别）\n", ufw, fw)
	if len(p.active()) == 0 {
		return nil
	}
	for len(todo) > 0 {
		ch := todo[0]
		todo = todo[1:]
		k := fmt.Sprintf("%d/%s/%s", ch.Table.Family, ch.Table.Name, ch.Name)
		if seen[k] {
			continue
		}
		seen[k] = true
		rules, e := c.GetRules(ch.Table, ch)
		if e != nil {
			fmt.Println("[注意] 无法展开外部链", k, e)
			continue
		}
		for _, r := range rules {
			for _, term := range r.Exprs {
				if v, ok := term.(*expr.Verdict); ok && (v.Kind == expr.VerdictJump || v.Kind == expr.VerdictGoto) {
					todo = append(todo, &nft.Chain{Table: ch.Table, Name: v.Chain})
				}
			}
			proto, lo, hi, action := matchPorts(r.Exprs)
			if lo > 0 && overlaps(p, proto, lo, hi) {
				fmt.Printf("[注意] %s 涉及相同端口 %s %d-%d %s\n", k, proto, lo, hi, action)
			}
		}
	}
	return nil
}

func status(s state) error {
	if s.Disabled {
		fmt.Println("已停用，自动更新和开机恢复已暂停")
	}
	if t := s.Pending; t != nil {
		fmt.Printf("待确认 %s，剩余 %.0f 秒\nsudo geogate confirm %s\n", t.Next.ID, t.remaining().Seconds(), t.Next.ID)
	}
	if s.Current.ID == "" {
		fmt.Println("尚无已确认策略")
		return nil
	}
	for i, v := range []version{s.Current, s.Previous} {
		if v.ID == "" {
			continue
		}
		sn, e := load(v)
		if e != nil {
			return e
		}
		fmt.Printf("%s %s %q 启用规则 %d 协议栈 %s 数据源 %s\n", []string{"最近已确认", "上一版"}[i], v.ID, sn.Policy.Name, len(sn.Plan.Gates), sn.Policy.IPStack, sn.Policy.Update.Source)
	}
	return nil
}

func doctor() error {
	fmt.Println("[信息]", runtime.Version(), runtime.GOARCH, "NETLINK_NETFILTER / inet", tableName)
	var issues []error
	report := func(e error) {
		if e != nil {
			issues = append(issues, e)
		}
	}
	for _, prog := range []string{"systemd-run", "systemctl"} {
		_, err := exec.LookPath(prog)
		report(err)
	}
	stateText, err := runSystem("systemctl", "show", "--property=SystemState", "--value")
	report(err)
	fmt.Println("[信息] systemd", stateText)
	c, err := kernel()
	if err != nil {
		return err
	}
	s, err := readState()
	if os.IsNotExist(err) && !exists(binaryPath) {
		fmt.Println("[注意] 未安装")
	} else {
		report(err)
	}
	sn, err := load(s.Current)
	report(err)
	report(status(s))
	if exists(binaryPath) {
		names, e := files()
		if e == nil {
			e = verifyInstall(names, true)
		}
		report(e)
		for _, pair := range [][2]string{{"is-enabled", restoreUnit}, {"is-enabled", monitor}, {"is-active", monitor}, {"is-active", timer}} {
			if pair[1] == timer && (s.Disabled || timerText(sn.Policy) == "") {
				continue
			}
			value, e := runSystem("systemctl", pair[0], pair[1])
			report(e)
			if e == nil {
				fmt.Println("[正常]", pair[1], value)
			}
		}
	}
	live := s.Live
	expected := sn.Plan
	if s.Disabled {
		expected = plan{}
	}
	if t := s.Pending; t != nil {
		candidate, e := load(t.Next)
		report(e)
		live = t.Live
		expected = candidate.Plan
		sn = candidate
	}
	missing, err := inspect(s, expected, live)
	report(err)
	if missing {
		report(errors.New("专用表丢失，可执行 geogate reconcile"))
	} else if err == nil && live != "" {
		fmt.Println("[正常] 运行中规则摘要一致")
	}
	report(otherInputs(c, sn.Policy))
	return errors.Join(issues...)
}
