package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"slices"
	"strconv"
	"strings"
	"unicode"

	nft "github.com/google/nftables"
	"github.com/google/nftables/expr"
)

type counterStat struct {
	Packets uint64 `json:"packets"`
	Bytes   uint64 `json:"bytes"`
}

type statsTotals struct {
	WhitelistAccept *counterStat `json:"whitelist_accept"`
	RegionAccept    *counterStat `json:"region_accept"`
	Unmatched       *counterStat `json:"unmatched"`
}

type ruleStats struct {
	ID              string       `json:"id"`
	Name            string       `json:"name"`
	Protocols       []string     `json:"protocols"`
	Ports           []string     `json:"ports"`
	Mode            string       `json:"mode"`
	WhitelistAccept *counterStat `json:"whitelist_accept"`
	RegionAccept    *counterStat `json:"region_accept"`
	Unmatched       *counterStat `json:"unmatched"`
}

type statsReport struct {
	State            string      `json:"state"`
	Version          string      `json:"version,omitempty"`
	PolicyName       string      `json:"policy_name,omitempty"`
	RemainingSeconds *int64      `json:"remaining_seconds,omitempty"`
	LegacyTable      bool        `json:"legacy_table,omitempty"`
	Rules            []ruleStats `json:"rules"`
	Totals           statsTotals `json:"totals"`
}

func runStats(asJSON bool) error {
	report, err := collectStats()
	if err != nil {
		return err
	}
	out, err := formatStats(report, asJSON)
	if err != nil {
		return err
	}
	fmt.Print(out)
	return nil
}

func collectStats() (statsReport, error) {
	s, err := readState()
	if os.IsNotExist(err) {
		return statsReport{State: "undeployed", Rules: []ruleStats{}}, nil
	}
	if err != nil {
		return statsReport{}, err
	}

	var (
		report = statsReport{Rules: []ruleStats{}}
		sn     snapshot
		live   string
	)
	switch {
	case s.Pending != nil:
		sn, err = load(s.Pending.Next)
		if err != nil {
			return statsReport{}, err
		}
		report.State = "pending"
		report.Version = s.Pending.Next.ID
		report.PolicyName = sn.Policy.Name
		rem := int64(math.Round(s.Pending.remaining().Seconds()))
		report.RemainingSeconds = &rem
		live = s.Pending.Live
	case s.Disabled:
		report.State = "disabled"
		report.Version = s.Current.ID
		return report, nil
	case s.Current.ID == "":
		report.State = "undeployed"
		return report, nil
	default:
		sn, err = load(s.Current)
		if err != nil {
			return statsReport{}, err
		}
		report.State = "active"
		report.Version = s.Current.ID
		report.PolicyName = sn.Policy.Name
		live = s.Live
	}

	c, err := kernel()
	if err != nil {
		return statsReport{}, err
	}
	missing, err := inspectConn(c, s, sn.Plan, live)
	if err != nil {
		return statsReport{}, err
	}
	if missing {
		return statsReport{}, errors.New("专用表丢失，可执行 geogate reconcile")
	}
	if len(sn.Plan.Gates) == 0 {
		if report.State == "active" {
			report.State = "empty"
		}
		return report, nil
	}

	gateRules := make([][]*nft.Rule, len(sn.Plan.Gates))
	for i := range sn.Plan.Gates {
		rules, err := c.GetRules(table, &nft.Chain{Table: table, Name: fmt.Sprintf("gate_%d", i)})
		if err != nil {
			return statsReport{}, err
		}
		gateRules[i] = rules
	}
	return buildStatsReport(report, sn, gateRules), nil
}

func buildStatsReport(base statsReport, sn snapshot, gateRules [][]*nft.Rule) statsReport {
	names := make(map[string]string, len(sn.Policy.Rules))
	for _, r := range sn.Policy.Rules {
		names[r.ID] = r.Name
	}
	base.Rules = make([]ruleStats, 0, len(sn.Plan.Gates))
	base.Totals = statsTotals{}
	for i, g := range sn.Plan.Gates {
		var rules []*nft.Rule
		if i < len(gateRules) {
			rules = gateRules[i]
		}
		name := names[g.ID]
		if name == "" {
			name = g.ID
		}
		rs, legacy := summarizeGate(g, name, rules)
		if legacy {
			base.LegacyTable = true
		}
		base.Rules = append(base.Rules, rs)
		mergeCounter(&base.Totals.WhitelistAccept, rs.WhitelistAccept)
		mergeCounter(&base.Totals.RegionAccept, rs.RegionAccept)
		mergeCounter(&base.Totals.Unmatched, rs.Unmatched)
	}
	return base
}

// Keep missing counters distinct from zero so an upgraded binary reading an
// older kernel table does not report untracked dimensions as zero traffic.
func summarizeGate(g gate, name string, rules []*nft.Rule) (ruleStats, bool) {
	rs := ruleStats{
		ID:        g.ID,
		Name:      name,
		Protocols: slices.Clone(g.Protocols),
		Ports:     slices.Clone(g.Ports),
		Mode:      g.Mode,
	}
	var wlMissing, regMissing, unmatchedMissing bool
	for _, r := range rules {
		var (
			ctr      *expr.Counter
			setName  string
			isAccept bool
			isDrop   bool
			isLog    bool
		)
		for _, x := range r.Exprs {
			switch e := x.(type) {
			case *expr.Counter:
				ctr = e
			case *expr.Lookup:
				setName = e.SetName
			case *expr.Verdict:
				switch e.Kind {
				case expr.VerdictAccept:
					isAccept = true
				case expr.VerdictDrop:
					isDrop = true
				}
			case *expr.Log:
				isLog = true
			}
		}
		switch {
		case setName != "" && isAccept:
			switch {
			case strings.HasPrefix(setName, "region_"):
				if ctr == nil {
					regMissing = true
				} else {
					addCounter(&rs.RegionAccept, ctr)
				}
			case strings.HasPrefix(setName, "admin_"), strings.HasPrefix(setName, "extra_"):
				if ctr == nil {
					wlMissing = true
				} else {
					addCounter(&rs.WhitelistAccept, ctr)
				}
			}
		case isDrop || isLog:
			if ctr == nil {
				unmatchedMissing = true
			} else {
				addCounter(&rs.Unmatched, ctr)
			}
		}
	}
	if wlMissing {
		rs.WhitelistAccept = nil
	}
	if regMissing {
		rs.RegionAccept = nil
	}
	if unmatchedMissing {
		rs.Unmatched = nil
	}
	return rs, wlMissing || regMissing || unmatchedMissing
}

func addCounter(dst **counterStat, c *expr.Counter) {
	if *dst == nil {
		*dst = &counterStat{}
	}
	(*dst).Packets += c.Packets
	(*dst).Bytes += c.Bytes
}

func mergeCounter(dst **counterStat, src *counterStat) {
	if src == nil {
		return
	}
	if *dst == nil {
		*dst = &counterStat{}
	}
	(*dst).Packets += src.Packets
	(*dst).Bytes += src.Bytes
}

func formatStats(r statsReport, asJSON bool) (string, error) {
	if asJSON {
		if r.Rules == nil {
			r.Rules = []ruleStats{}
		}
		b, err := json.MarshalIndent(r, "", "  ")
		if err != nil {
			return "", err
		}
		return string(b) + "\n", nil
	}
	switch r.State {
	case "undeployed":
		return "尚未部署策略\n", nil
	case "disabled":
		return "已停用，当前无运行中规则表\n", nil
	case "empty":
		return fmt.Sprintf("策略 %q (%s) · 当前没有启用规则\n", r.PolicyName, r.Version), nil
	}
	var b strings.Builder
	if r.State == "pending" {
		var rem int64
		if r.RemainingSeconds != nil {
			rem = *r.RemainingSeconds
		}
		if len(r.Rules) == 0 {
			fmt.Fprintf(&b, "策略 %q (%s) · 试用中（剩余 %d 秒），当前没有启用规则\n", r.PolicyName, r.Version, rem)
			return b.String(), nil
		}
		fmt.Fprintf(&b, "策略 %q (%s) · 试用中（剩余 %d 秒，未确认将自动回滚）\n\n", r.PolicyName, r.Version, rem)
	} else {
		fmt.Fprintf(&b, "策略 %q (%s) · 运行中\n\n", r.PolicyName, r.Version)
	}

	rows := make([][]string, 0, len(r.Rules)+2)
	rows = append(rows, []string{"规则ID", "名称", "端口/协议", "模式", "白名单放行", "地区放行", "拦截/未匹配"})
	hasLogOnly := false
	for _, rs := range r.Rules {
		logOnly := rs.Mode == "log-only"
		if logOnly {
			hasLogOnly = true
		}
		rows = append(rows, []string{
			rs.ID,
			rs.Name,
			strings.Join(rs.Ports, ",") + "/" + strings.Join(rs.Protocols, ","),
			rs.Mode,
			formatCounterCell(rs.WhitelistAccept, false),
			formatCounterCell(rs.RegionAccept, false),
			formatCounterCell(rs.Unmatched, logOnly),
		})
	}
	if len(r.Rules) > 1 {
		rows = append(rows, []string{
			"合计",
			"",
			"",
			"",
			formatCounterCell(r.Totals.WhitelistAccept, false),
			formatCounterCell(r.Totals.RegionAccept, false),
			formatCounterCell(r.Totals.Unmatched, false),
		})
	}

	widths := make([]int, len(rows[0]))
	for _, row := range rows {
		for col, cell := range row {
			if w := displayWidth(cell); w > widths[col] {
				widths[col] = w
			}
		}
	}
	for _, row := range rows {
		for col, cell := range row {
			b.WriteString(cell)
			if col < len(row)-1 {
				b.WriteString(strings.Repeat(" ", widths[col]-displayWidth(cell)+2))
			}
		}
		b.WriteByte('\n')
	}

	b.WriteByte('\n')
	if hasLogOnly {
		b.WriteString("说明：TCP 放行计为新连接首包；* 表示 log-only 仅记录日志未实际丢包；重建专用表后计数归零。\n")
	} else {
		b.WriteString("说明：TCP 放行计为新连接首包；重建专用表后计数归零。\n")
	}
	if r.LegacyTable {
		b.WriteString("提示：当前运行表由旧版生成，缺少放行或仅日志计数器；执行 sudo geogate restore 后可启用完整统计。\n")
	}
	return b.String(), nil
}

func formatCounterCell(c *counterStat, star bool) string {
	if c == nil {
		return "-"
	}
	mark := ""
	if star {
		mark = "*"
	}
	return fmt.Sprintf("%s%s 包 (%s)", formatCount(c.Packets), mark, formatBytes(c.Bytes))
}

func formatCount(n uint64) string {
	s := strconv.FormatUint(n, 10)
	if len(s) <= 3 {
		return s
	}
	var b strings.Builder
	head := len(s) % 3
	if head == 0 {
		head = 3
	}
	b.WriteString(s[:head])
	for i := head; i < len(s); i += 3 {
		b.WriteByte(',')
		b.WriteString(s[i : i+3])
	}
	return b.String()
}

func formatBytes(n uint64) string {
	if n < 1024 {
		return fmt.Sprintf("%d B", n)
	}
	units := []string{"KB", "MB", "GB", "TB", "PB"}
	val := float64(n) / 1024
	idx := 0
	for val >= 1024 && idx < len(units)-1 {
		val /= 1024
		idx++
	}
	return fmt.Sprintf("%.1f %s", val, units[idx])
}

func displayWidth(s string) int {
	w := 0
	for _, r := range s {
		if isWideRune(r) {
			w += 2
		} else {
			w++
		}
	}
	return w
}

func isWideRune(r rune) bool {
	if unicode.Is(unicode.Han, r) {
		return true
	}
	switch {
	case r >= 0x3000 && r <= 0x303F: // CJK symbols and punctuation
		return true
	case r >= 0xFF01 && r <= 0xFF60, r >= 0xFFE0 && r <= 0xFFE6: // Fullwidth forms
		return true
	}
	return false
}
