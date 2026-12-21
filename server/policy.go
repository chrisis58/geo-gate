package main

import (
	"bytes"
	_ "embed"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

//go:embed regions.json
var areaData []byte
var areas = map[string][]string{}

func init() {
	if err := json.Unmarshal(areaData, &areas); err != nil {
		panic(err)
	}
	initAliases()
}

type Policy struct {
	Version   int      `json:"schema_version"`
	Name      string   `json:"name"`
	Enabled   bool     `json:"enabled"`
	Whitelist []Admin  `json:"whitelist"`
	Rules     []Rule   `json:"rules"`
	Update    Schedule `json:"update"`
}

type Admin struct {
	Address string `json:"address"`
	Enabled bool   `json:"enabled"`
	Comment string `json:"comment"`
}

type Rule struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Enabled   bool     `json:"enabled"`
	Ports     []string `json:"ports"`
	Protocols []string `json:"protocols"`
	Regions   []Region `json:"regions"`
	Mode      string   `json:"mode"`
	Extra     []string `json:"allow_ips,omitempty"`
}

type Region struct {
	Province string   `json:"province"`
	All      *bool    `json:"all_cities,omitempty"`
	Cities   []string `json:"cities,omitempty"`
}

type Schedule struct {
	Enabled   bool   `json:"enabled"`
	Source    string `json:"source"`
	Frequency string `json:"frequency"`
	Time      string `json:"time"`
}

var sources = map[string]string{
	"github":    "https://raw.githubusercontent.com/lionsoul2014/ip2region/master/data/ipv4_source.txt",
	"gitee":     "https://gitee.com/lionsoul/ip2region/raw/master/data/ipv4_source.txt",
	"github-v2": "https://raw.githubusercontent.com/lionsoul2014/ip2region/v2.7.0/data/ip.merge.txt",
}

// The standard decoder accepts duplicate keys, case variants and null for scalars.
// Walk the schema before decoding to reject ambiguous policies.
func shape(d *json.Decoder, t reflect.Type) error {
	v, e := d.Token()
	if e != nil {
		return e
	}
	if v == nil {
		return fmt.Errorf("不允许 null")
	}
	if t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	switch t.Kind() {
	case reflect.Struct:
		if v != json.Delim('{') {
			return fmt.Errorf("需要对象 %s", t)
		}
		fields := map[string]reflect.StructField{}
		for i := 0; i < t.NumField(); i++ {
			f := t.Field(i)
			key, _, _ := strings.Cut(f.Tag.Get("json"), ",")
			fields[key] = f
		}
		for d.More() {
			tok, err := d.Token()
			if err != nil {
				return err
			}
			key, _ := tok.(string)
			f, ok := fields[key]
			if !ok {
				return fmt.Errorf("未知或重复字段 %q", key)
			}
			delete(fields, key)
			if err = shape(d, f.Type); err != nil {
				return fmt.Errorf("%s: %w", key, err)
			}
		}
		for k, f := range fields {
			if !strings.HasSuffix(f.Tag.Get("json"), ",omitempty") {
				return fmt.Errorf("缺少字段 %s", k)
			}
		}
	case reflect.Slice:
		if v != json.Delim('[') {
			return fmt.Errorf("需要数组")
		}
		for d.More() {
			if err := shape(d, t.Elem()); err != nil {
				return err
			}
		}
	default:
		if _, ok := v.(json.Delim); ok {
			return fmt.Errorf("无效字段类型")
		}
		return nil
	}
	_, e = d.Token()
	return e
}

const policyMax = 2 << 20

func parsePolicy(raw []byte) (Policy, error) {
	var p Policy
	if len(raw) > policyMax || !utf8.Valid(raw) {
		return p, fmt.Errorf("策略必须是 2 MiB 以内的 UTF-8 JSON")
	}
	raw = bytes.TrimPrefix(raw, []byte{0xef, 0xbb, 0xbf})
	if e := shape(json.NewDecoder(bytes.NewReader(raw)), reflect.TypeOf(p)); e != nil {
		return p, e
	}
	if e := json.Unmarshal(raw, &p); e != nil {
		return p, e
	}
	return p, p.validate()
}

func loadPolicy(path string) (Policy, error) {
	f, e := os.Open(path)
	if e != nil {
		return Policy{}, e
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, policyMax+1))
	if e != nil {
		return Policy{}, e
	}
	return parsePolicy(b)
}

func (p Policy) active() (out []Rule) {
	if p.Enabled {
		for _, r := range p.Rules {
			if r.Enabled {
				out = append(out, r)
			}
		}
	}
	return
}

func (p Policy) admins() (out []string) {
	for _, a := range p.Whitelist {
		if a.Enabled {
			out = append(out, a.Address)
		}
	}
	return
}

var idRE = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
var timeRE = regexp.MustCompile(`^([01][0-9]|2[0-3]):[0-5][0-9]$`)
var portRE = regexp.MustCompile(`^[1-9][0-9]{0,4}(-[1-9][0-9]{0,4})?$`)

func portPair(s string) (int, int) {
	a, b, ok := strings.Cut(s, "-")
	if !ok {
		b = a
	}
	lo, _ := strconv.Atoi(a)
	hi, _ := strconv.Atoi(b)
	return lo, hi
}

type Span struct{ Lo, Hi uint32 }

func ipv4(a netip.Addr) uint32 { b := a.As4(); return binary.BigEndian.Uint32(b[:]) }
func addresses(values []string) ([]Span, error) {
	var out []Span
	seen := map[Span]bool{}
	for _, s := range values {
		if !strings.Contains(s, "/") {
			s += "/32"
		}
		p, e := netip.ParsePrefix(s)
		if e != nil || !p.Addr().Is4() || p.Bits() <= 0 || p != p.Masked() {
			return nil, fmt.Errorf("非法 IPv4/CIDR %q", s)
		}
		lo := ipv4(p.Addr())
		x := Span{lo, lo | (^uint32(0) >> p.Bits())}
		if seen[x] {
			return nil, fmt.Errorf("白名单地址重复 %s", s)
		}
		seen[x] = true
		out = append(out, x)
	}
	return merge(out)
}

func validName(n string) bool { return strings.TrimSpace(n) != "" && utf8.RuneCountInString(n) <= 64 }
func (p Policy) validate() error {
	u := p.Update
	if p.Version != 1 || !validName(p.Name) || len(p.Whitelist) > 1000 || len(p.Rules) > 200 {
		return fmt.Errorf("策略版本、名称或数量无效")
	}
	if sources[u.Source] == "" || !timeRE.MatchString(u.Time) || (u.Frequency != "daily" && u.Frequency != "weekly") {
		return fmt.Errorf("数据源或更新计划无效")
	}
	var ips []string
	for _, a := range p.Whitelist {
		if utf8.RuneCountInString(a.Comment) > 120 {
			return fmt.Errorf("备注过长")
		}
		ips = append(ips, a.Address)
	}
	if _, e := addresses(ips); e != nil {
		return e
	}
	ids := map[string]bool{}
	used := map[string][]string{}
	for _, r := range p.Rules {
		if !idRE.MatchString(r.ID) || ids[r.ID] || !validName(r.Name) || (r.Mode != "enforce" && r.Mode != "log-only") {
			return fmt.Errorf("规则 ID、名称或模式无效 %q", r.ID)
		}
		ids[r.ID] = true
		if len(r.Ports) < 1 || len(r.Ports) > 64 || len(r.Protocols) < 1 || len(r.Protocols) > 2 || len(r.Extra) > 100 || len(r.Regions) < 1 || len(r.Regions) > 31 {
			return fmt.Errorf("%s 规则项数量无效", r.ID)
		}
		if _, e := addresses(append(p.admins(), r.Extra...)); e != nil {
			return e
		}
		for i, port := range r.Ports {
			a, b := portPair(port)
			if !portRE.MatchString(port) || a > b || b > 65535 {
				return fmt.Errorf("端口无效 %q", port)
			}
			for _, v := range r.Ports[:i] {
				c, d := portPair(v)
				if a <= d && c <= b {
					return fmt.Errorf("端口重叠 %s", v)
				}
			}
		}
		for i, proto := range r.Protocols {
			if (proto != "tcp" && proto != "udp") || slices.Contains(r.Protocols[:i], proto) {
				return fmt.Errorf("协议无效 %q", proto)
			}
			if r.Enabled {
				used[proto] = append(used[proto], r.Ports...)
			}
		}
		seen := map[string]bool{}
		for _, g := range r.Regions {
			cities, ok := areas[g.Province]
			if !ok || seen[g.Province] {
				return fmt.Errorf("省份无效或重复 %q", g.Province)
			}
			seen[g.Province] = true
			if g.All != nil {
				if !*g.All || g.Cities != nil {
					return fmt.Errorf("整省与城市不能同时设置")
				}
				continue
			}
			if len(g.Cities) < 1 || len(g.Cities) > 100 {
				return fmt.Errorf("城市数量无效")
			}
			for i, c := range g.Cities {
				if !slices.Contains(cities, c) || slices.Contains(g.Cities[:i], c) {
					return fmt.Errorf("城市无效或重复 %q", c)
				}
			}
		}
	}
	for proto, list := range used {
		slices.SortFunc(list, func(x, y string) int { a, _ := portPair(x); b, _ := portPair(y); return a - b })
		last := 0
		for _, v := range list {
			a, b := portPair(v)
			if a <= last {
				return fmt.Errorf("%s 端口重叠 %s", proto, v)
			}
			last = b
		}
	}
	return nil
}
