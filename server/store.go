package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

const maxDB = 128 << 20

var stateDir = "/var/lib/geo-gate"

func here(parts ...string) string { return filepath.Join(stateDir, filepath.Join(parts...)) }
func hash(b []byte) string        { return fmt.Sprintf("%x", sha256.Sum256(b)) }
func token(n int) string          { b := make([]byte, n); rand.Read(b); return hex.EncodeToString(b) }
func exists(path string) bool     { _, err := os.Lstat(path); return !os.IsNotExist(err) }
func remove(path string) error {
	err := os.Remove(path)
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

func atomicFile(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".geogate-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err == nil {
		err = f.Chmod(mode)
	}
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err = os.Rename(f.Name(), path); err != nil {
		return err
	}
	if d, e := os.Open(dir); e == nil {
		defer d.Close()
		_ = d.Sync()
	}
	return nil
}

func saveJSON(path string, v any) error {
	b, e := json.Marshal(v)
	if e != nil {
		return e
	}
	return atomicFile(path, append(b, '\n'), 0600)
}

type version struct{ ID, Checksum, DBHash string }
type pending struct {
	Next       version
	Boot       string
	Deadline   int64
	Live       string
	Scheduling bool
}

type state struct {
	Owner             string
	Current, Previous version
	Disabled          bool
	Live              string
	Pending           *pending
}

var genRE = regexp.MustCompile(`^gen-[0-9a-f]{16}$`)
var ownerRE = regexp.MustCompile(`^[0-9a-f]{32}$`)

func readState() (state, error) {
	var s state
	raw, e := os.ReadFile(here("state.json"))
	if e != nil {
		return s, e
	}
	if e = json.Unmarshal(raw, &s); e != nil {
		return s, e
	}
	if !ownerRE.MatchString(s.Owner) || s.Current.ID != "" && !genRE.MatchString(s.Current.ID) || s.Previous.ID != "" && !genRE.MatchString(s.Previous.ID) || s.Pending != nil && !genRE.MatchString(s.Pending.Next.ID) {
		return s, errors.New("本地状态标识损坏")
	}
	return s, nil
}

func (s state) save() error { return saveJSON(here("state.json"), s) }

type snapshot struct {
	Policy Policy
	Plan   plan
}

func load(v version) (snapshot, error) {
	if v.ID == "" {
		return snapshot{}, nil
	}
	var sn snapshot
	if !genRE.MatchString(v.ID) {
		return sn, errors.New("非法版本标识")
	}
	raw, e := os.ReadFile(here(v.ID, "snapshot.json"))
	if e != nil {
		return sn, e
	}
	if hash(raw) != v.Checksum {
		return sn, errors.New("快照校验失败，拒绝加载")
	}
	if e = json.Unmarshal(raw, &sn); e != nil {
		return sn, e
	}
	if sn.Policy.IPStack == "" {
		sn.Policy.IPStack = "ipv4"
	}
	if e = sn.Policy.validate(); e != nil {
		return sn, e
	}
	return sn, nil
}

func inputDB(url, local string) (io.ReadCloser, error) {
	if local != "" {
		return os.Open(local)
	}
	client := http.Client{Timeout: 90 * time.Second, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if req.URL.Scheme != "https" || len(via) > 5 {
			return errors.New("地址库下载重定向无效")
		}
		return nil
	}}
	resp, e := client.Get(url)
	if e != nil {
		return nil, e
	}
	if resp.StatusCode != 200 {
		resp.Body.Close()
		return nil, fmt.Errorf("地址库下载失败 %s", resp.Status)
	}
	return resp.Body, nil
}

type inputs struct{ v4, v6 string }

func build(p Policy, input inputs, dir string, strict bool) (snapshot, string, error) {
	sn := snapshot{Policy: p}
	if !p.needsDatabase() {
		var err error
		sn.Plan, err = compile(p, nil)
		return sn, "", err
	}
	if input != (inputs{}) && ((input.v4 != "") != (p.IPStack != "ipv6") || (input.v6 != "") != (p.IPStack != "ipv4")) {
		return sn, "", fmt.Errorf("本地库必须与 %s 对应，IPv4 用 --input，IPv6 用 --input-v6，双栈需同时提供", p.IPStack)
	}
	type result struct {
		data regions
		sum  string
		err  error
	}
	families := p.families()
	results := make([]result, len(families))
	var wg sync.WaitGroup
	for i, f := range families {
		wg.Go(func() {
			local, url := input.v4, sources[p.Update.Source]
			if f == v6 {
				local = input.v6
				url = strings.Replace(url, "ipv4_source.txt", "ipv6_source.txt", 1)
			}
			r := &results[i]
			r.data = p.wanted()
			r.sum, r.err = readDB(f, r.data, url, local, dir, strict)
		})
	}
	wg.Wait()
	data := map[family]regions{}
	var digest string
	for i, r := range results {
		if r.err != nil {
			return sn, "", fmt.Errorf("IPv%d: %w", families[i], r.err)
		}
		data[families[i]] = r.data
		digest += r.sum
	}
	if len(families) > 1 {
		digest = hash([]byte(digest))
	}
	var err error
	sn.Plan, err = compile(p, data)
	return sn, digest, err
}

func readDB(f family, wanted regions, url, local, dir string, strict bool) (string, error) {
	src, err := inputDB(url, local)
	if err != nil {
		return "", err
	}
	defer src.Close()
	sum := sha256.New()
	var dst io.Writer = sum
	var db *os.File
	if dir != "" {
		db, err = os.OpenFile(filepath.Join(dir, fmt.Sprintf("ipv%d.txt", f)), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return "", err
		}
		defer db.Close()
		dst = io.MultiWriter(sum, db)
	}
	capped := &io.LimitedReader{R: src, N: maxDB + 1}
	err = collect(f, io.TeeReader(capped, dst), wanted, strict || local == "")
	if err != nil {
		return "", err
	}
	if capped.N == 0 {
		return "", errors.New("地址库超过 128 MiB")
	}
	if db != nil {
		if err = db.Sync(); err != nil {
			return "", err
		}
	}
	return hex.EncodeToString(sum.Sum(nil)), nil
}

func stage(p Policy, input inputs) (v version, sn snapshot, err error) {
	v.ID = "gen-" + token(8)
	dir := here(v.ID)
	if err = os.Mkdir(dir, 0700); err != nil {
		return
	}
	defer func() {
		if err != nil {
			discard(v)
		}
	}()
	if sn, v.DBHash, err = build(p, input, dir, true); err != nil {
		return
	}
	raw, e := json.Marshal(sn)
	if e != nil {
		err = e
		return
	}
	v.Checksum = hash(raw)
	if err = atomicFile(here(v.ID, "snapshot.json"), raw, 0600); err != nil {
		return
	}
	if err = saveJSON(here(v.ID, "policy.json"), p); err != nil {
		return
	}
	err = atomicFile(here(v.ID, "rules.nft"), []byte(sn.Plan.preview()), 0600)
	return
}

var versionFiles = []string{"ipv4.txt", "ipv6.txt", "policy.json", "snapshot.json", "rules.nft", "watch.ready"}

func discard(v version) {
	if !genRE.MatchString(v.ID) {
		return
	}
	d := here(v.ID)
	if st, err := os.Lstat(d); err != nil || !st.IsDir() {
		return
	}
	for _, name := range versionFiles {
		_ = remove(filepath.Join(d, name))
	}
	_ = os.Remove(d)
}
