package main

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

const (
	binaryPath  = "/usr/local/sbin/geogate"
	units       = "/etc/systemd/system/"
	restoreUnit = "geo-gate-restore.service"
	monitor     = "geo-gate-reconcile.timer"
	timer       = "geo-gate-update.timer"
	timerHeader = "[Unit]\nDescription=Refresh GeoGate address database and firewall\n"
)

//go:embed systemd/*
var templates embed.FS

func runSystem(program string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, program, args...)
	out, e := cmd.CombinedOutput()
	if e != nil {
		return "", fmt.Errorf("%s %s: %w %s", program, strings.Join(args, " "), e, strings.TrimSpace(string(out)))
	}
	return strings.TrimSpace(string(out)), nil
}

func system(program string, args ...string) error { _, e := runSystem(program, args...); return e }
func ctl(args ...string) error                    { return system("systemctl", args...) }
func timerText(p Policy) string {
	if !p.Update.Enabled || len(p.active()) == 0 {
		return ""
	}
	day := ""
	if p.Update.Frequency == "weekly" {
		day = "Mon "
	}
	return timerHeader + fmt.Sprintf(`
[Timer]
OnCalendar=%s*-*-* %s:00
Persistent=true
AccuracySec=1min
Unit=geo-gate-update.service

[Install]
WantedBy=timers.target
`, day, p.Update.Time)
}

func regularFile(path string) ([]byte, error) {
	st, e := os.Lstat(path)
	if e != nil {
		return nil, e
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("拒绝操作非常规文件 %s", path)
	}
	return os.ReadFile(path)
}

func verifyTimer() error {
	if !exists(units + timer) {
		return nil
	}
	b, e := regularFile(units + timer)
	if e != nil {
		return e
	}
	if !strings.HasPrefix(string(b), timerHeader) {
		return errors.New("更新定时器已被外部程序占用")
	}
	return nil
}

func setTimer(p Policy) error {
	if err := verifyTimer(); err != nil {
		return err
	}
	text := timerText(p)
	if text == "" {
		if !exists(units + timer) {
			return nil
		}
		if e := ctl("disable", "--now", timer); e != nil {
			return e
		}
		if e := remove(units + timer); e != nil {
			return e
		}
		return ctl("daemon-reload")
	}
	if e := atomicFile(units+timer, []byte(text), 0644); e != nil {
		return e
	}
	if e := ctl("daemon-reload"); e != nil {
		return e
	}
	if e := ctl("enable", timer); e != nil {
		return e
	}
	return ctl("restart", timer)
}

func files() ([]string, error) {
	entries, e := templates.ReadDir("systemd")
	if e != nil {
		return nil, e
	}
	names := []string{binaryPath}
	for _, entry := range entries {
		names = append(names, units+entry.Name())
	}
	return names, nil
}

// Check every destination against the manifest before overwriting any file.
// The manifest can never supply arbitrary paths for removal.
func verifyInstall(names []string, required bool) error {
	m := map[string]string{}
	path := here("installation.json")
	if required || exists(path) {
		b, e := regularFile(path)
		if e != nil {
			return e
		}
		if e = json.Unmarshal(b, &m); e != nil {
			return e
		}
	}
	for _, path := range names {
		if !exists(path) {
			continue
		}
		b, e := regularFile(path)
		if e != nil {
			return e
		}
		if hash(b) != m[path] {
			return fmt.Errorf("文件已被占用或修改 %s", path)
		}
	}
	return verifyTimer()
}

func install() error {
	for _, prog := range []string{"systemctl", "systemd-run"} {
		if _, e := exec.LookPath(prog); e != nil {
			return e
		}
	}
	if _, e := runSystem("systemctl", "show", "--property=SystemState", "--value"); e != nil {
		return e
	}
	names, e := files()
	if e != nil {
		return e
	}
	if exists(here("versions.json")) || exists(here("pending.json")) || exists("/opt/geo-gate/geoctl") || exists(here("owner")) {
		return errors.New("检测到 Python 版，请先备份策略、卸载旧版本并移走保留数据")
	}
	var s state
	if exists(here("state.json")) {
		s, e = readState()
		if e != nil {
			return e
		}
		if s.Pending != nil {
			return errors.New("存在待确认策略，请先 confirm 或 rollback")
		}
	} else {
		if entries, err := os.ReadDir(stateDir); (err != nil && !os.IsNotExist(err)) || len(entries) > 0 {
			return errors.New("部署目录已被占用")
		}
		s.Owner = token(16)
	}
	c, e := kernel()
	if e != nil {
		return e
	}
	if _, e = owned(c, s.Owner); e != nil {
		return e
	}
	if e = verifyInstall(names, false); e != nil {
		return e
	}
	if e = os.MkdirAll(stateDir, 0700); e != nil {
		return e
	}
	return locked(func() error {
		if exists(here("state.json")) {
			current, err := readState()
			if err != nil {
				return err
			}
			if current.Owner != s.Owner || current.Pending != nil {
				return errors.New("安装期间状态变化，请重试")
			}
		} else if err := s.save(); err != nil {
			return err
		}
		if err := verifyInstall(names, false); err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(binaryPath), 0755); err != nil {
			return err
		}
		manifest := map[string]string{}
		for _, path := range names {
			var b []byte
			var err error
			mode := os.FileMode(0644)
			if path == binaryPath {
				b, err = os.ReadFile("/proc/self/exe")
				mode = 0755
			} else {
				b, err = templates.ReadFile("systemd/" + filepath.Base(path))
			}
			if err != nil {
				return err
			}
			if err = atomicFile(path, b, mode); err != nil {
				return err
			}
			manifest[path] = hash(b)
		}
		if err := saveJSON(here("installation.json"), manifest); err != nil {
			return err
		}
		if err := ctl("daemon-reload"); err != nil {
			return err
		}
		if err := ctl("enable", restoreUnit); err != nil {
			return err
		}
		if err := ctl("enable", "--now", monitor); err != nil {
			return err
		}
		fmt.Println("已安装", binaryPath, "，请执行 sudo geogate doctor")
		if s.Disabled {
			fmt.Println("保留停用状态，可使用 geogate enable")
		}
		return nil
	})
}

func purgeList() ([]string, error) {
	var dirs []string
	entries, e := os.ReadDir(stateDir)
	if e != nil {
		return nil, e
	}
	for _, entry := range entries {
		name := entry.Name()
		if entry.Type().IsRegular() && (name == "state.json" || name == "installation.json") {
			continue
		}
		if !genRE.MatchString(name) || !entry.IsDir() {
			return nil, fmt.Errorf("发现未知文件，取消清理 %s", name)
		}
		items, e := os.ReadDir(here(name))
		if e != nil {
			return nil, e
		}
		for _, f := range items {
			if !f.Type().IsRegular() || !slices.Contains(versionFiles, f.Name()) {
				return nil, fmt.Errorf("发现未知文件，取消清理 %s/%s", name, f.Name())
			}
		}
		dirs = append(dirs, name)
	}
	return dirs, nil
}

func uninstall(s state, purge bool) error {
	names, e := files()
	if e != nil {
		return e
	}
	if e = verifyInstall(names, true); e != nil {
		return e
	}
	var dirs []string
	if purge {
		if dirs, e = purgeList(); e != nil {
			return e
		}
	}
	if e = replace(plan{}, s.Owner); e != nil {
		if !errors.Is(e, foreign) {
			return e
		}
		fmt.Println("跳过外部规则表：", e)
	}
	s.Disabled = true
	s.Live = ""
	if e = s.save(); e != nil {
		return e
	}
	if e = setTimer(Policy{}); e != nil {
		return e
	}
	if e = ctl("disable", "--now", restoreUnit, monitor); e != nil {
		return e
	}
	if e = ctl("stop", "geo-gate-update.service", "geo-gate-reconcile.service"); e != nil {
		return e
	}
	for _, path := range names[1:] {
		if e = remove(path); e != nil {
			return e
		}
	}
	if e = ctl("daemon-reload"); e != nil {
		return e
	}
	for _, path := range []string{"/var/lib/systemd/timers/stamp-" + timer, binaryPath, here("installation.json")} {
		if e = remove(path); e != nil {
			return e
		}
	}
	if !purge {
		fmt.Println("已卸载，保留已停用数据", stateDir)
		return nil
	}
	for _, dir := range dirs {
		discard(version{ID: dir})
		if exists(here(dir)) {
			return fmt.Errorf("无法清理 %s", dir)
		}
	}
	if e = remove(here("state.json")); e != nil {
		return e
	}
	if e = os.Remove(stateDir); e != nil {
		return e
	}
	fmt.Println("已卸载并清除策略、IP 库和历史版本")
	return nil
}
