package main

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	nft "github.com/google/nftables"
	"golang.org/x/sys/unix"
)

const window = 60 * time.Second

func locked(fn func() error) error {
	st, e := os.Lstat(stateDir)
	if e != nil {
		return fmt.Errorf("请先执行 geogate install: %w", e)
	}
	if !st.IsDir() || st.Mode().Perm()&0077 != 0 {
		return errors.New("状态目录权限异常")
	}
	var info unix.Stat_t
	if e = unix.Stat(stateDir, &info); e != nil || info.Uid != 0 {
		return errors.New("状态目录必须由 root 管理")
	}
	f, e := os.Open(stateDir)
	if e != nil {
		return e
	}
	defer f.Close()
	if e = unix.Flock(int(f.Fd()), unix.LOCK_EX); e != nil {
		return e
	}
	current, e := os.Stat(stateDir)
	if e != nil || !os.SameFile(st, current) {
		return errors.New("状态目录已变化")
	}
	return fn()
}

func boot() string {
	b, _ := os.ReadFile("/proc/sys/kernel/random/boot_id")
	return strings.TrimSpace(string(b))
}

func now() int64 {
	var t unix.Timespec
	if e := unix.ClockGettime(unix.CLOCK_BOOTTIME, &t); e != nil {
		return 0
	}
	return t.Nano()
}

func (t *pending) remaining() time.Duration {
	n := now()
	if t.Boot == "" || t.Boot != boot() || n == 0 {
		return 0
	}
	return max(0, time.Duration(t.Deadline-n))
}

func launch(id string) error {
	err := system("systemd-run", "--quiet", "--collect", "--unit=geo-gate-guard-"+id,
		"--property=Type=exec", "--property=Restart=on-failure", "--property=RestartSec=2s", binaryPath, "_watch", id)
	if err != nil {
		return err
	}
	until := time.Now().Add(8 * time.Second)
	for time.Now().Before(until) {
		if exists(here(id, "watch.ready")) {
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	return errors.New("回滚服务未就绪，拒绝应用")
}

func watch(id string) error {
	same := func(s state) bool { return s.Pending != nil && s.Pending.Next.ID == id }
	for ready := false; ; {
		s, e := readState()
		if os.IsNotExist(e) {
			return nil
		}
		if e != nil {
			return e
		}
		if !same(s) {
			return nil
		}
		if !ready {
			if e = atomicFile(here(id, "watch.ready"), []byte(id), 0600); e != nil {
				return e
			}
			ready = true
		}
		if wait := s.Pending.remaining(); wait > 0 {
			time.Sleep(min(wait, time.Second))
			continue
		}
		// Initial deadline is zero while apply holds the lock. Re-read under lock.
		done := false
		e = locked(func() error {
			current, e := readState()
			if e != nil {
				return e
			}
			if !same(current) {
				done = true
				return nil
			}
			if current.Pending.remaining() > 0 {
				return nil
			}
			done = true
			return revert(current)
		})
		if e != nil || done {
			return e
		}
	}
}

func currentPlan(s state) (snapshot, error) {
	if s.Disabled {
		return snapshot{}, nil
	}
	return load(s.Current)
}

func activate(s state, p plan) (string, error) {
	if e := replace(p, s.Owner); e != nil {
		return "", e
	}
	if len(p.Gates) == 0 {
		return "", nil
	}
	return liveHash()
}

func liveHash() (string, error) {
	c, e := kernel()
	if e != nil {
		return "", e
	}
	return fingerprint(c)
}

func inspect(s state, p plan, live string) (bool, error) {
	c, e := kernel()
	if e != nil {
		return false, e
	}
	return inspectConn(c, s, p, live)
}

func inspectConn(c *nft.Conn, s state, p plan, live string) (bool, error) {
	present, e := owned(c, s.Owner)
	if e != nil {
		return false, e
	}
	if len(p.Gates) == 0 {
		if present {
			return false, errors.New("当前策略不应有专用表，请核查")
		}
		return false, nil
	}
	if !present {
		return true, nil
	}
	got, e := fingerprint(c)
	if e != nil {
		return false, e
	}
	if live == "" || got != live {
		return false, errors.New("运行中规则已变化，请核查后执行 geogate restore")
	}
	return false, nil
}

func reconcile(s *state, sn snapshot) error {
	missing, e := inspect(*s, sn.Plan, s.Live)
	if e != nil || !missing {
		return e
	}
	s.Live, e = activate(*s, sn.Plan)
	if e != nil {
		return e
	}
	fmt.Println("已离线恢复丢失的专用表", s.Current.ID)
	return s.save()
}

func restoreState(s state, schedule bool) error {
	sn, e := currentPlan(s)
	if e != nil {
		return e
	}
	s.Live, e = activate(s, sn.Plan)
	if e != nil {
		return e
	}
	if schedule {
		if e = setTimer(sn.Policy); e != nil {
			return e
		}
	}
	s.Pending = nil
	return s.save()
}

func revert(s state) error {
	t := s.Pending
	if e := restoreState(s, t.Scheduling); e != nil {
		return e
	}
	discard(t.Next)
	fmt.Println("已撤销未确认策略，恢复试用前状态", t.Next.ID)
	return nil
}

func trial(s state, v version, sn snapshot) error {
	if _, e := currentPlan(s); e != nil {
		return e
	}
	if boot() == "" || now() == 0 {
		return errors.New("无法读取系统启动时钟")
	}
	t := &pending{Next: v, Boot: boot()}
	s.Pending = t
	if e := s.save(); e != nil {
		return e
	}
	if e := launch(v.ID); e != nil {
		s.Pending = nil
		return errors.Join(e, s.save())
	}
	e := replace(sn.Plan, s.Owner)
	if e == nil {
		t.Deadline = now() + int64(window)
		if len(sn.Plan.Gates) > 0 {
			var live string
			live, e = liveHash()
			if e != nil {
				return errors.Join(e, revert(s))
			}
			t.Live = live
		}
		e = s.save()
	}
	if e != nil {
		return errors.Join(e, revert(s))
	}
	fmt.Printf("策略 %s 已临时生效。\n请在 60 秒内执行以下命令确认，超时未确认将自动回滚。\n\nsudo geogate confirm %s\n", v.ID, v.ID)
	return nil
}

func confirm(s state, id string) error {
	t := s.Pending
	if t == nil {
		return errors.New("没有待确认策略")
	}
	if t.Next.ID != id {
		return errors.New("版本号不匹配，请执行 geogate status")
	}
	sn, e := load(t.Next)
	if e != nil {
		return e
	}
	missing, e := inspect(s, sn.Plan, t.Live)
	if e != nil {
		return e
	}
	if missing {
		return errors.New("试用期间专用表丢失，拒绝确认")
	}
	if t.remaining() == 0 {
		return errors.Join(errors.New("确认已超时"), revert(s))
	}
	t.Scheduling = true
	if e = s.save(); e != nil {
		return e
	}
	next := state{Owner: s.Owner, Current: t.Next, Previous: s.Current, Live: t.Live}
	if e = setTimer(sn.Policy); e == nil {
		e = next.save()
	}
	if e != nil {
		return errors.Join(e, revert(s))
	}
	discard(s.Previous)
	_ = remove(here(id, "watch.ready"))
	fmt.Println("已确认策略并同步更新计划", id)
	return nil
}

// Only approved snapshots and refreshes use this path. A deployment error
// restores the former version and timer before releasing the directory lock.
func publish(s, next state, sn snapshot, schedule bool) error {
	live, e := activate(s, sn.Plan)
	if e == nil {
		next.Live = live
		if schedule {
			e = setTimer(sn.Policy)
		}
		if e == nil {
			e = next.save()
		}
	}
	if e != nil {
		return errors.Join(e, restoreState(s, schedule))
	}
	fmt.Println("已生效", next.Current.ID)
	return nil
}

func deploy(action string, opts options) error {
	s, e := readState()
	if e != nil {
		return e
	}
	if action == "confirm" {
		return confirm(s, opts.id)
	}
	if s.Pending != nil {
		switch action {
		case "rollback", "restore":
			return revert(s)
		case "update", "reconcile":
			fmt.Println("等待确认，跳过")
			return nil
		default:
			return errors.New("存在待确认策略，请先 confirm 或 rollback")
		}
	}
	if action == "uninstall" {
		return uninstall(s, opts.purge)
	}
	if action == "disable" {
		next := s
		next.Disabled = true
		if e = publish(s, next, snapshot{}, true); e != nil {
			return e
		}
		fmt.Println("已停用地域限制和自动更新")
		return nil
	}
	if s.Disabled && action != "enable" && action != "apply" {
		if action == "rollback" {
			return errors.New("已停用，请先 enable 或 apply")
		}
		fmt.Println("已停用，跳过")
		return nil
	}
	if action != "apply" && s.Current.ID == "" {
		if action == "reconcile" || action == "restore" || action == "update" {
			return nil
		}
		return errors.New("请先部署并确认策略")
	}
	var p Policy
	switch action {
	case "enable":
		sn, e := load(s.Current)
		if e != nil {
			return e
		}
		if len(sn.Plan.Gates) == 0 {
			return errors.New("已确认策略没有启用规则")
		}
		if !s.Disabled {
			return reconcile(&s, sn)
		}
		next := s
		next.Disabled = false
		return publish(s, next, sn, true)
	case "restore":
		return restoreState(s, false)
	case "rollback":
		if s.Previous.ID == "" {
			return errors.New("没有上一成功版本")
		}
		sn, e := load(s.Previous)
		if e != nil {
			return e
		}
		next := s
		next.Current, next.Previous = s.Previous, s.Current
		return publish(s, next, sn, true)
	case "reconcile", "update":
		sn, e := load(s.Current)
		if e != nil {
			return e
		}
		if e = reconcile(&s, sn); e != nil {
			return e
		}
		p = sn.Policy
		if action == "reconcile" || timerText(p) == "" {
			return nil
		}
	case "apply":
		p, e = loadPolicy(opts.policy)
		if e != nil {
			return e
		}
		c, e := kernel()
		if e != nil {
			return e
		}
		if _, e = owned(c, s.Owner); e != nil {
			return e
		}
	default:
		return errors.New("未知命令")
	}
	v, sn, e := stage(p, opts.input)
	if e != nil {
		return e
	}
	defer func() {
		st, err := readState()
		if err == nil && st.Current != v && st.Previous != v && (st.Pending == nil || st.Pending.Next != v) {
			discard(v)
		}
	}()
	if action == "apply" {
		return trial(s, v, sn)
	}
	if v.DBHash == s.Current.DBHash {
		fmt.Println("地址库未变化，保留现有规则与计数器")
		return nil
	}
	next := s
	next.Previous = s.Current
	next.Current = v
	if e = publish(s, next, sn, false); e == nil {
		discard(s.Previous)
	}
	return e
}
