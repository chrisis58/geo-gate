package main

import (
	_ "embed"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"

	geogate "geo-gate"

	"golang.org/x/sys/unix"
)

var release = "dev"

//go:embed NOTICES.txt
var notices string

type options struct {
	input              inputs
	policy, output, id string
	purge, jsonOut     bool
}

const usage = `GeoGate · 城市级 TCP/UDP 访问控制
  geogate install                    安装本程序和 systemd 单元
  geogate licenses                   查看 GeoGate 许可及第三方声明
  geogate validate --policy FILE     校验 Web JSON v1
  geogate timer --policy FILE        预览更新计划
  geogate generate --policy FILE [--input DB4] [--input-v6 DB6] --output FILE
  geogate check --policy FILE [--input DB4] [--input-v6 DB6]   在临时网络命名空间校验
  geogate apply --policy FILE [--input DB4] [--input-v6 DB6]   试用 60 秒
  geogate confirm VERSION            确认策略
  geogate status | doctor            查看状态或只读诊断
  geogate stats [--json]             查看各规则内核访问计数统计
  geogate update | reconcile         更新 IP 库或离线恢复丢失表
  geogate rollback | restore         回滚或重新加载
  geogate disable | enable           停用或恢复已确认策略
  geogate uninstall [--purge]        卸载，--purge 同时删除用户数据`

func main() {
	if e := run(os.Args[1:]); e != nil {
		fmt.Fprintln(os.Stderr, "GeoGate 操作失败：", e)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		fmt.Println(usage)
		return nil
	}
	action := args[0]
	f := flag.NewFlagSet("geogate "+action, flag.ContinueOnError)
	var opts options
	switch action {
	case "help", "--help", "-h":
		fmt.Println(usage)
		return nil
	case "licenses":
		fmt.Println(geogate.License)
		fmt.Print(notices)
		return nil
	case "--version", "version":
		fmt.Printf("geogate %s linux/%s\n", release, runtime.GOARCH)
		return nil
	case "validate", "generate", "timer", "check", "apply":
		f.StringVar(&opts.policy, "policy", "", "策略路径")
		if action != "validate" && action != "timer" {
			f.StringVar(&opts.input.v4, "input", "", "本地 IPv4 地址库")
			f.StringVar(&opts.input.v6, "input-v6", "", "本地 IPv6 地址库")
		}
		if action == "generate" {
			f.StringVar(&opts.output, "output", "", "预览文件")
		}
	case "uninstall":
		f.BoolVar(&opts.purge, "purge", false, "永久删除策略和版本")
	case "stats":
		f.BoolVar(&opts.jsonOut, "json", false, "以 JSON 格式输出")
	case "status", "doctor", "update", "reconcile", "rollback", "restore", "disable", "enable", "install", "confirm", "_watch":
	default:
		return fmt.Errorf("未知命令 %q，请用 geogate --help", action)
	}
	if err := f.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if action == "confirm" || action == "_watch" {
		if f.NArg() != 1 || !genRE.MatchString(f.Arg(0)) {
			return errors.New("需要本次 gen-... 版本号")
		}
		opts.id = f.Arg(0)
	} else if f.NArg() != 0 {
		return errors.New("多余参数")
	}
	if f.Lookup("policy") != nil && opts.policy == "" {
		return errors.New("请指定 --policy")
	}
	switch action {
	case "status":
		s, e := readState()
		if os.IsNotExist(e) {
			fmt.Println("尚未部署策略")
			return nil
		}
		if e != nil {
			return e
		}
		return status(s)
	case "doctor":
		return doctor()
	case "validate", "timer", "generate", "check":
		p, e := loadPolicy(opts.policy)
		if e != nil {
			return e
		}
		if action == "validate" {
			fmt.Printf("策略校验通过 %q 协议栈 %s 启用规则 %d\n", p.Name, p.IPStack, len(p.active()))
			return nil
		}
		if action == "timer" {
			fmt.Print(timerText(p))
			return nil
		}
		if action == "generate" {
			if opts.output == "" {
				return errors.New("请指定 --output")
			}
			dest, _ := filepath.Abs(opts.output)
			for _, path := range []string{opts.policy, opts.input.v4, opts.input.v6} {
				src, _ := filepath.Abs(path)
				if path != "" && src == dest {
					return errors.New("不能覆盖输入文件")
				}
				if a, err := os.Stat(path); err == nil {
					if b, err := os.Stat(opts.output); err == nil && os.SameFile(a, b) {
						return errors.New("不能覆盖输入文件")
					}
				}
			}
		}
		sn, _, e := build(p, opts.input, "", action == "check")
		if e != nil {
			return e
		}
		n := map[family]int{}
		for _, s := range sn.Plan.Sets {
			n[familyOf(s.Ranges[0].Lo)] += len(cidrs(s.Ranges))
		}
		fmt.Printf("启用规则=%d 地址集合=%d IPv4 CIDR=%d IPv6 CIDR=%d 合计CIDR=%d\n", len(sn.Plan.Gates), len(sn.Plan.Sets), n[v4], n[v6], n[v4]+n[v6])
		if action == "check" {
			return check(sn.Plan)
		}
		return atomicFile(opts.output, []byte(sn.Plan.preview()), 0600)
	}
	if os.Geteuid() != 0 {
		return errors.New("需要 root 权限")
	}
	switch action {
	case "install":
		return install()
	case "stats":
		return runStats(opts.jsonOut)
	case "_watch":
		return watch(opts.id)
	default:
		return locked(func() error { return deploy(action, opts) })
	}
}

// The calling thread exits in the new namespace. Never unlock it or permit a
// fallback to applying a validation batch in the caller's original namespace.
func check(p plan) error {
	s, e := readState()
	if e != nil && !os.IsNotExist(e) {
		return e
	}
	c, e := kernel()
	if e != nil {
		return e
	}
	if _, e = owned(c, s.Owner); e != nil {
		return e
	}
	runtime.LockOSThread()
	before, e := os.Readlink("/proc/thread-self/ns/net")
	if e != nil {
		return e
	}
	if e = unix.Unshare(unix.CLONE_NEWNET); e != nil {
		return fmt.Errorf("无法创建校验网络命名空间（需要 CAP_SYS_ADMIN），未加载规则：%w", e)
	}
	after, e := os.Readlink("/proc/thread-self/ns/net")
	if e != nil || after == before {
		return errors.New("校验命名空间隔离失败")
	}
	if e = replace(p, token(16)); e != nil {
		return e
	}
	fmt.Println("Netlink 校验通过，未修改原网络命名空间")
	return nil
}
