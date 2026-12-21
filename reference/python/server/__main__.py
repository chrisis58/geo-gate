"""GeoGate v1 command line."""

import argparse
import math
from http.client import HTTPException
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from extract_city_cidrs import write_atomic
from .policy import active_rules, load_policy, active_ips, require
from . import guard, runtime


def parser():
    root = argparse.ArgumentParser(prog="geoctl", description="GeoGate 地域访问策略管理")
    sub = root.add_subparsers(dest="action", required=True)
    for action, help_text in [
        ("validate", "只检查策略格式与语义"),
        ("timer", "预览 systemd timer 内容"),
        ("generate", "仅写出 nft 文件，不接触防火墙"),
        ("check", "构建并运行 nft -c -f，只读"),
        ("apply", "临时部署策略，60 秒内未确认则自动回滚"),
    ]:
        p = sub.add_parser(action, help=help_text, allow_abbrev=False)
        p.add_argument("--policy", type=Path, required=True, help="Web 端导出的 policy.json")
        if action in ("generate", "check", "apply"):
            p.add_argument("--input", type=Path, help="本地 IPv4 库，默认按策略下载")
        if action == "generate":
            p.add_argument("--output", required=True, type=Path, help="输出路径，如 preview.nft")
    for action, help_text in [
        ("status", "查看本机已部署版本"),
        ("doctor", "只读诊断环境、服务、规则归属和冲突"),
        ("reconcile", "离线检查完整性，仅自动恢复丢失的专用表"),
        ("disable", "停用地域限制和定时更新，保留策略与历史"),
        ("enable", "立即恢复最近已确认的规则及定时更新"),
        ("update", "按已确认的策略下载、验证、更新，可能更改防火墙"),
        ("restore", "从本机最后成功版本恢复防火墙，不联网"),
        ("rollback", "撤销试用，若无试用则恢复上一版规则、数据和定时计划"),
    ]:
        sub.add_parser(action, help=help_text)
    confirm = sub.add_parser("confirm", help="确认本次临时策略并同步计划")
    confirm.add_argument("token", metavar="VERSION", help="apply 输出的 gen-... 版本号")
    remove = sub.add_parser("uninstall", help="卸载程序，默认保留历史数据", allow_abbrev=False)
    remove.add_argument("--purge", action="store_true", help="同时永久删除本地策略、IP 库和历史数据")
    return root


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    try:
        if list(argv) == ["_install"]:
            from .installation import install
            install()
            return 0
        if len(argv) == 2 and argv[0] == "_watch":
            runtime.watch(argv[1])
            return 0
        args = parser().parse_args(argv)
        if args.action == "doctor":
            from .doctor import diagnose
            return diagnose()
        if args.action == "status":
            record = guard.read(runtime.STATE)
            history = runtime.versions()
            if runtime.disabled():
                print("已停用，自动更新和开机恢复已暂停")
            if record and (not history or history[0].name != record["id"]):
                left = math.ceil(guard.remaining(record))
                print("待确认", record["id"], "剩余", left, "秒")
                if left:
                    print("sudo /usr/local/sbin/geoctl confirm", record["id"])
            if not history and not record:
                print("尚未部署策略")
            for i, directory in enumerate(history):
                policy = load_policy(directory / "policy.json")
                print("最近已确认" if i == 0 else "上一版", directory.name, repr(policy["name"]),
                      "启用规则", len(active_rules(policy)), "数据源", policy["update"]["source"])
            return 0
        if args.action in ("apply", "confirm", "update", "restore", "rollback",
                           "enable", "disable", "uninstall", "reconcile"):
            require(sys.platform.startswith("linux"), "部署操作仅支持 Linux")
            runtime.deploy(args.action, getattr(args, "policy", None), getattr(args, "input", None),
                           getattr(args, "token", None), purge=getattr(args, "purge", False))
            return 0
        policy = load_policy(args.policy)
        if args.action == "timer":
            print(runtime.timer_text(policy) or "# 更新已关闭", end="\n")
            return 0
        print("策略校验通过", repr(policy["name"]), "启用规则", len(active_rules(policy)),
              "启用全局白名单", len(active_ips(policy)))
        if args.action == "validate":
            return 0
        with TemporaryDirectory(prefix="geo-gate-") as tmp:
            rules = runtime.build(policy, Path(tmp), args.input, strict=args.action == "check")
            if args.action == "check":
                runtime.check(rules)
                print("nft 只读校验通过")
            else:
                for source in (args.policy, args.input):
                    require(not source or args.output.resolve() != source.resolve(), "不能覆盖输入文件")
                write_atomic(args.output, rules.read_text(encoding="utf-8"))
        return 0
    except (ValueError, OSError, HTTPException, subprocess.SubprocessError, RecursionError) as exc:
        print(f"GeoGate 操作失败：{exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
