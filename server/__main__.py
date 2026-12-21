"""GeoGate v1 command line."""

import argparse
from http.client import HTTPException
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from extract_city_cidrs import write_atomic
from .policy import active_rules, load_policy, active_ips, require
from . import runtime


def parser():
    root = argparse.ArgumentParser(prog="geoctl", description="GeoGate 地域访问策略管理")
    sub = root.add_subparsers(dest="action", required=True)
    for action, help_text in [
        ("validate", "只检查策略格式与语义"),
        ("timer", "预览 systemd timer 内容"),
        ("generate", "仅写出 nft 文件，不接触防火墙"),
        ("check", "构建并运行 nft -c -f，只读"),
        ("apply", "部署完整策略并同步定时计划，会更改系统"),
    ]:
        p = sub.add_parser(action, help=help_text, allow_abbrev=False)
        p.add_argument("--policy", type=Path, required=True, help="Web 端导出的 policy.json")
        if action in ("generate", "check", "apply"):
            p.add_argument("--input", type=Path, help="本地 IPv4 库，默认按策略下载")
        if action == "generate":
            p.add_argument("--output", required=True, type=Path, help="输出路径，如 preview.nft")
    for action, help_text in [
        ("status", "查看本机已部署版本"),
        ("update", "按已确认的策略下载、验证、更新，可能更改防火墙"),
        ("restore", "从本机最后成功版本恢复防火墙，不联网"),
        ("rollback", "恢复上一版规则、数据和定时计划"),
    ]:
        sub.add_parser(action, help=help_text)
    return root


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        if args.action == "status":
            history = runtime.versions()
            if not history:
                print("尚未部署策略")
            for i, directory in enumerate(history):
                policy = load_policy(directory / "policy.json")
                print("当前" if i == 0 else "上一版", directory.name, repr(policy["name"]),
                      "启用规则", len(active_rules(policy)), "数据源", policy["update"]["source"])
            return 0
        if args.action in ("apply", "update", "restore", "rollback"):
            require(sys.platform.startswith("linux"), "部署操作仅支持 Linux")
            runtime.deploy(args.action, getattr(args, "policy", None), getattr(args, "input", None))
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
