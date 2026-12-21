#!/usr/bin/env bash
# 默认仅生成。检查和部署都使用本次生成的私有临时文件。
set -euo pipefail
umask 077
base=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
generator="$base/extract_city_cidrs.py"

case "${1:-}" in
    --check|--apply) action=$1; shift ;;
    -h|--help)
        echo "用法: bash apply_nft_geo.sh [--generate | --check | --apply] <提取参数>"
        echo "仅 --generate 使用 --output。--apply 必须显式传入 --mode。"
        exec python3 "$generator" --help ;;
    *)
        if [[ ${1:-} == --generate ]]; then shift; fi
        exec python3 "$generator" "$@" ;;
esac

mode_set=no
for arg in "$@"; do
    case "$arg" in
        --output|--output=*) echo "检查和部署使用私有临时文件，请移除 --output" >&2; exit 2 ;;
        --mode|--mode=*) mode_set=yes ;;
    esac
done
if [[ $action == --apply && $mode_set != yes ]]; then
    echo "部署时请明确指定 --mode log-only 或 --mode enforce" >&2
    exit 2
fi

dir=$(mktemp -d)
rules="$dir/geo.nft"
trap 'rm -f -- "$dir/geo.nft" "$dir/batch.nft"; rmdir -- "$dir"' EXIT
python3 "$generator" "$@" --output "$rules"
if nft list table inet geo_gate_filter >/dev/null 2>&1; then
    # 若表被替换，删除标记链失败将中止整个事务。
    nft list chain inet geo_gate_filter geo_gate_single >/dev/null 2>&1 || {
        echo "inet geo_gate_filter 不属于单端口工具，拒绝覆盖" >&2; exit 1;
    }
    {
        echo 'delete chain inet geo_gate_filter geo_gate_single'
        echo 'delete table inet geo_gate_filter'
        cat "$rules"
    } > "$dir/batch.nft"
    rules="$dir/batch.nft"
fi
nft -c -f "$rules"
echo "nft 只读校验通过"
if [[ $action == --apply ]]; then
    nft -f "$rules"
    echo "已原子替换 inet geo_gate_filter"
fi
