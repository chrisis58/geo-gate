# GeoGate Linux 服务端

Go 静态二进制直接使用 NETLINK_NETFILTER 管理 nftables。数据包由内核过滤。CLI 不常驻，不监听网络端口。systemd 负责定时更新、开机恢复、完整性检查和独立超时回滚。

## 环境和安装

- 需要支持 nftables、inet 过滤、连接跟踪和 interval set 的 Linux，运行中的 systemd、systemctl、systemd-run，以及管理本机网络的权限。在线更新还需要 DNS、HTTPS 和可信 CA 证书。
- 不依赖 Python、Bash、Go 运行环境、nft 或 iptables 命令行。可选开发测试使用 Python、nft 及其他 Linux 工具作为外部验证手段。
- 先执行 `uname -m`。x86_64 选 amd64，aarch64 选 arm64。从 [GitHub Releases](https://github.com/chrisis58/geo-gate/releases) 下载程序和同版本的 `SHA256SUMS`。以下示例用 x86_64。

```bash
sha256sum --check --ignore-missing SHA256SUMS &&
  chmod +x geogate-linux-amd64 &&
  sudo ./geogate-linux-amd64 install &&
  sudo geogate doctor
```

若使用压缩包，先解压对应架构的 `.tar.gz`，在解压目录执行 `sudo ./geogate install`。安装复制单个二进制到 `/usr/local/sbin/geogate`，从内嵌模板安装 `geo-gate-*.service` 和完整性检查定时器。首次安装不加载策略。程序从 `/var/lib/geo-gate` 读取本机状态。请勿手动编辑或与其他工具共用该目录。

运行 `geogate licenses` 可查看 GeoGate 的 MIT 许可和第三方声明。压缩包也附带 `LICENSE` 和 `NOTICES.txt`。早期预发布版 `v0.1.0-alpha.0` 只附带第三方声明。

**从旧版 geoctl 迁移**　只复用 Web 导出的 JSON v1。先备份原策略和必要的本地地址库，确认系统防火墙已经提供基础限制，再使用原版 `geoctl uninstall`，将保留的状态目录完整移至独立备份位置。确认旧单端口脚本、计划任务和开机加载已停用，旧专用表已妥善处理，再安装 Go 版并重新部署。不会自动接管旧表、转换历史快照或移除外部配置。迁移间隔内 GeoGate 不提供地域限制。

## 地域匹配与双栈

策略 JSON v1 的 `ip_stack` 只决定地域匹配使用的地址族，白名单可独立放行 IPv4 和 IPv6。升级时先更新服务端，再导入新页面导出的策略。旧版 Go 快照仍可恢复，已有策略不会自动扩大放行范围。

| 值 | 用于地域匹配的库 | 拦截模式下受控端口的新连接 |
| --- | --- | --- |
| `dual`（新建默认） | IPv4 和 IPv6 | 分别按对应的库和白名单匹配 |
| `ipv4`（旧策略缺省值） | IPv4 | IPv6 只有白名单可通过 |
| `ipv6` | IPv6 | IPv4 只有白名单可通过 |

白名单 `whitelist` 可混用 IPv4、IPv6 和网络前缀。单地址等同于 /32 或 /128。禁止 /0、覆盖整个地址族、主机位非零、IPv4 映射地址和带作用域的 IPv6。库外、保留或归属未知的 IP 不匹配地区。已知省份但城市未知的记录只能匹配该省整省规则。仅日志模式记录未匹配来源，不进行拦截。

## 白名单与执行模式

白名单保存在策略顶层的 `whitelist`。每个地址可使用 `"scope": "all"` 授权所有受控规则（含以后新增的规则），或使用 `"scope": "selected"` 和非空的 `rule_ids` 数组指定规则。重复、无效和失去关联的规则 ID 均会被拒绝。禁用地址不参与放行。

```json
{
  "address": "2001:db8::10",
  "enabled": true,
  "comment": "替换为实际出口地址",
  "scope": "selected",
  "rule_ids": ["admin", "db"]
}
```

| 规则 mode | 对受控端口外部新连接的处理 |
| --- | --- |
| `enforce` | 匹配地区或适用白名单时放行，其余丢弃 |
| `log-only` | 未匹配地区和适用白名单时限速记录，不拦截 |
| `whitelist-only` | 只允许适用白名单，未匹配的 IPv4、IPv6 均丢弃 |

仅白名单规则的 `regions` 省略或填空数组。每条已启用的仅白名单规则至少需要一个已启用的适用地址。若只授权一个地址族，另一个地址族的新连接将全部被该规则拦截。只启用此模式时，`generate`、`check` 和 `apply` 无需地址库。确认后不启动 IP 库更新定时器，开机恢复与完整性检查仍然生效。

旧版 JSON v1 中省略 `scope` 且没有 `rule_ids` 的条目按全部规则处理。服务端继续读取旧规则的 `allow_ips`，仅授权该条规则。新版网页将其转换为统一格式。规则 ID 不变时，修改端口和协议也会相应改变授权范围。

## 预览与部署

以下是双栈离线用法。单栈只传对应库。在线模式省略所有输入库参数。

```bash
geogate validate --policy policy.json
geogate timer --policy policy.json
geogate generate --policy policy.json --input ipv4_source.txt --input-v6 ipv6_source.txt --output preview.nft
sudo geogate check --policy policy.json --input ipv4_source.txt --input-v6 ipv6_source.txt
sudo geogate apply --policy policy.json --input ipv4_source.txt --input-v6 ipv6_source.txt
```

- `validate` 独立检查 UTF-8、JSON v1 字段、地区、白名单、端口、协议及计划。文件上限 2 MiB。`timer` 只预览计划。
- `generate` 输出可读的 nft 文本供审阅。本地预览可接受片段，线上和部署操作检查连续全库。在线模式使用 GitHub 或 Gitee 的 ip2region 地址库。固定 v2.7.0 快照仅支持 IPv4。检查和部署时可显式提供相同的本地库。旧版七列和新版七列都支持。
- `check` 先只读检查目标表归属，再在程序新建的网络命名空间内提交临时规则给内核验证。仅验证进程持有该网络，进程退出即释放。创建隔离环境需要 CAP_SYS_ADMIN。无法隔离时直接失败，绝不回退到本机网络加载。`apply` 通过原生 Netlink 在目标命名空间中提交单个事务，无需解析预览文件。
- `apply` 会真实修改访问控制。先保留云控制台、当前 SSH 连接并设置运维出口白名单。先用仅日志模式，核对 `sudo journalctl -k --since '10 minutes ago'` 中的 `geo-gate ` 前缀及实际新连接后再切换到拦截。
- 启用前，独立的临时 systemd 看护服务须完成就绪握手。临时生效后开始 60 秒计时。执行输出的 `sudo geogate confirm gen-...` 命令即可在当前会话确认。`sudo geogate status` 显示剩余时间和命令，`sudo geogate stats` 可即时查看当前规则的内核放行与拦截计数。超时或重启撤销未确认策略。首次部署或从停用状态试用失败时只移除试用表。主机停止运行或内核拒绝写入时无法保证按时恢复。
- 不同 Profile 会替换整个已部署策略。关闭策略或关闭所有规则后重新应用并确认可移除专用表。只关闭 IP 库自动更新会保留过滤。

## 规则和共存

固定表名 `inet geo_gate_filter`。每台机器保存独立随机标识，对应表内一条空标记链。首次创建排斥同名表。替换时先删除本机标记链，再删表重建，所有操作在同一事务中提交。标记不匹配会阻止覆盖。请勿在专用表内写入其他规则。

本表只挂接本机 input，优先放行已建立、关联与回环流量。新连接按 TCP/UDP 端口进入对应链，根据每条规则的执行模式和授权范围匹配来源。其他端口、转发到容器的流量不在控制范围内。云安全组、UFW、firewalld 仍可独立拒绝访问。

`sudo geogate doctor` 只读检查环境、安装清单、定时器、快照、表归属和规则摘要。会尝试识别其他入站链、UFW 的 TCP/UDP 扩展和 firewalld 的端口条件。端口重叠是排查提示，不能推断所有接口、集合、路由及云安全组的最终效果。

## 维护

| 命令 | 行为 |
|---|---|
| `sudo geogate stats [--json]` | 只读查询内核表计数器，按规则展示白名单放行、地区放行与拦截/未匹配统计 |
| `sudo geogate update` | 使用已确认策略检查专用表并刷新 IP 库，数据未变时保留规则和计数器 |
| `sudo geogate reconcile` | 离线检查完整性，仅重建意外丢失的专用表 |
| `sudo geogate restore` | 离线加载当前已确认快照，试用期间撤销试用 |
| `sudo geogate rollback` | 撤销试用，或恢复上一成功版本及其更新计划 |
| `sudo geogate disable` | 移除专用表，停用所有 GeoGate 规则和 IP 库更新，保留策略 |
| `sudo geogate enable` | 立即恢复最近确认的有效策略和计划，没有新的确认窗口 |
| `sudo geogate uninstall` | 移除本机专用表、程序和 systemd 单元，保留停用状态及快照，重装后可 enable |
| `sudo geogate uninstall --purge` | 卸载并永久删除本地数据，遇到未知文件提前中止 |

双栈模式并行下载 `ipv4_source.txt` 和 `ipv6_source.txt`，每份最多 128 MiB。严格校验区间连续性。IPv6 接受从 `::` 开始的完整库，也支持官方从 `1:1::` 开始的 Reserved 首段，之前的空间不获得地域放行。每个开启的地址族都必须有对应的目标地区记录。任一库失败或地区没有有效网段时，停止发布并保留原版本。两库摘要都未变化时跳过规则重写。

启用地域规则和自动更新后，IP 库按服务器本地时间每天或每周一更新。即使首次使用本地文件部署，后续自动更新也会从策略指定的在线来源下载。每次成功发布保留当前与上一版数据。每分钟独立检查一次完整性。停用、待确认或未部署时跳过。表丢失后可能存在最长约一个检查周期或更长的空窗。运行中规则变化时只报错，不自动覆盖。校验对象为 `snapshot.json` 和内核运行中规则，`rules.nft` 与 `policy.json` 是审阅副本。停用或卸载前先确认原有防火墙的放行范围。

```bash
systemctl list-timers 'geo-gate-*'
sudo journalctl -u geo-gate-reconcile.service -u geo-gate-update.service -n 30
```

## 研发与测试

从仓库根目录运行。前两条不改动系统防火墙。第三条在独立网络中验证真实 Netlink 事务，要求测试用网络为空。可指定绝对路径 `GEOGATE_TEST_DB` 和 `GEOGATE_TEST_DB6` 使用真实 IPv4 和 IPv6 全库。

```bash
go test ./...
go vet ./...
sudo unshare --net env GEOGATE_TEST_NETNS=yes go test -count=1 ./server -run 'TestNetlink|TestDualRefresh|TestStatsNetlink'
```

以下端到端测试只在启用 systemd、未安装 GeoGate 的一次性 WSL2 上运行。会实际安装、启停和卸载程序，并在隔离命名空间发起 TCP 和 UDP 请求。须按顺序执行，需要 Python 3、nft、iproute2、util-linux 和相应测试管理器。

```bash
export GEOGATE_BINARY="$PWD/dist/geogate-linux-amd64"
sudo --preserve-env=GEOGATE_BINARY unshare --net python3 -I -B -u tests/lifecycle_wsl.py --run
sudo --preserve-env=GEOGATE_BINARY unshare --net --mount --propagation private python3 -I -B -u tests/coexist_wsl.py ufw
sudo --preserve-env=GEOGATE_BINARY unshare --net --mount --propagation private python3 -I -B -u tests/coexist_wsl.py firewalld
```

firewalld 可附加 `--packages /绝对路径` 指向独立解包的 Ubuntu 测试依赖。测试使用独立 D-Bus 和临时配置。当前 WSL2 内核缺少 nftables IPv6 FIB，测试副本使用 `IPv6_rpfilter=no`。两种管理器分开验证，覆盖 IPv4 和 IPv6 的 TCP、UDP 实际收发，检查全部规则、单规则、多规则、禁用条目以及仅白名单端口的隔离。
