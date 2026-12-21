# geo-gate · 城市级端口访问控制

查看 [架构概览与后续实现参考](ARCHITECTURE.md)，了解策略流转、规则生效方式及六个社区参考项目。

## 浏览器策略配置器

纯前端页面支持新建策略、地区和端口规则编辑、全局及单规则白名单、更新设置、校验，以及 JSON 导入与导出。可直接打开构建后的 `web/dist/index.html`。从源码运行请参阅 [前端说明](web/README.md)。

首次打开载入 [示例策略](examples/policy.json)。点击顶部策略名称管理多个独立 Profile，已确认的更改和上次选择自动保存在当前浏览器。导出仅包含当前策略，请定期备份。服务端通过 `geoctl` 读取 [JSON v1](schemas/policy-v1.schema.json)。

## Linux 多规则服务端

在仓库根目录执行以下命令，可用 Web 导出的 `policy.json` 校验策略、生成批次并查看更新计划。生成时默认下载官方全库，也可加 `--input` 指定本地文件。

```bash
python3 geoctl validate --policy policy.json
python3 geoctl generate --policy policy.json --output preview.nft
sudo nft -c -f preview.nft
python3 geoctl timer --policy policy.json
```

**`geoctl apply` 临时生效后，请在 60 秒内执行终端输出的确认命令，超时未确认将自动回滚。** 可以直接在当前会话确认。确认成功后才发布版本和更新计划。

安装、日志灰度、正式加载、定时更新及卸载见 [服务端指南](server/README.md)。固定使用 `inet geo_gate_filter`，只管理带本机归属标记的专用表。多规则服务端和单端口工具请选择一种使用。

| 命令 | 效果 |
|---|---|
| `sudo geoctl disable` | 移除专用表，暂停自动更新和开机恢复，保留策略 |
| `sudo geoctl enable` | 立即离线恢复最近已确认规则和更新计划 |
| `sudo geoctl uninstall` | 卸载程序、专用表和服务，保留已停用的数据 |
| `sudo geoctl uninstall --purge` | 卸载并永久删除策略、地址库和历史版本 |

## 旧版单端口工具（独立使用）

适用于 Linux 主机本地监听的单个 TCP 或 UDP 端口。依赖 Python 3.9+ 标准库、Bash 和 nftables。生成文件不需要 root，校验和部署通常需要 root 或 CAP_NET_ADMIN。脚本默认只生成文件，默认模式为 `log-only`。

## 离线验证

在解压目录运行。测试套件若能找到 nft，只调用 `nft -c -f`，请在具备校验权限的环境执行。

```bash
python3 -B -m unittest discover -s tests -v
python3 extract_city_cidrs.py --input tests/hangzhou-v2.txt --city 杭州 --output sample.txt
python3 extract_city_cidrs.py --input /path/to/ip.merge.txt --city 杭州市 \
  --allow-ips 192.0.2.9,198.51.100.0/28 --port 8080 --proto tcp \
  --mode log-only --output preview.nft
sudo nft -c -f preview.nft
```

- `.nft` 输出完整批次，其他后缀输出每行一个 CIDR。端口和协议也可通过 `TARGET_PORT`、`PROTO` 传入。协议默认 tcp。
- 默认精确匹配，允许省略结尾的“市”。直辖市兼查省份列。仅匹配中国大陆城市，排除港澳台。显式指定 `--match contains` 可做子串匹配，短名称可能匹配多个城市。
- 可选的 `--allow-ips` 接收 IPv4 单地址或网络地址对齐的 CIDR，独立于地理位置。拒绝 /0、无效白名单及城市零命中。覆盖数含白名单并去重。失败时保留已有输出。
- `--input` 读取本地 UTF-8 明文，跳过空行和异常行。也可换成 `--source github` 或 `--source gitee` 读取新版 [ipv4_source.txt](https://github.com/lionsoul2014/ip2region/tree/master/data)，或用 `--source github-v2` 读取固定 [v2.7.0 的 ip.merge.txt](https://github.com/lionsoul2014/ip2region/blob/v2.7.0/data/ip.merge.txt)。在线更新要求全库区间从首地址到末地址连续，异常或截断时停止。使用在线更新意味着信任上游的归属标注。

## 云服务器部署

将单端口工具放入仅管理员可写的 `/opt/geo-gate-single`。以下示例中的城市、端口、协议及文档示例 IP 均需按实际情况修改。保留云控制台和已有管理会话，确认白名单是服务器看到的出口地址。该工具使用独立的 `geo_gate_single` 标记链，没有 60 秒确认窗口。

**1. 生成并只读检查。** 在 Bash 中设置本次参数。若要在灰度和正式部署时固定数据版本，请把 `--source github` 换成同一份已审核的本地文件 `--input /绝对路径/ip.merge.txt`。

```bash
cd /opt/geo-gate-single
args=(--source github --city 杭州市 --port 8080 --proto tcp --allow-ips 192.0.2.9)
sudo bash apply_nft_geo.sh --check "${args[@]}" --mode log-only
```

**2. 灰度观察。** 以下带 `--apply` 的命令会改变服务器防火墙。日志模式对未命中的目标端口流量限速记录，每秒 5 条、突发 10 条，本表不丢包。用允许和不允许的来源分别新建连接，检查日志。切回日志模式也可撤销本表的拦截。

```bash
sudo bash apply_nft_geo.sh --apply "${args[@]}" --mode log-only
sudo journalctl -k --since "10 minutes ago" | grep -F 'geo-port denied:'
```

**3. 正式拦截。** 确认管理员可重新连接后再执行。检查计数器，并重新验证白名单、目标城市和外部来源。

```bash
sudo bash apply_nft_geo.sh --apply "${args[@]}" --mode enforce
sudo nft list chain inet geo_gate_filter input
```

**4. 定时更新。** 通过 `sudo crontab -e` 添加下列内容，替换成上一步的实际参数。需要 util-linux 的 `flock`。每日 03:17 更新，检查日志及非零退出状态。回退前先停用这条任务。

```cron
PATH=/usr/sbin:/usr/bin:/sbin:/bin
17 3 * * * flock -n /run/geo-gate.lock /bin/bash /opt/geo-gate-single/apply_nft_geo.sh --apply --source github --city 杭州市 --port 8080 --proto tcp --allow-ips 192.0.2.9 --mode enforce >>/var/log/geo-gate.log 2>&1
```

## 作用范围与验证记录

- 部署先检查私有临时文件，成功后以一次 [nft 批处理](https://netfilter.org/projects/nftables/manpage.html) 替换专用表，不清空全局规则。每次会重置本表计数器，变更端口或协议会替换上次配置。定时任务不负责开机恢复，应将已验证的正式规则纳入系统的 nftables 启动配置，避免重启后出现空窗。
- 已建立及关联连接、回环优先放行。正式模式只允许集合内 IPv4 新访问目标端口，其他来源包括 IPv6 均丢弃。其他端口和协议不受本表限制。安全组和其他防火墙仍可拒绝。本链不处理转发到容器的流量。代理、NAT、VPN 和归属库误差会影响识别，仍需服务自身认证。
- `tests/hangzhou-v2.txt` 取自 v2.7.0 第 375806–375811 行，6 个连续区间拆为 12 个 CIDR，合并为 `113.214.0.0/15`。该样本仅用于测试。
- `examples/hangzhou.nft` 为新版全库生成的杭州 TCP 8080 日志示例，未加入管理员 IP。源文件 SHA-256 为 `834fcc313cee635c703fafb24c696fc264e11250aabd38426a454583b5b443e4`。命中 850 行，拆分 1,293 个 CIDR，合并为 1,279 个，覆盖 9,903,982 个地址。任意区间可能需要多个 CIDR 才能精确表示，不能保证合并数低于原始行数。上游数据许可见 [IP2REGION-LICENSE.txt](IP2REGION-LICENSE.txt)。
