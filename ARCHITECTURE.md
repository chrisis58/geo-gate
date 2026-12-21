# GeoGate 系统架构

浏览器负责编辑策略，Linux 上的 `geogate` 负责把策略编译成 nftables 规则，内核负责逐包过滤。服务器无需监听管理端口，数据包也无需经过 Go 进程。

```mermaid
flowchart TD
    UI["GitHub Pages 或离线 HTML"] --> Browser["浏览器中的策略档案"]
    Browser <-->|本地保存和读取| Storage["localStorage"]
    Browser -->|导出当前档案| JSON["policy.json"]
    JSON -->|用户手动上传| CLI["geogate 校验并编译"]
    DB["ip2region 在线或本地地址库"] -->|仅地域规则需要| CLI
    CLI -->|generate| Preview["供审阅的 .nft 文件"]
    CLI -->|check| Test["临时网络命名空间"]
    CLI -->|apply 或 update| NL["Netlink 原子提交"]
    NL --> Table["内核中的 inet geo_gate_filter"]
    Timer["systemd 定时更新"] -->|复用已确认策略| CLI
```

## 从策略档案到规则

[控制台](web/README.md)用 Vue 3、TypeScript 和 Vite 构建成单个 HTML。多个 Profile 分别保存在浏览器本地。每次导出一份完整的 [JSON v1 策略](schemas/policy-v1.schema.json)。编辑、导出或上传文件都不会改变服务器上的规则。

1. **校验**　服务端[独立校验策略](server/policy.go)。同一协议下，启用规则的端口不能重叠。`scope: all` 授权全部规则，含以后新增的规则。`scope: selected` 通过 `rule_ids` 绑定指定规则，修改端口后授权仍跟随规则 ID。
2. **解析地域**　`ip_stack` 只决定地域匹配使用的地址族。新档案默认 `dual`，旧策略缺省时按 `ipv4` 处理。双栈分别读取 `ipv4_source.txt` 和 `ipv6_source.txt`。部署时任一所需库校验失败，或所选地区在任一启用的地址族中没有网段，都会中止部署。纯白名单策略跳过地址库。
3. **编译**　[规则编译器](server/plan.go)按地址族合并区间，同一地区的集合可被多条规则共用。每条规则引用全部规则白名单、本规则专属白名单及适用的地区集合。白名单可独立授权 IPv4 和 IPv6。
4. **提交**　`generate` 将规则计划渲染为可读文本。`check` 在隔离的网络命名空间中验证内核能否加载规则。`apply` 从策略和地址库重新编译，通过 [Netlink](server/netlink_linux.go) 一次性替换本实例持有的专用表，无需读取预览文件。遇到同名外部表时拒绝接管。

## 一个连接如何被处理

`inet geo_gate_filter` 的 `input` 链先放行已建立或关联的连接和回环流量，再按 TCP/UDP 及目标端口跳转到对应的 `gate_N` 链。未配置的端口和经 `forward` 转发到容器的流量不受这些规则限制。

| 执行模式 | 匹配条件 | 未匹配时 |
| --- | --- | --- |
| `log-only` 仅记录日志 | 来源属于所选地区或适用白名单 | 限速记录内核日志，继续放行 |
| `enforce` 拦截 | 来源属于所选地区或适用白名单 | 丢弃 |
| `whitelist-only` 仅白名单 | 来源属于适用白名单，跳过地区匹配 | 丢弃 |

[混合策略示例](examples/scoped-whitelist.json)中，TCP 8080 允许杭州来源和适用白名单，TCP 3306 只允许适用白名单。`192.0.2.10` 获得全部规则授权，`2001:db8::10` 获得这两条规则的授权，`192.0.2.20` 只获得数据库授权。将来新增规则时，只有第一个地址自动获得授权。

地址库中查不到的 IP 无法凭地域通过，仍可命中白名单。已知省份但城市未知的记录可以匹配整省规则。

GeoGate 放行后，其他防火墙仍可拦截。排查连通性时需同时检查云安全组、UFW、firewalld 等策略，以及服务是否监听目标端口。

## 发布、回滚与恢复

[部署程序](server/deploy_linux.go)以整份策略为单位切换版本。`/var/lib/geo-gate/state.json` 记录表归属、当前版本、上一版本、待确认版本和停用状态。每个版本目录的 `snapshot.json` 保存策略和编译结果，供校验和离线恢复。`policy.json` 和 `rules.nft` 是审阅副本。

- **试用**　`apply` 等独立的 systemd 回滚进程就绪后才替换表。规则立即生效，确认窗口为 60 秒。等待确认期间跳过定时更新和完整性修复。
- **确认**　在当前会话执行终端打印的 `sudo geogate confirm gen-…` 即可确认版本和更新计划。超时、手动回滚或确认前重启都会撤销试用。首次部署或从停用状态试用时，撤销会移除试用表。
- **停用与卸载**　`disable` 移除专用表并停用地址库更新，`enable` 直接恢复已确认的有效策略。`uninstall` 默认保留停用状态和快照，`--purge` 同时删除本地数据。

| systemd 单元 | 何时执行 | 行为 |
| --- | --- | --- |
| `geo-gate-update.timer` | 同时启用地域规则和自动更新时，按服务器本地时间每天或每周一 | 用已确认策略在线刷新地址库，即使初次部署用的是本地文件。摘要不变则跳过，双栈任一库失败则保留整版。成功更新无需再次确认 |
| `geo-gate-reconcile.timer` | 每分钟 | 离线检查完整性。仅在专用表丢失时重建，规则被修改时报告异常。重建前可能短暂缺少过滤 |
| `geo-gate-restore.service` | 开机时 | 从本地快照恢复已确认策略，无需下载地址库 |

## 构建与分发

- [Pages 工作流](.github/workflows/pages.yml)支持手动运行，也会在 `main` 上的前端代码、测试或构建输入变化时运行。测试通过后只发布 `web/dist/`，不会把策略推送给服务器。
- [Go 工作流](.github/workflows/go.yml)由推送 Git 标签触发，测试并构建 Linux amd64 和 arm64 程序、压缩包及校验文件。构建产物保存在 Actions，发布到 GitHub Releases 需要单独操作。

[部署指南](README.md#部署到-linux) · [服务端命令与故障排查](server/README.md) · [社区项目与致谢](README.md#致谢)
