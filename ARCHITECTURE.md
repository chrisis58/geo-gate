# geo-gate 架构概览

浏览器负责定义访问策略，服务器负责把策略转换为 IP 网段，Linux 内核负责过滤流量。

```text
GitHub Pages → 浏览器本地编辑 → 导出 policy.json → 用户手动上传
                                                        ↓
ip2region 地址库 ──────────────────────────→ 服务器校验并生成规则
                                                        ↓
                                           nftables 原子加载 → 内核按端口匹配来源 IP
```

1. **策略传递**　用户在浏览器选择省市、协议和端口，填写管理员白名单。浏览器在本地导出 JSON。GitHub Pages 只提供静态页面，用户自行把文件上传到服务器。上传后等待确认，现有规则继续生效。
2. **规则生成与生效**　服务器校验策略，按地区从 ip2region 提取 IPv4 区间，合并为 CIDR 并加入管理员白名单。用户确认后，服务器先用 `nft -c -f` 检查规则，再一次性替换专用表。加载成功后，内核直接匹配来源 IP，无需逐次查询地址库。
3. **访问与更新**　正式模式下，目标端口仅放行来自允许集合的新访问，其他来源丢弃。日志模式仅记录。回环、已建立及关联连接优先放行。定时任务按已确认的策略和最新地址库重建规则，更新失败时保留原规则。

当前已实现静态配置页、浏览器端 JSON 多规则编辑与校验、独立的 Linux 单端口规则生成与加载脚本。两个工具目前独立运行。后续服务端需读取 [JSON v1](schemas/policy-v1.schema.json)，重新验证端口、地区与白名单，将标准行政区名称映射到实际地址库，整批生成多条规则并对接更新计划。当前没有发布 GitHub Pages 站点。

## 后续实现参考

| 项目 | 重点参考 |
|---|---|
| [geoip2cn](https://github.com/druagoon/geoip2cn) | 从 ip2region 提取城市白名单，生成 nftables 地址集合 |
| [GeoIP Guard](https://github.com/meesii/luci-app-geoip-guard) | 省市与端口选择、双栈过滤、日志界面 |
| [nftables-whitelist-bot](https://github.com/Ogannesson/nftables-whitelist-bot) | 省市白名单转换为 CIDR、独立表、主机与容器转发流量的处理 |
| [nftgeo](https://github.com/dzaczek/nftgeo) | 声明式策略、规则预览、原子加载及超时回滚 |
| [geoip-shell](https://github.com/friendly-bits/geoip-shell) | 地址库变更检测、定时更新与开机恢复 |
| [china-region-whitelist](https://github.com/GHUNLIL/china-region-whitelist) | 国内省级数据组织、管理员防误锁与二次确认 |

以上为设计参考，尚未引入这些项目的代码或运行依赖。
