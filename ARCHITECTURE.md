# geo-gate 架构概览

浏览器负责定义访问策略，服务器负责把策略转换为 IP 网段，Linux 内核负责过滤流量。

```text
GitHub Pages → 浏览器本地编辑 → 导出 policy.json → 用户手动上传
                                                        ↓
ip2region 地址库 ──────────────────────────→ Go 服务端校验并生成规则
                                                        ↓
                                           Netlink 原子提交至 nftables → 内核按端口匹配来源 IP
```

1. **策略传递**　用户在浏览器选择地域匹配协议栈、省市、协议和端口，在「IP 白名单」中为地址选择全部规则或通过稳定的规则 ID 关联指定规则。浏览器在本地导出 JSON。GitHub Pages 只提供静态页面，用户自行把文件上传到服务器。上传文件不会改变运行中的规则。
2. **规则生成与生效**　服务器校验策略，按配置读取 ip2region 的 IPv4、IPv6 库，按地址族合并地区区间，分别生成地区、全部规则白名单和各规则专属的地址集合。仅白名单规则不引用地区集合。没有启用的地域规则时跳过数据下载。`geogate apply` 先校验策略与本地快照并启动独立的 systemd 回滚进程，再一次性替换专用表。内核立即按来源 IP 过滤。60 秒内用 `geogate confirm <版本号>` 发布版本及定时计划，超时自动恢复原规则。
3. **访问与更新**　正式模式下，目标端口仅放行来自允许集合的新访问，其他来源丢弃。仅白名单模式只接受全部规则授权及本规则的指定授权。日志模式仅记录。回环、已建立及关联连接优先放行。定时任务按已确认的策略和最新地址库重建规则，双栈同时获取两个库，任一库下载、校验或编译失败时均保留上一版双栈规则和数据库。

浏览器配置器与 [Linux 服务端](server/README.md) 使用 [JSON v1](schemas/policy-v1.schema.json) 交换单个 Profile。服务端独立校验，按相同的省市名解析新旧版 ip2region。每个地区在每个启用的地址族只构建一次地址集合，每条规则按协议和端口跳转至独立链。systemd 只从上一次成功发布的策略刷新地址库。仅白名单部署仍支持回滚、开机恢复与完整性检查，不启用 IP 库更新定时器。用户上传新文件后仍需手动确认应用。GitHub Pages 目前是可选托管方式。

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
