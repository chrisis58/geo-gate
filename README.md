# GeoGate

GeoGate 按中国大陆省市或 IP 白名单限制 Linux 本机 TCP、UDP 端口的入站访问，支持 IPv4 和 IPv6。例如，管理后台允许杭州用户和运维跳板机访问，数据库只允许指定 IP 访问。

浏览器在本地保存多份策略。手动上传一份 `policy.json` 并应用后，服务器通过 Netlink 原子更新 nftables 专用表 `inet geo_gate_filter`。只有地域规则需要 ip2region 地址库。无需开放管理端口。

## 配置策略

打开 [GeoGate 在线控制台](https://chrisis58.github.io/geo-gate/) 或[构建离线版](#从源码构建)，新建策略或导入[示例策略](examples/scoped-whitelist.json)。请将示例地址替换为真实出口 IP。

在 **访问规则 → 添加规则 → 执行模式** 中选择如何处理外部新连接。

| 执行模式 | 生效方式 |
| --- | --- |
| 仅记录日志 | 对未匹配地区和白名单的来源限速记录，不拦截 |
| 拦截 | 允许匹配地区或白名单的来源，其余丢弃 |
| 仅白名单 | 只允许白名单来源，跳过地域匹配 |

在 **IP 白名单** 中选择「指定规则」或「全部规则」。后者也适用于以后新增的规则。首次创建仅白名单规则时，若尚无授权地址，先取消「启用规则」并保存，添加授权后再启用。

点击「配置校验」，导出并上传 `policy.json`。**每次部署都会替换整份策略。** 如果涉及 SSH，先核对管理端口的白名单，保留当前会话和云控制台入口。

## 部署到 Linux

服务器需要 systemd、内核 nftables 支持和 root 权限，无需安装 Go、Python 或 `nft` 命令行工具。从 [GitHub Releases](https://github.com/chrisis58/geo-gate/releases) 下载对应架构的程序，将它与同版本的 `SHA256SUMS` 放在同一目录。以下以 x86_64 为例，aarch64 请将 `amd64` 换成 `arm64`。

```bash
sha256sum --check --ignore-missing SHA256SUMS &&
  chmod +x geogate-linux-amd64 &&
  sudo ./geogate-linux-amd64 install &&
  sudo geogate doctor
```

首次安装不会加载策略。进入 `policy.json` 所在目录，检查通过后再应用。地域规则默认联网获取地址库，纯白名单策略可离线运行。

```bash
geogate validate --policy policy.json &&
  sudo geogate check --policy policy.json &&
  sudo geogate apply --policy policy.json
```

**`apply` 立即生效。请在 60 秒内执行终端打印的 `sudo geogate confirm …` 命令，否则自动回滚。** 可在当前会话确认。用 `sudo geogate status` 查看倒计时和确认命令，`sudo geogate stats` 查看各规则实时放行与拦截计数，或用 `sudo geogate rollback` 立即撤销试用。

地域规则建议先用「仅记录日志」，用 `sudo journalctl -k -g 'geo-gate '` 查看未匹配来源，再切换到「拦截」并重新部署。确认后，若已启用地域规则和自动更新，systemd 会按计划刷新地址库和规则。

GeoGate 放行回环及已建立、关联的连接。未配置的端口和转发到容器的流量不受它控制。云安全组、UFW 和 firewalld 仍可独立拦截访问。

## 从源码构建

在仓库根目录按需构建。服务端需要 Go 1.25.1+，控制台需要 npm 和 Node.js（20.19.x 或 22.12+）。

```bash
bash scripts/build.sh                     # dist/ 下的 Linux 程序、压缩包和校验文件
(cd web && npm ci && npm run build)       # 用浏览器打开 web/dist/index.html
```

推送 Git 标签后，[Go tag build](https://github.com/chrisis58/geo-gate/actions/workflows/go.yml) 会运行检查和测试，将标签写入 `geogate --version`。在该次运行的 **Artifacts** 中下载 `geogate-linux`，包含两种架构的程序、压缩包和 `SHA256SUMS`。

[控制台与本地存储](web/README.md) · [离线部署、迁移与卸载](server/README.md) · [系统架构与数据流](ARCHITECTURE.md) · [策略格式](schemas/policy-v1.schema.json)

## 许可证

GeoGate 自有代码和文档采用 [MIT 许可证](LICENSE)。第三方代码与数据沿用各自的许可条款，详见[服务端第三方声明](server/NOTICES.txt)和控制台 HTML 内嵌的许可声明。

## 致谢

感谢以下开源项目的维护者和贡献者。

- **地域数据**　[ip2region](https://github.com/lionsoul2014/ip2region) 提供 IPv4 和 IPv6 归属地数据，[@vant/area-data](https://github.com/youzan/vant/tree/main/packages/vant-area-data) 提供省市列表。
- **防火墙**　GeoGate 通过 [google/nftables](https://github.com/google/nftables) 和 [mdlayher/netlink](https://github.com/mdlayher/netlink) 与 Linux 内核通信，原子更新过滤规则。
- **策略控制台**　[Vue](https://github.com/vuejs/core) 和 [Vite](https://github.com/vitejs/vite) 用于构建静态页面，[Lucide](https://github.com/lucide-icons/lucide) 提供图标，[pinyin-pro](https://github.com/zh-lx/pinyin-pro) 支持拼音搜索，[Ajv](https://github.com/ajv-validator/ajv) 校验策略格式。

也感谢为 GeoGate 提供设计参考的社区项目。[geoip2cn](https://github.com/druagoon/geoip2cn)、[GeoIP Guard](https://github.com/meesii/luci-app-geoip-guard) 和 [nftables-whitelist-bot](https://github.com/Ogannesson/nftables-whitelist-bot) 为地域筛选和白名单管理提供了思路。[nftgeo](https://github.com/dzaczek/nftgeo)、[geoip-shell](https://github.com/friendly-bits/geoip-shell) 和 [china-region-whitelist](https://github.com/GHUNLIL/china-region-whitelist) 为规则更新、超时回滚和防止管理员误锁提供了参考。
