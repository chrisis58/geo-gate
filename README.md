# GeoGate

按中国大陆省市和IPv4、IPv6 白名单限制 Linux 本机的 TCP、UDP 端口。使用静态 Web 页面编辑策略，手动把 `policy.json` 上传到服务器。服务器通过 Netlink 原子更新 nftables 专用表 `inet geo_gate_filter`，无需运行管理端口。

## 快速开始

按服务器架构下载 `geogate-linux-amd64`（x86_64）或 `geogate-linux-arm64`（aarch64）。每个文件都是完整的静态 Go 程序，安装后统一使用 `geogate`。要求 Linux 内核支持 nftables，系统使用 systemd。安装和规则管理需要 root。在线获取 IP 库需要可用的 HTTPS 和系统 CA 证书。

```bash
# x86_64 示例，使用同一版本的 SHA256SUMS 核对下载文件
sha256sum --check --ignore-missing SHA256SUMS
chmod +x geogate-linux-amd64
sudo ./geogate-linux-amd64 install
sudo geogate doctor
```

打开 [Web 策略配置器](web/README.md)，选择地域匹配协议栈。在「IP 白名单」中填写真实运维出口地址，指定适用规则或授权全部规则。地域规则可先设为仅日志。仅白名单模式会直接拦截未授权的新连接，请事先核对生效地址。手动上传 JSON。保留当前 SSH 会话和云控制台入口。

```bash
geogate validate --policy policy.json
sudo geogate check --policy policy.json
sudo geogate apply --policy policy.json
```

**请在 60 秒内执行终端输出的 `sudo geogate confirm gen-...` 命令，超时自动回滚。** 可以直接在当前会话确认。核对日志并验证新连接后，再将模式改为拦截、导出并重复部署。

- [服务端安装、运维、卸载与 WSL 测试](server/README.md)
- [架构与社区参考项目](ARCHITECTURE.md)
- [JSON v1](schemas/policy-v1.schema.json) 与[按规则授权示例](examples/scoped-whitelist.json)、[双栈示例](examples/dual-stack.json)，[旧版 IPv4 示例](examples/policy.json)仍可直接导入
- [第三方声明](server/NOTICES.txt)，可用 `geogate licenses` 离线查看

## 构建

使用 Go 1.25.1 或更新版本，从项目根目录执行 `bash scripts/build.sh`。程序与 SHA256SUMS 写入 `dist/`，不需要在目标服务器安装 Go、Python、nft、iptables 或 Bash。运行 `go test ./...` 和 `go vet ./...` 可在 Linux 完成开发检查。

Python 参考实现保存在 `reference/python/`，用于回归对照，不随 Go 安装包部署。两个版本共用专用表名，不要混装。旧版用户请先阅读[迁移说明](server/README.md)。
