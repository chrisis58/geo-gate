# GeoGate 开发指南

适用于整个仓库。用户文档和界面使用简体中文。先看 [README](README.md) 了解部署流程，再按任务选择下面的入口。

## 修改入口

| 任务 | 相关文件 |
| --- | --- |
| 页面、规则编辑、浏览器存档 | `web/src/App.vue`、`web/src/Editor.vue`、`web/src/profiles.ts` |
| 策略格式与校验 | `schemas/policy-v1.schema.json`、`web/src/policy.ts`、`server/policy.go` |
| 地址库、区间、规则编译 | `server/store.go`、`server/address.go`、`server/plan.go` |
| 内核提交与诊断 | `server/netlink_linux.go`、`server/doctor_linux.go` |
| CLI、安装、回滚与定时任务 | `server/main_linux.go`、`server/install_linux.go`、`server/deploy_linux.go`、`server/systemd/` |
| 架构、构建与分发 | [系统架构](ARCHITECTURE.md)、`scripts/build.sh`、`web/vite.config.ts`、`.github/workflows/` |

交付物为单文件静态页面和 Linux 静态 Go 程序。保持手动传递 JSON 的流程，页面离线可用，服务端通过 Netlink 管理规则。`tests/` 中的 Python 脚本仅用于 WSL 集成测试。

## 改动时保持的行为

- 调整构建或分发方式时，确保 `geogate licenses`、Linux 压缩包和离线 HTML 都保留根目录 `LICENSE` 及对应的第三方声明。
- 修改策略字段时，同步检查 Schema、前后端校验、示例与测试。服务端独立校验。新策略默认双栈，旧 v1 缺少 `ip_stack` 时按 IPv4 处理。修改地区数据时核对 `web/src/areas.ts` 与 `server/regions.json`。
- `scope` 为 `selected` 时绑定稳定的规则 ID。删除或复制规则、迁移存档时不得扩大授权。旧版未指定范围的白名单适用于全部规则，旧 `allow_ips` 只归原规则。
- `whitelist-only` 不引用地区集合，启用时至少有一条有效授权。没有启用的地域规则时跳过地址库与更新定时器，保留完整性检查。双栈任一库失败时保留原版本。
- 让 `plan.preview()` 和 Netlink 提交的过滤行为保持一致。只替换或删除归属标记匹配的 `inet geo_gate_filter`，同名外部表必须保留。维持原子替换、60 秒确认窗口和超时回滚。

## 按改动验证

从仓库根目录执行。Go 测试在 Linux 或 WSL 运行。仅改文档时核对路径、命令与 `git diff --check` 即可。

```sh
# Go 1.25.1+，对改动的 Go 文件运行 gofmt
go test ./...
go vet ./...

# 首次安装或锁文件变化时先在 web/ 运行 npm ci
(cd web && npm test && npm run build && npm run test:browser)
```

浏览器测试读取最新的 `web/dist/index.html`，默认使用 Chrome，可通过 `CHROME_PATH` 指定 Chromium。跨端改动还要验证网页导出、服务端解析和生成结果。以下例子使用合成数据，生成的文件只供检查。

```sh
preview=$(mktemp) && go run ./server generate --policy examples/scoped-whitelist.json \
  --input tests/full.txt --input-v6 tests/full6.txt --output "$preview" && echo "$preview"
```

## 防火墙测试边界

- 常规验证不要改动宿主机网络策略。语法检查使用 `nft -c -f`。不要在默认网络中应用测试规则、清空规则集或重载系统防火墙。
- 需要真实内核验证时，按[服务端测试说明](server/README.md#研发与测试)在空网络命名空间中运行。只在隔离环境设置 `GEOGATE_TEST_NETNS=yes`，保留测试脚本的隔离检查。
- WSL 生命周期与共存测试会写入真实安装路径和 systemd。使用已获授权、未安装 GeoGate 的测试实例，顺序执行，核对原有规则与清理结果。报告实际跑过的测试和未验证的环境。
- 提交前检查 `git status --short` 和 `git diff --check`。不要提交真实策略、地址库、凭据、构建产物或浏览器存档。
