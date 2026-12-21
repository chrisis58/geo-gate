# GeoGate Linux 服务端

依赖 Python 3.9+ 标准库、Bash、运行中的 systemd（含 systemd-run）和支持命名 interval set 的 nftables。读取 Web 导出的单个 `policy.json`。浏览器不需要联网到服务器。每次部署管理一个完整的 `inet geo_port_filter` 表，切换 Profile 部署会替换上一份配置。

## 1. 文件预览与只读验证

在仓库或服务端压缩包的根目录执行。可先用 `examples/policy.json` 替换以下配置文件，示例中的白名单不能作为真实运维出口。

```bash
python3 geoctl validate --policy policy.json
python3 geoctl timer --policy policy.json
python3 geoctl generate --policy policy.json --output preview.nft
sudo nft -c -f preview.nft
```

- `validate` 只检查 JSON。仅接受版本 1、UTF-8、最大 2 MiB。独立校验省市、协议、端口冲突、模式、白名单和更新计划。拒绝未知字段、重复键和自定义下载 URL。
- `timer` 仅预览计划。`generate` 仅生成文件。默认读取策略指定的官方数据源。可加 `--input /path/to/ipv4_source.txt` 或 `--input /path/to/ip.merge.txt`。本地生成允许不连续的小样本并跳过异常行。
- `check` 在临时目录中编译，然后调用 [nft 的只读校验](https://netfilter.org/projects/nftables/manpage.html)。所有在线生成，以及 `check` 和 `apply` 的本地输入，都检查全库从首地址到末地址的连续性与合法性。要保证校验与正式部署使用完全相同的数据，应对两次操作提供同一份未变更的本地全库。
- 任何启用规则里的指定城市或整省找不到网段时停止更新，不自动扩大地区范围。直辖市和部分自治州使用已知简称匹配。地区列表取自前端使用的 `@vant/area-data`，见 [许可](AREA-LICENSE.txt)。地理归属可能受运营商、VPN 和代理影响，仍须做好业务认证。

## 2. 安装、观察和正式应用

以下步骤仅在目标 Linux 服务器上执行。先确认云控制台可用，保留当前 SSH 会话，填写真实管理员公网 IPv4 并确认能新建连接。旧版脚本和新服务端共用专用表，请停用旧版定时任务及重复的开机加载配置。不要在此表存放手写规则。

```bash
sudo bash server/install.sh
sudo /usr/local/sbin/geoctl check --policy ./policy.json
```

安装程序将代码复制到 `/opt/geo-gate`，创建 `/usr/local/sbin/geoctl`，安装 systemd 服务并启用开机恢复，不立即加载规则。请从独立解压目录安装，不要直接在安装目标目录内运行安装程序。

**以下命令会改动目标服务器规则。** 首次在 Web 中将规则设为「仅日志」并重新导出、上传，确认 `check` 通过后执行。旧版本升级也要先重新运行安装脚本，以更新入口和开机恢复单元。

```bash
sudo /usr/local/sbin/geoctl apply --policy ./policy.json
```

### 60 秒确认窗口

1. `apply` 启动独立的临时 [systemd 服务](https://man7.org/linux/man-pages/man1/systemd-run.1.html)，确认回滚进程就绪后才加载候选规则。新规则成功加载时开始计时。终端会打印含本次版本号的完整确认命令。
2. 请在 60 秒内执行终端输出的确认命令，超时未确认将自动回滚。可直接在当前会话确认，也可用 `geoctl status` 查看剩余秒数和确认命令。下方版本号仅为示例。

```bash
sudo /usr/local/sbin/geoctl status
sudo /usr/local/sbin/geoctl confirm gen-xxxxxxxx
sudo journalctl -k --since '10 minutes ago' | grep -F 'geo-gate '
```

超时未确认，即使 SSH 已断开，也会自动恢复上一版已确认的规则。首次部署会保存部署前的专用表，若原先没有该表，则超时只移除新表。重启时未确认的试用同样撤销。恢复失败会保留回退文件，由 systemd 重试，可从控制台查看 `journalctl -u 'geo-gate-guard-*'`。系统未运行或内核拒绝加载时无法保证按时恢复，仍应保留云控制台。

用允许及不允许的来源分别新建连接。核对日志后，将目标规则改为「拦截」，重新上传，重复 `check`、`apply` 及新连接确认。日志模式每条规则限速每秒 5 条、突发 10 条。日志前缀包含规则 ID。

- 已建立或关联连接、回环优先放行。按 TCP/UDP 目标端口跳转到各自的链，全局与本规则 IPv4 白名单、所选地区均可通过。正式模式丢弃其余新访问，包括 IPv6。未列出的端口不受本表限制。其他防火墙和云安全组仍可拒绝。仅处理本机 input，容器转发路径不在范围内。
- **整份策略停用或没有任何启用规则时，apply 会临时移除专用表，确认后同时停止更新。** 只关闭「自动更新」会保留规则，确认后停止自动刷新。更改网页或上传文件本身不会部署。
- 等待确认期间拒绝叠加部署，跳过定时刷新。只有确认成功才发布新版本并同步定时器。未确认时使用 `rollback` 或 `restore` 会立即撤销试用。超时保护针对人工 `geoctl apply`，自动更新已批准的策略、恢复历史版本和旧单端口脚本不需要二次确认。

## 3. 自动更新和恢复

- 计划来自 `update.frequency` 和 `update.time`，按服务器本地时间每天或每周一运行。启用后生成 `geo-gate-update.timer`，使用 [Persistent=true](https://man7.org/linux/man-pages/man5/systemd.timer.5.html) 补执行关机期间错过的计划，调用 `geo-gate-update.service`。
- `update` 只读取 `/var/lib/geo-gate` 内上次成功应用的策略副本。下载来源为 GitHub 或 Gitee 的当前 IPv4 明文库，`github-v2` 是固定的 v2.7.0 快照，通常不会变化。SHA-256 一致则跳过重载。校验可发现截断和缺口，不能证明地址归属准确。
- 每次成功变更保存策略、原始库和规则批次。仅保留当前与上一成功版本。开机服务 `geo-gate-restore.service` 使用本地批次离线恢复。重新加载其他防火墙若清空了所有表，可手动执行 `restore`。更新或回滚会重置本表计数器。
- 没有待确认策略时，`rollback` 恢复上一成功版本及其计划。若要长期固定某一地址库，需在策略中关闭更新后重新应用并确认。

```bash
sudo systemctl list-timers geo-gate-update.timer
sudo journalctl -u geo-gate-update.service -n 50
sudo /usr/local/sbin/geoctl status
```

按需选用以下维护命令，不要顺序执行。

| 命令 | 作用 |
|---|---|
| `sudo /usr/local/sbin/geoctl update` | 立即执行一次已启用的更新任务 |
| `sudo /usr/local/sbin/geoctl restore` | 用当前本地快照重新加载规则 |
| `sudo /usr/local/sbin/geoctl rollback` | 优先撤销试用，否则回到上一成功版本及更新计划 |

## 测试

在根目录运行 `python3 -B -m unittest discover -s tests -v`。部署测试用临时目录与模拟系统调用，真实 nft 调用只使用 `-c -f`。安装了 nft 的 Linux 测试环境需具备只读校验所需权限。

另可在支持 `systemd --user` 的 WSL 或 Linux 中以普通用户运行 `python3 -B -I tests/watchdog_wsl.py`。该测试启动临时用户级服务，向测试客户端自身发送 SIGHUP，真实等待 60 秒。网络操作全部替换为临时文件读写，不安装服务、不连接远程主机。
