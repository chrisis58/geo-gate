# GeoGate Linux 服务端

依赖 Python 3.9+ 标准库、Bash、运行中的 systemd（含 systemd-run）和支持命名 interval set 的 nftables。读取 Web 导出的单个 `policy.json`。浏览器不需要联网到服务器。每次部署管理一个完整的 `inet geo_gate_filter` 表，切换 Profile 部署会替换上一份配置。

表名固定，不可通过策略修改。首次创建采用 `create table` 排斥同名表。服务端在本地保存随机归属标识，并在表内创建对应的空标记链。替换或删除时，删除标记链和删除专用表必须在同一个原子事务中成功。若表已被外部工具接管，则停止写入。请勿修改专用表或在里面存放手写规则。标记用于防误操作，拥有防火墙管理权限的用户仍可修改规则。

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

以下步骤仅在目标 Linux 服务器上执行。先确认云控制台可用，保留当前 SSH 会话，填写真实管理员公网 IPv4 并确认能新建连接。单端口脚本和多规则服务端各有独立标记，不能同时管理该表。预览文件只允许新建表，已有部署请使用 `geoctl check` 和 `geoctl apply`。

```bash
sudo bash server/install.sh
sudo /usr/local/sbin/geoctl doctor
sudo /usr/local/sbin/geoctl check --policy ./policy.json
```

安装程序将代码复制到 `/opt/geo-gate`，创建 `/usr/local/sbin/geoctl`，安装 systemd 服务并启用开机恢复，不立即加载规则。请从独立解压目录安装，不要直接在安装目标目录内运行安装程序。

**以下命令会改动目标服务器规则。** 首次在 Web 中将规则设为「仅日志」并重新导出、上传，确认 `check` 通过后执行。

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

超时未确认，即使 SSH 已断开，也会自动恢复上一版已确认的规则。首次部署或从停用状态试用新策略，超时只移除本次创建的专用表。重启时未确认的试用同样撤销。恢复失败会保留回退文件，由 systemd 重试，可从控制台查看 `journalctl -u 'geo-gate-guard-*'`。系统未运行或内核拒绝加载时无法保证按时恢复，仍应保留云控制台。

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

## 4. 只读诊断与离线修复

运行 `sudo geoctl doctor` 查看 Python、nftables、systemd、开机恢复、定时器、本地规则摘要和专用表归属。诊断不启动服务、不加载规则、不访问外部地址库。存在异常时退出码为 1。仅有提示时返回 0。

诊断会列出其他入站链的优先级、默认策略和识别出的 UFW、firewalld 特征，沿 jump 与 goto 检查 TCP/UDP 目标端口。UFW 的部分扩展匹配需通过 `iptables -S` 或 `ip6tables -S` 只读展开。端口重叠只提示核查，地址条件、接口、命名集合和云安全组等仍会影响真实结果。任何一层拒绝都可以阻止访问。

`geo-gate-reconcile.timer` 在安装时启用，每分钟触发一次，与 IP 库更新计划相互独立。未部署、已停用、没有启用规则或有待确认策略时跳过。检查与部署使用同一把文件锁。也可用 `sudo geoctl reconcile` 立即检查。

| 情况 | 处理 |
|---|---|
| 专用表和快照均正常 | 不重载，保留计数器 |
| 专用表丢失 | 从本地最近确认的规则离线恢复，先校验文件 SHA256 与 nft 语法，再以原子事务加载 |
| 表存在但运行中规则的摘要改变 | 报错并保留现场。核查后可用 `sudo geoctl restore` 重载当前已确认规则 |
| 归属冲突、快照丢失或损坏 | 停止自动修复并记录错误，不覆盖同名外部表 |

运行中规则摘要取自 `nft -n -s list table inet geo_gate_filter`，不包含变化中的计数器。摘要用于检测意外修改，不能抵御具有 root 权限的篡改。每次地址库更新也会先检查专用表，库内容相同仍能恢复缺失表。检查是周期性的，删除与恢复之间会有空窗，系统繁忙或检查失败时可能超过一分钟。原有防火墙和云安全组应继续保留基础限制。

```bash
sudo systemctl list-timers geo-gate-reconcile.timer
sudo journalctl -u geo-gate-reconcile.service -n 30
sudo nft -n -s list table inet geo_gate_filter
```

## 5. 启停和卸载

先用 `sudo geoctl status` 查看策略。若有待确认版本，请先确认或执行 `sudo geoctl rollback`。根据目的选择一条命令。

| 命令 | 操作 |
|---|---|
| `sudo geoctl disable` | 立即移除专用表、停止并删除更新定时器。保留版本，重启和更新任务都不会重新启用。 |
| `sudo geoctl enable` | 立即从本机加载最近确认的有效策略并恢复定时器，不下载地址库，无确认窗口。若管理员出口已变更，请先修订白名单，使用 `apply` 试用新策略。 |
| `sudo geoctl uninstall` | 清理本程序、专用表、命令入口与 systemd 单元。在 `/var/lib/geo-gate` 保留策略、IP 库和版本。重装后仍停用，执行 `enable` 可恢复。 |
| `sudo geoctl uninstall --purge` | 卸载并永久删除上述本地数据。如发现未知数据文件会提前中止。 |

停用或卸载后，端口访问范围由系统原有防火墙和云安全组决定，请先确认它们的放行范围。卸载遇到归属不匹配的同名表会提示并保留该表。无需停止系统防火墙，也不要清空全局规则。

## 测试

在根目录运行 `python3 -B -m unittest discover -s tests -v`。部署测试用临时目录与模拟系统调用，真实 nft 调用只使用 `-c -f`。安装了 nft 的 Linux 测试环境需具备只读校验所需权限。

另可在支持 `systemd --user` 的 WSL 或 Linux 中以普通用户运行 `python3 -B -I tests/watchdog_wsl.py`。该测试启动临时用户级服务，向测试客户端自身发送 SIGHUP，真实等待 60 秒。网络操作全部替换为临时文件读写，不安装服务、不连接远程主机。

仅在启用了 systemd 且未安装 GeoGate 的一次性 WSL2 实例中，可运行 `sudo unshare --net /usr/bin/python3 -I -B -u tests/lifecycle_wsl.py --run`。此测试会真实安装和卸载程序、操作 systemd，并在独立网络命名空间加载防火墙规则。逐步核对预置表和默认网络规则，覆盖停用、重装、保留数据、彻底卸载及同名冲突。常规单元测试不会触发此流程。

### UFW 与 firewalld 共存验证

在一次性 WSL2 环境中分别执行下列测试，要求对应工具可用。脚本使用独立网络、挂载命名空间、临时配置和一对虚拟网卡。它会真实创建防火墙规则并发送 IPv4 TCP/UDP 请求，验证双方限制、管理器重载、丢表恢复和停用。两个管理器分开测试。

```bash
sudo unshare --mount --propagation private --net /usr/bin/python3 -I -B -u tests/coexist_wsl.py ufw
sudo unshare --mount --propagation private --net /usr/bin/python3 -I -B -u tests/coexist_wsl.py firewalld
```

本次验证使用 Ubuntu 22.04、UFW 0.36.1（iptables-nft）和 firewalld 1.1.1（nftables）。firewalld 也支持用 `--packages /绝对路径` 指定已解包的 Ubuntu 测试依赖目录。WSL 5.15.167.4 缺少 nftables IPv6 FIB 支持，测试在 firewalld 的临时配置中使用 `IPv6_rpfilter=no`，使用独立 D-Bus。此设置仅用于隔离测试，不改动系统防火墙配置。
