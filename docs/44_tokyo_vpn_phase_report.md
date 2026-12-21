# 东京手动节点 · VPN 阶段报告

2026-12-21。本报告记录本阶段已验收的 VPN / 管理链路，以及交给后续 Agent 的文件中继遗留问题。真实地址、UUID、密钥和完整链接不写入本文。

对照计划见 [东京手动新机接入计划](42_tokyo_manual_node_plan.md)。所有者已确认：VPN 链路本身恢复后，本阶段即可交付；LAN File Share 文件中继改由其他 Agent 继续。

## 本阶段结论

东京手动 VPS 已是当前 VPN 节点。Mac Shadowrocket、家庭 Linux 生产代理、日常管理 SSH 和 Tailscale 备用入口在 2026-12-21 19:48–19:53（北京时间）复核通过。大阪旧机仍留在账号内，本阶段没有删除。

文件中继不是本阶段交付条件。其中有一项需要后续 Agent 单独修的登记缺陷：Linux 文件 proxy 的公开绑定仍停在 2026-10-22 写下、2026-10-28 到期的旧代际。该日期早于后来仍在使用的旧节点周期，不能当成“当前文件凭据在 10 月 28 日失效”的结论。

## VPN 与管理链路验收

复核时不记录真实出口地址，只记录是否匹配当前登记。

| 验收项 | 结果 | 证据边界 |
| --- | --- | --- |
| 东京节点服务 | 通过 | `rpn-xray.service` 与 `ssh.service` 为 `active`；22 与 443 在听 |
| Mac 出口 | 通过 | Shadowrocket 运行，默认路由走 TUN；`api.ipify.org` 与 `ifconfig.me` 的 IPv4 出口均匹配当前登记。Google `generate_204` 返回 204，OpenAI API 未登录返回 401 |
| 家庭 Linux 出口 | 通过 | `linux-agent-network.service` 为 `active`；出口匹配当前登记 |
| 日常管理 SSH | 通过 | `ssh lab-linux`、`rpn-vps` 可新建登录 |
| Tailscale 备用入口 | 通过 | `ssh lab-linux-backup`、`ssh lab-linux-tailscale` 可新建登录 |
| 中央登记 | 通过 | Mac `current-vps.json` 已指向当前东京节点 |

本阶段没有改自动购买、大阪地区锁定或 cloud-init。大阪旧机未删。

## 文件中继：本阶段做到哪一步

下列事实只作交接，不作为本阶段 VPN 验收。

- 东京 LFS 文件中继已能在 19418 提供 TLS，证书匹配本轮候选 pin。
- Mac visitor 公开文件与 Keychain 绑定已改到当前登记节点；visitor 已在本机 19417 监听，并连上当前登记的 19418。
- Linux 文件 peer 仍指向旧中继证书。`lan-file-share-rr-v1-proxy.service` 在 2026-12-20 启动失败。
- 文件中继后续维修、Linux peer 切换和端到端互传，由其他 Agent 继续。本仓库不把中继逻辑搬进来。

## 交给后续 Agent 的缺陷：Linux 文件 proxy 公开绑定期过时

### 现象

2026-12-21 读取家庭 Linux 上的公开绑定 `/var/lib/lan-file-share-remote-review-v1/bindings/proxy.json`：

- 文件 mtime 为 2026-10-22 03:17:56 UTC，之后没有再写过。
- `status` 仍为 `active`。
- `valid_from_unix` 对应 2026-10-22 03:17:54 UTC。
- `expires_at_unix` 对应 2026-10-28 19:16:42 UTC。
- `last_generation` 与 `valid_from_unix` 相同。
- 证书 pin 仍是旧 LFS 中继 pin，不是本轮东京候选 pin。
- 同目录 `renewals/` 为空，没有看到后续续期回执。

同一台机器上，`lan-file-share-rr-v1-proxy.service` 最近一次失败记录在 2026-12-20 11:51:35 JST。journal 写明：

- `Outside of credential validity time window.`
- `Failed to set up credentials: Stale file handle`
- 退出码 `243/CREDENTIALS`

### 为什么这不能当成当前凭据结论

所有者指出两点，复核后成立：

1. 前两天文件功能仍可用，说明“当前生产凭据已在 10 月 28 日过期”不能解释实际使用。
2. 2026-10-28 早于后来仍在服役的旧节点周期。LFS 交接快照里还写过更早的代际 `1792386191` / 期限 `1792907222`，分别对应 2026-10-19 和 2026-10-25 UTC。Linux 上这份 10 月 22 日绑定比那份快照新，但同样停在 10 月，没有跟上后来的续期或换机。

因此，10 月 28 日只证明**这份公开绑定和它指向的密文窗口已经过时**。它不证明用户侧文件通道在该日之后一直不可用，也不证明当前东京 VPN 凭据过期。东京本轮新登记的 LFS relay 窗口是 2026-12-21 10:23:14 UTC 至 2026-12-28 10:22:44 UTC，与这份 Linux proxy 旧绑定不是同一代。

先前把该日期说成“Linux 文件凭据已于 10 月 28 日过期”，范围说大了。正确说法是：Linux RR proxy 的公开登记没有刷新，systemd 仍按这份过期窗口拒绝加载该 unit。

### 后续 Agent 应查的问题

1. 找出所有者前两天实际走通的文件路径：本机应用、Mac visitor、review-router、直连，还是另一份未写回 `proxy.json` 的凭据。
2. 核对该路径当前使用的代际、证书 pin 和到期时间，不要只信这份 10 月 22 日的 `proxy.json`。
3. 查清为什么续期或换机后，`bindings/proxy.json` 与 `credentials/proxy.cred` 没有更新；`status=active` 与过期窗口并存，本身就是登记 bug。
4. 修复后，用新的公开绑定、proxy unit 实际启动、以及一次真实文件读写分别验收。不要把 VPN 出口匹配当成文件中继已恢复。
5. 继续遵守：不把真实地址、token、STCP secret 或私钥写入 Git、报告或普通日志。

## 本阶段未纳入交付的事项

- 不删除大阪旧机。
- 不修改自动购买流程。
- 不把文件中继端到端互传标为完成。
- 不在本报告中写入任何真实节点参数。
