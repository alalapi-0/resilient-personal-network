# 2026-11-15 两机连接诊断证据

> 归属纠正：本文仅保留首次只读采样。总任务/计划/Prompt和唯一当前进度已归RPR的MLPA-20261025；RPN只负责实际VPN/VPS基础网络变化。下列“本轮变更”描述首次采样时刻，后续职责改版见本仓库README，不作为第二活状态。

本文件记录本次观察，不替代 README 唯一当前状态。所有时间为北京时间；没有直接读取 Linux 现场的结论均明确标记。未保存原始会话日志、认证材料或真实 VPS 地址。

## 实测与证据边界

| 编号 | 本次事实 | 证据来源/边界 |
|---|---|---|
| E01 | lab-root 08:40:58心跳超时，关闭码4000；后有ERR_TUNNEL_CONNECTION_FAILED；11:14仍offline | Mac `~/Library/Logs/com.openai.codex/2026/11/15/` 两份相关桌面日志，文件主标识分别7da952fe、2bdef5cf。只能证明通道异常 |
| E02 | lab-linux SSH app-server 10:59报告0.169.0并初始化；11:05记录connected | 同日2bdef5cf日志。11:00—11:02 thread/list超时；currentConversationExistsOnTargetHost=false、resumedCurrentConversation=false。不是任务恢复成功 |
| E03 | Linux桌面是否崩溃、版本、PID、coredump未知 | 本轮未取得允许且可用的Linux命令入口，没有执行升级或重启 |
| E04 | Cursor最近10次authority仍是lab-linux | `~/Library/Application Support/Cursor/logs/20261110T150345/` 下remote-ssh日志截至11月13日；对应SSH优化仅在lab-linux-cursor |
| E05 | backup临时agent socket不存在 | SSH配置及现有doctor脚本只读核对；有Keychain fallback，单项不足定根因 |
| E06 | Mac visitor未运行，last exit code65 | `launchctl print system/local.lan-file-share.remote-review-v1.visitor`；KeepAlive=false；不把输出嵌套domain的active误读为服务运行 |
| E07 | 角色截止2026-10-29 03:16:42；relay CA截止2026-11-15 08:46:19 | `/Library/Application Support/LANFileShare/remote-review-v1/profile.json`公开到期字段与`openssl x509 -noout -enddate`。CA与lab-root属于不同通道 |
| E08 | 本地bridge运行、后续visitor/文件桥无监听 | launchctl与lsof只读观察；本地桥运行不等于业务通道完整 |
| E09 | 命令网络与agent socket受限 | Operation not permitted；不当作远端离线结论，不经GUI终端或其他代理绕过 |
| E10 | Codex原生任务API不可用 | list_projects/list_threads均-32000 Codex app tool request failed；包括对已观察SSH host的有界读取尝试 |
| E11 | 应用GUI控制被禁止 | CUA返回not allowed for safety reasons；停止该路径，未修改应用安全设置 |

## 项目与PCH同步核对

- 网络项目GitHub main与Mac HEAD相同：`21791287830580c5d9f7f47fff65db46bb824e70`。GitHub compare identical/0 ahead/0 behind；Linux工作树未核验。
- PCH远端已核实为`931a2c0b7f5b904ccf28882164ed67956700fd07`；Mac HEAD`cd13e29b9dfbbdb04bd537c12fa60b8db134d063`落后46提交。普通git fetch失败于域名解析，未修改本地分支或合并工作树。
- 从远端读取了最新PCH AGENTS、契约1.0.1-20261114和registry；契约文件blob`c76aea72d9ca9e11d042999db44cc186c416afe7`；registry blob`9bc448ac571e035b277dde94c68198d9d04d3f41`。
- 最新registry的网络项目正式根是`/home/alalapi/Projects/resilient-personal-network`、稳定ID`resilient-personal-network`、唯一源README；Mac旧登记仍有过时外盘路径，不能据旧记录另注册项目或覆盖新登记。
- PCH lifecycle begin/finish尚未运行；没有复制数据库、旧STATE或安装全局规则。读取最新契约不等于PCH整个本地仓库已经同步，也不等于所有宿主已加载。

## 本轮实际变更

- 仅在网络项目Mac工作副本新增PLAN.md、GOAL_PROMPT.md、FINDINGS.md，并在README和round_notes追加本次入口/状态说明。
- 原有未提交脚本、模板、AGENTS.override及新节点成果保留；本次没有改SSH、代理、系统服务、凭据、Linux软件或任务。
- 没有Git提交/推送，没有将Mac文档合并到Linux正式根，没有PCH状态刷新回执；原生Goal未获激活证据。

## 尚需的执行能力

本轮文档验证：`git diff --check`通过；3份新增文档的本地链接有效；README与round_notes移除本次新增段后逐字等于修改前；原有11个脏文件的既有内容保持，除README的本次插入外其他10个文件字节未变。PCH工作树状态保持不变。本轮是文档与诊断记录变更，没有运行网络修复或宣称线上测试通过。

可向现有Linux管理入口建立网络连接并执行必要命令；可用的原生Codex任务/Goal控制入口；系统需要时由正规流程取得对应管理员权限。用户要求授权延续至任务完成，不新增人为固定截止，但当前系统禁止本会话发起sandbox提权，不能通过聊天承诺更改该限制。

恢复能力后从S0/S1继续，先检查Linux进程与网络，不重复全盘扫描或把本次工具拒绝归因硬件损坏。
