# 半小时代理巡检

Mac 和 lab-root 各自检查正在使用的代理。Mac 在用户会话中汇总结果，将确认的故障交给本机邮件队列，Linux 在 Mac 睡眠、退出登录或失联期间继续采样。首次部署于 2026-11-18，邮件改造于 2026-11-20。分日期证据见[验收记录](proxy-patrol-acceptance.md)。

| 主机 | 正式运行入口 | 调度 |
|---|---|---|
| lab-root | 普通用户的 `rpn-patrol.service`，由 `rpn-patrol.timer` 启动 | 每小时 15、45 分，精度窗口 1 秒。用户管理器已启用 linger，重启后可随系统启动；错过的日历触发在管理器恢复时补一次。 |
| Mac | Aqua 会话的 `org.resilient-personal-network.patrol` LaunchAgent | 每小时 17、47 分，用户登录加载时也会运行。睡眠跨过调度点时，唤醒后合并补跑。 |

两个调度器都调用 `/usr/bin/python3 -I -B ~/.local/lib/rpn-patrol/patrol.py run` 的展开路径。每个生产状态目录有非阻塞进程锁，整次任务限时 90 秒。成功请求不写追加日志。周期与睡眠行为见 [Apple launchd 文档](https://developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPSystemStartup/Chapters/ScheduledJobs.html) 和 [systemd.timer 文档](https://www.freedesktop.org/software/systemd/man/latest/systemd.timer.html)。

## 探测和告警

- **Mac** 确认 Shadowrocket 已连接，读取 `scutil --proxy` 当前采用的回环 HTTPS 代理，经该监听器发出请求并核对出口。默认参考[管理 VPS 登记](vps_registry.md)。当代理和管理 SSH 分别使用两台实例时，用下方安装命令登记 Mac 已实测的代理出口，巡检按该实例的公网 IPv4 摘要判断。
- **Linux** 核对当前 `linux-agent-network.service`、观察站 IPv4 的用户路由和内核 TUN 设备类型，排除 Tailscale 设备。把本次解析并核过路由的目标地址固定给 curl，保留 TLS 主机名校验，再比对出口。安装器从 Mac 的已检查登记派生 `linux-egress.json`，只传期望 IPv4 出口的摘要。现用 Linux 节点登记由原代理服务读取；巡检普通用户无须读取受保护的节点文件或 keyring。更换节点并完成设备采用后，重新执行 Linux 安装命令刷新摘要。本版支持出口等于登记 IPv4 的拓扑。
- **健康时**只向 `api.ipify.org` 发一次无登录 HTTPS 请求。超时 5 秒，响应体上限 64 字节。环境代理、curl 配置文件和重定向都不能引入替代路径；状态只记匹配结果。第一次异常等待 30 秒，改用独立的 `checkip.amazonaws.com` 重走判定。复测通过记为抖动，两次可归类的失败才生成故障事件。未证实代理路径或观察站返回无效数据记为未知。通知中的类别描述当时看到的代理、HTTPS 或出口问题。
- **跨端汇总**在启用日常角色的 Mac 上使用 `lab-linux-tailscale`（迁移前为 `lab-linux`）和原有固定主机公钥，通过 Tailscale 自身的 `nc` 访问已核对的 lab-root。默认优先这条独立路径；若拉取失败且仍有时间，再通过既有 doctor 验证的备用 SSH 读取同一份脱敏快照。备用入口依赖当前 VPS，两条路径都失联时无法远程采样。Mac 在 `aggregate.management` 中记录 `tailscale`、`verified_backup` 或 `unavailable`。Linux 样本缺失或超过 35 分钟、两端样本相差超过 5 分钟时，当前双端结论记为未知。两条管理路径共用最多 36 秒，受整轮剩余时间限制。Mac 本地确认的待发告警先提交，然后再等远端读取。两分钟前后的日历错峰通常让 Mac 拿到当轮结果。历史故障带原来的来源和时间，Mac 恢复后补报仍在保留范围内的未通知事件。
- **延迟**取决于故障开始到下一次半小时采样的距离。两端在线、按时触发、管理通道可达时，Linux 在 15/45 分开始采样，Mac 在 17/47 分开始采样并拉取，Linux 确认到 Mac 邮件入队通常约 1–3 分钟。维护任务在每小时 20/50 分处理队列，正常调度时在当轮稍后尝试发信。邮件服务器及收件箱可能有额外延迟。错过一次成功拉取会再等约 30 分钟；Mac 离线或管理连接持续不可用时没有固定上限。首次部署的隔离测试记录了当时的横幅延迟，邮件收件须单独验收。
- **留存与去重**使用 `~/.local/state/rpn-patrol/production/state.json` 和同目录锁。目录 0700、快照 0600，原子覆盖，最多 64 条事件，单快照不超过 256 KiB。读取 `current` 的时间和 `aggregate` 的本轮结论；`notified` 与 `issued_at` 记录事件已被当时采用的通知渠道受理。邮件启用后的受理表示本地邮件队列已持久接收，邮件发送由 Mac 例行维护另行处理。相同持续故障只报一次，恢复后再坏会产生新事件。Mac 保存已读取的 Linux 事件序号。离线期间超过上限的旧事件会被淘汰。巡检和邮件队列使用同一个稳定事件标识；提交失败会保留待投事件。

## 部署、暂停与移除

以下 Bash 命令在 Mac 的项目根目录用当前桌面用户执行。安装器校验前像、备份后写入本项目运行副本与调度文件，核对哈希后加载；拒绝覆盖同名外来文件或已有未知改动。Linux 安装先检查普通用户和 linger。部署模板在 [templates/patrol](../templates/patrol/)，运行代码在 [scripts/patrol.py](../scripts/patrol.py)。

```bash
/usr/bin/python3 -I -B scripts/install_patrol.py install linux
/usr/bin/python3 -I -B scripts/install_patrol.py install mac
```

Mac 单独换代理时，先确认 Shadowrocket 的节点、活动规则和浏览器实测出口都匹配目标实例。将 `RPN_APPROVED_CANDIDATE` 设为这次已经核准的私有双栈登记文件路径，再执行以下命令。安装器从登记生成出口摘要。日常重复安装会保留该选择，下次切换代理时用新一代登记更新。

```bash
/usr/bin/python3 -I -B scripts/install_patrol.py install mac --mac-proxy-candidate "${RPN_APPROVED_CANDIDATE:?请指定本次已核准的登记文件}"
```

若维护时独立管理 SSH 间歇超时，在本机已有通过 doctor 校验的备用入口时可显式选择下行命令。这个参数只选择该次维护的通道，日常拉取始终先用独立路径。

```bash
/usr/bin/python3 -I -B scripts/install_patrol.py install linux --deployment-transport verified-backup
```

暂停一端使用 `pause mac` 或 `pause linux`；重复 `install` 可恢复。本次安装的单元、LaunchAgent 和程序副本可用 `remove` 精确移除。生产状态、测试快照及维护备份保留原位。

```bash
/usr/bin/python3 -I -B scripts/install_patrol.py pause mac
/usr/bin/python3 -I -B scripts/install_patrol.py pause linux
# 确定要卸载时按需执行
/usr/bin/python3 -I -B scripts/install_patrol.py remove mac
/usr/bin/python3 -I -B scripts/install_patrol.py remove linux
```

两端分别在 `~/.local/state/rpn-patrol-install/previous.json` 保存一份操作前像。可用 `restore mac` 或 `restore linux` 恢复最近一次备份。若只需从当前会话卸载调度且保留程序，用 `pause`。查看 Mac 采用状态和脱敏结果：

```bash
launchctl print "gui/$(id -u)/org.resilient-personal-network.patrol"
/usr/bin/python3 -I -B "$HOME/.local/lib/rpn-patrol/patrol.py" export
```

在 lab-root 的普通用户终端查看计时器和正式服务：

```bash
systemctl --user list-timers rpn-patrol.timer
systemctl --user show rpn-patrol.service -p Result -p ExecMainStartTimestamp -p ExecMainStatus
/usr/bin/python3 -I -B "$HOME/.local/lib/rpn-patrol/patrol.py" export
```

## 复验

在对应主机用已安装入口执行 `run --test-id ID --scenario transient` 或 `failure`。每次演练选新 ID（1–32 个英文字母、数字、下划线或连字符）。模拟器只替换一次探测的结果，保留 30 秒复测、状态、事件、真实 SSH 拉取和 Mac 通知代码。每个 ID 的快照位于 `~/.local/state/rpn-patrol/tests/ID/`，正式入口不读取该目录。

做 Linux 单端故障测试时，在 Linux 用同一个 ID 跑 `failure`，在 Mac 跑 `healthy`。在 Mac 运行 `collect --test-id ID` 重复拉取，再用 `receipts --test-id ID` 检查本机入队和发送记录。发信还需等 Mac 维护任务处理邮件队列。收件验收以所选邮箱里匹配测试事件的邮件为准。持续健康、抖动、单纯失联和恢复均不会触发故障邮件。
