# 家庭代理自动维护任务

Mac 用户登录后，独立 LaunchAgent 每小时 20、50 分运行。原 Mac 和 Linux 巡检继续独立每半小时采样，家庭 Linux 会在 Mac 离线期间保存最近的生产样本。Mac 醒来后只根据新鲜证据决定是否允许创建。在一笔已受理订单的最初半小时，私有队列允许部署阶段以至少一分钟的间隔继续推进；等待授权、状态不明、超过这段时间或完成后，恢复日历周期。

## 什么会启动一次轮换

1. 维护器先用已登记的 Vultr 账户核对创建锁。保留上台实例期间只做只读对账。只有云端核实机主已经删除准确的前代实例，才能为后续新故障重武装。不明确的创建响应只对账，同一事故的首次时间始终取自 Linux 正式巡检的未关闭事件。
2. 通过固定主机公钥的独立 Tailscale SSH 拉取 lab-root 的生产快照。非测试快照必须新鲜（最近 15 分钟），有效事件仍开启，且实际 HTTPS 首次及复测均失败。家庭代理服务已在运行时，观察站域名解析失败按代理路径失败处理，不再记为未知。公司 Mac 样本、Mac 关闭 VPN 后的直连成功、Linux 失联、出口不匹配、停止的服务、过期或隔离测试事件都不足以申请实例。
3. Linux 再检查已登记家中 Wi-Fi、正在使用的服务及代次、直连对照、代理出口、OpenAI、现用代的两个实际业务入口。两轮间隔至少 30 秒，由 Mac 验证挑战值、代次、时间及逐项结果。家庭普通网络故障、任一备用地址族仍有可能通行、单站故障及证据不足均留在现状。
4. 采购前检查这一代的可信部署材料、签名能力、Linux 受限激活 helper 和独立管理通道。再次确认 Linux Codex 的退出条件。当已核实桌面还在运行且无系统支持的正常退出接口时，记录等待状态；后台维护不代发历史事故曾获准的终止信号。
5. 合格的故障证据交给云端单订单门禁，只有它可以提交一台实例。新机创建后预留 5 分钟启动时间，这段时间内 SSH 未就绪记为等待，不记为部署失败。部署器每次推进一个固定阶段，恢复运行时绑定同一订单代次。新一代家庭发送端和 VPS 心跳接收端均验收后，Mac 以该代摘要和实际完成时间将更新事件写入私有邮件队列，经当前登记的 VPS 邮件中心交付。旧机锁开启或本轮云端失联时也会尝试移交待发邮件。旧机心跳检查器的后续退役可独立续跑。手机等客户端的导出状态与实机验收分别记录。旧实例由机主删除。

## 本机管理

在该项目根目录的 Mac 用户终端执行：

```bash
/usr/bin/python3 -I -B scripts/rotation_maintenance.py install
/usr/bin/python3 -I -B scripts/rotation_maintenance.py status
launchctl print "gui/$(id -u)/org.resilient-personal-network.rotation"
```

安装器把固定的程序、所需的占位模板和受信 SSH 生成器复制到当前用户私有发布目录。重新安装才会采用新源码。手动运行一次与调度相同的正式入口会执行门禁，也可能在完整条件成立时产生一笔真实订单：

```bash
/usr/bin/python3 -I -B scripts/rotation_maintenance.py run
```

仅核对云门禁用 `/usr/bin/python3 -I -B scripts/vultr_candidate.py maintenance-inspect`。首代机主绑定用相邻计划中的 `maintenance-enroll` 流程。状态文件在 Mac 项目 Application Support 下的 `rotation-maintenance/maintenance-state.json`，文件权限为 0600，仅保留当前状态、代次摘要和本地排队回执，实际投递以邮件中心记录及收件箱为准。若退出所需权限、系统认证或互联网可用性有变化，维护任务保留状态，后续按日历重新检查。Mac 用户会话和独立管理通道必须恢复后才能做跨主机处置。

```bash
/usr/bin/python3 -I -B scripts/rotation_maintenance.py pause
/usr/bin/python3 -I -B scripts/rotation_maintenance.py remove
```

`pause` 暂停这项维护，`install` 可恢复；`remove` 只卸载该 LaunchAgent，保留旧机锁、部署回执、已验证发布和两端既有巡检。维护正在处理一笔事务时暂停或更换发布会拒绝中断它。隔离验证使用 `tests/test_rotation_maintenance.py` 和 `tests/test_vultr_maintenance.py` 的假云，不会创建真实实例。

## 正式调度验收

2026-11-20（北京时间），邮件版 LaunchAgent 装载后于 14:46:51 写入正式状态。随后无人手动触发，14:50:09 的日历运行再次记录 `previous_instance_present`，此时 launchd 显示共运行两次、上次退出码为 0。已注册每小时 20、50 分，状态权限 0600。保留旧机的真实门禁在此次运行中生效。模拟事故、单笔购买、续跑和邮件去重在隔离测试中验收。

14:55:48，包含 IPv4-only 家庭发送端、支持断电重试的家庭探针安装器、VPS 心跳接收端和邮件中心的最终发布装载后再次运行，得到相同门禁。73 份正式源码、依赖和模板的摘要与安装时源码一致，云端订单的本地回执在本次运行前后逐字节相同。直接从该私有发布运行心跳核对取得 `received`，查询当前 VPS 邮件服务取得 `smtp_ready=false`。邮箱按机主选择留待配置。
