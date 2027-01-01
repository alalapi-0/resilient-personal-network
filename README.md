# resilient-personal-network

[本次同步与 Linux Codex 恢复计划](docs/53_github_linux_game_recovery.md)列出了主分支核对、原任务续接和一小时观察的验收条件。

若日常 SSH 正在传输且新连接收不到服务端标识，见[临时恢复 Mac 上的 Codex SSH 连接](docs/53_github_linux_game_recovery.md#临时恢复-mac-上的-codex-ssh-连接)。操作前须已确认备用通道能以原身份登录同一台主机。普通终端和编辑器继续用原入口。

[查看 2027 年 1 月 1 日的网络调查报告](docs/52_network_investigation_report.md)，了解手机新配置的实机结果、家庭代理、反向 SSH 和当前未验收项。

三端配置目标已按机主最终范围完成，见[收尾记录](docs/49_three_device_repair_report.md#第二十一轮)和[VPS 配置评估](docs/52_network_investigation_report.md#vps-配置评估)。[修订计划](docs/50_network_repair_plan.md)、[目标模式执行 Prompt](docs/51_network_repair_goal.md)、[前版计划](docs/47_three_device_repair_plan.md)和[前版 Prompt](docs/48_three_device_repair_goal.md)保留供追溯。

Mac 当前使用公司网络，不开 VPN 也能访问外网。此任务排除 Mac 连通性作为参照。家庭与 VPS 对照脚本仅采集远端结果，Mac 负责管理、接收回执和本机配置核对。日常 SSH 验收与代理业务分开。

2027-01-01 的 [iPhone sing-box 与家庭 Linux 模型连接稳定性计划](docs/45_singbox_linux_stability_plan.md)和[目标模式执行指令](docs/46_singbox_linux_stability_goal.md)记录了手机切网实测、家庭端取证、Linux Codex 启动限制与 VPS 换机判断条件。

在 Mac 用 `python3 -B scripts/maintain_linux_boot.py --inspect` 可只读核实[同代开机程序和巡检接续](docs/linux_boot_profiles.md)。升级和回退由主项目的本人终端入口协调。系统文件在位、服务加载和实际开机联网分别验收。

Linux 登录前联网的[隔离验证](docs/linux_boot_profiles.md)可通过已登记的备用 SSH 一次执行。它用虚构配置验证读取，并在内存中演练原巡检登记的升级和回退。保留当前服务、桌面密钥环和换机登记。候选维护函数可在原换机锁内保存原程序、准备配置、交换版本和独立核对读取结果。核对失败时，只有原事务、两份程序和运行实例均可确认才回退。经授权的同代巡检更新可沿用原登记，无须重新导出节点。首次准备、分族诊断和后续换机仍需已解锁的原会话。

SSH 备份维护候选的参数、安全边界与验收状态见[说明](docs/mac-linux-repair-20261115/SSH_BACKUP.md)。

已有双栈反向 SSH 的程序维护由 Mac 从本仓库执行。日常连接走 `ssh lab-linux`，独立管理用 `ssh lab-linux-backup`。下列命令不新建 VPS，不更换身份或全局代理。源码和实际采用分开验收。

- VPS 在新连接上对隧道专用账号执行 30 秒保活、连续无应答上限 3。双栈维护候选只在已移交套接字、连接达到时长门槛、SSH 以 255 报超时或断线且原分类已经准许重启时，额外等待一次 120 秒。明确远端关闭不加等待。原用户服务负责实际重启，原次数上限和所有拒绝规则保留。看到 `LAB_SSH_BACKUP_RELEASE_WAIT_V1` 时不要手工抢启。实际可用性用新 SSH 登录核对。
- 隔离验证在 Linux 本仓目录运行 `RPN_TEST_SSH_RELEASE=1 python3 -B -m unittest discover -s tests -p test_backup_release_window_linux.py`。同层需有配套的 remote-project-review 源码和测试。临时用户服务使用管道和测试密钥，等待与重启约 140 秒，无实际网络监听，不纳入默认回归。
- 需要验证同端口恢复时，单独运行 `RPN_TEST_SSH_REBIND=1 python3 -B -m unittest discover -s tests -p test_backup_release_window_linux.py`。同层需有 remote-project-review 的 `tests/test_ssh_reverse_port_linux.py` 及其依赖，Linux 有 OpenSSH、OpenBSD nc 和用户服务管理器。使用一次性身份，临时监听仅限 IPv4 回环的一个动态端口，转到私有测试套接字。测试向候选程序提供已认证的测试客户端和模拟的套接字交接标记。真实超时后程序等待 120 秒，临时服务按退出 75 自动重启一次，再次认证并在同端口双向交换随机数据。约 3 分钟，默认跳过。该项不覆盖实际网络、凭据交接或生产服务采用。
- `python3 -B scripts/manage_backup_family.py inspect-runtime` 只核对中央登记、现役 Linux 程序及物理连接、当时是否空闲和 Mac 自动换机包是否兼容。保留已确认的旧版时返回 `predecessor_verified`。不创建 Linux 候选、不切换服务。请使用独立管理链路，主路自查会占用一条连接。
- `python3 -B scripts/manage_backup_family.py stage-tunnel` 仅在获准准备同代升级时使用。经已采用的 VPS 双跳专用配置核对原程序和候选。该配置在程序内部以 `-F` 指定，独立管理别名仍按 Mac 日常配置解析。已有 Linux 同代申请只查原件。缺少时最多提交一次准备，失去回执只查同代结果。返回 `prepared` 表示候选已核、原版继续服务。未能确认时保留现场。不会修改服务配置、启动切换、预定重启或自动接管。正式切换另需相应授权并由程序核对空闲。
- 同一准备命令在核实上一版后预先组好 Mac 换机包。它用原安装锁，保留原包中其余文件，只合入七项隧道程序。`mac_maintenance=staged` 表示新目录已核，现役任务不变。`current` 表示生成的内容与安装回执一致。准备不会加载新任务或触发换机。安装锁忙、原登记变化、包被改动等情况报 `FAMILY_MAC_STAGE_UNCONFIRMED`，不再申请新的 Linux 准备。正式切换时安装器仍从当时的受管来源计算摘要，仅在完全相符时复用候选目录。回归用 `PYTHONPATH=scripts:tests python3 -B -m unittest test_rotation_maintenance test_backup_family_program test_rotate_backup_ssh`。
- 准备后可用 `python3 -B scripts/manage_backup_family.py inspect-window`。它用独立管理会话和一次日常登录核对同一主机、用户、系统卷。临时进程只接收现役核对和原申请查询。两段耗时以毫秒计，不含首次登录和传送。空闲读数只代表取样时刻。会话结束即退出，不创建长期服务。
- 同代申请已为 `prepared` 且仍运行受支持的上一版时，可用 `python3 -B scripts/manage_backup_family.py inspect-window --wait-idle 120` 只读等一次。参数为 1 至 300 秒，仅计算等待关闭事件的时间。Linux 只等原 SSH 子进程已有的 1 至 8 条本机转发连接关闭，收到全部事件再核空闲。原本空闲时返回 `idle_event=idle`，确认释放后返回 `released`。漏报或超时返回 `FAMILY_IDLE_EVENT_TIMEOUT`，无法核实返回 `FAMILY_IDLE_UNCONFIRMED`。均不切换，不后台重试。等待时不占换机锁，事后锁忙则返回 `FAMILY_ROTATION_BUSY`。
- 仅在已获准短暂中断且满足上述前提时，可给下述 `upgrade-tunnel` 加同一选项。不可与 `--receipt` 或 `--via-current-backup` 同用。不要将此命令设成定时任务。
- 升级使用本版两端程序和对应的准备申请。以开始等候时或首次核验时的 Linux 服务实例、主进程和 SSH 子进程为准。派发前核登记和空闲，延迟执行的 Linux 程序在临时文件同步后、替换配置前再核同一实例和空闲。期间换过进程或有人接入时停止。检查和重启之间仍有短暂间隔。不同版本的准备申请分别保留，旧程序不具备这项保护。
- 切换前原服务恰好以 78 退出时，只有实例、配置、原申请和回执均吻合才恢复原部署记录，交回原巡检判定。此处不启动、不增加重试次数，也不证明隧道可用。先写回原确认记录，再撤销定时保护。若写回后中断，同一保护任务只能核对原件并完成清理。无法核实则保留现场。
- 在 Linux 本仓用普通用户执行 `RPN_TEST_IDLE_EVENT=1 PYTHONPATH=scripts:tests python3 -B -m unittest test_rotate_backup_ssh.LoopbackEvents` 可单测回环关闭事件和管理会话中断。只用临时套接字，不连接生产服务。
- `python3 -B scripts/manage_backup_family.py upgrade-tunnel` 是需要明确授权的维护入口。只用于同一登记下的受支持升级。它先核主备同机和空闲，按需仅替换已安装 Mac 换机任务内的隧道相关程序，再复用受保护的 Linux 双栈准备和切换。准备阶段保留当前恢复回执。正式切换会短暂重启反向 SSH，发现有连接时停止。切换前未写入新配置则恢复原确认状态，切换后失败按现有定时保护回到已核的 IPv4 入口。不在普通状态检查或巡检中调用该升级命令。
- 保留原 Mac 审批清单及 Linux IPv4 文件。双栈程序独立携带已核的 Linux SSH 实现，现役 Mac 换机包须能识别。更新后交叉核对受管进程、物理套接字、原主机和日常新登录。若回执不明，先用 `inspect-runtime` 和原事务状态查证，不重复执行切换。

同代切换在发送请求前传送一次程序，核对摘要后仅在本次 SSH 会话内复用。每次控制前重新核对登记、管理入口和程序。请求与回复按顺序编号，确认还需相同申请号和实际 IPv6 回执。失去应答后废弃该通道，只准独立读回一次事务状态。新切换从首次派发开始合计时间，按系统时间和单调计时中较大的耗时检查下一步预算。Linux 的 300 秒保护期至少留出 15 秒余量。接续旧事务不重置其 Linux 截止时间。确认结果未知时禁止重发或主动回滚。

原生remote-rule cache的非Root公开producer／禁网consumer夹具见[接口](docs/linux_rule_cache_fixture.md)；不接受真实profile或live DB，不是生产采用或网络恢复证明。

> **说明**：这不是 Web/App 前端项目，没有 `npm run dev` 或本地开发服务器。所有操作通过 Bash 脚本在终端执行；真实配置与密钥保存在本地 `configs/`（已被 `.gitignore` 忽略），不会提交到 Git。

新节点如果要求凭据不落普通明文文件，请使用 [加密凭据部署流程](docs/31_secure_new_node.md)。该入口复用现有模板，把服务端凭据交给 systemd、Mac 待导入配置交给 Keychain；旧的文件生成、拉取和备份入口不能满足这个存储要求。生成或保存配置不代表客户端已经导入、连接或切换。

## 项目名称
**resilient-personal-network**（个人网络通道韧性管理仓库）

## 项目定位
这是一个长期维护型工程仓库，用于管理个人多节点网络通道的**文档、配置模板、脚本与运维流程**。
本项目强调“工程化管理”，而不是“一次性脚本执行后就不再维护”。

## 当前阶段

12 月 21 日，所有者指定的东京手动 VPS 已部署为当前节点。Mac 的 Shadowrocket 与家庭 Linux 生产代理出口已核对匹配该节点；日常 `ssh lab-linux`、`rpn-vps` 和 Tailscale 备用入口可用。RPR 设备通道登记已改绑东京。所有者确认 VPN 链路恢复后本阶段即可交付；LFS 文件中继改由其他 Agent 继续。Linux 文件 proxy 公开绑定仍停在 2026-10-22 写下、2026-10-28 到期的旧代际，这是过时登记，不能当成当前文件凭据结论。阶段证据见 [东京 VPN 阶段报告](docs/44_tokyo_vpn_phase_report.md)。真实地址和凭据只留在受保护位置。此前大阪节点的验收记录保留在下文。

11 月 20 日，Mac 的 Shadowrocket 通过 IPv4、家庭 Linux 通过 IPv6 使用新的大阪 VPS。日常 `ssh lab-linux` 及家庭反向隧道也已迁到新机，独立 Tailscale 管理和原 `lab-root` RemoteControl 已验收。旧 VPS 保留在账号内，当前阻止下一笔自动创建。[家庭代理验收](docs/39_home_proxy_and_vultr_candidate.md#家庭-linux-正式采用) · [管理 SSH 和 lab-root 恢复](docs/lab-rotation-current.md) · [各项目与设备](docs/node-consumers-current.md)

Mac 已安装家庭代理换机协调器，每小时 20、50 分核对。机主删除对应旧机后，下一宗经家庭网络确认的新故障才可触发购买。[全局维护计划与实机验收](docs/40_global_node_maintenance.md) · [查看状态或停用](docs/rotation-maintenance.md) · [执行 Agent 的 Goal Prompt](docs/41_global_node_goal_prompt.md)

邮件通知中心部署在当前 VPS，随换机更新。家庭与 VPS 的联系中断由 VPS 独立判断，Mac 巡检告警和换机结果也交给邮件中心。已用正式测试邮件核对 SMTP 接受回执及收件箱送达。[邮件设置和实机验收](docs/mail-notification.md)

Mac 和 lab-root 的半小时代理巡检已部署。运行入口、告警延迟及停用方法见[巡检维护说明](docs/proxy-patrol.md)，两端实机结果和通知回执见[第一阶段验收](docs/proxy-patrol-acceptance.md)。

12 月 7 日定位了自 11 月 26 日起间歇出现的 `proxy_https_failed`：服务、节点、凭据与出口均正常，瓶颈是客户端到 VPS 的跨境路径（基线 RTT 148–285 毫秒并伴有丢包），TLS 握手曾达 5.35 秒并出现硬超时，因此告警是真实降级而非误报。已在 VPS 增加四项内核参数作为缓解，前像已备份、可一步回滚，但效果尚未证明，需在下一次劣化窗口判定。[定位证据、参数前像与回滚](docs/proxy-patrol-acceptance.md#2026-12-07-间歇-proxy_https_failed-定位与服务端缓解)

11 月 19 日已在 lab-root 启用两个经本人确认的租房 Wi‑Fi 备用连接，并验证普通上网和代理出口。事件记录、自然断线验收及维护入口见[事件证据及恢复计划](docs/35_access_and_vps_recovery_plan.md)和[Goal 执行提示词](docs/36_access_and_vps_goal_prompt.md)。

**Mac 日常连家中 Linux 用 `ssh lab-linux`，经当前登记的个人 VPS。** 需要独立备用通道时用 `ssh lab-linux-backup` 或 `ssh lab-linux-tailscale`，两者都走 Tailscale。编辑器已有的 `lab-linux-cursor` 别名也使用 VPS 主链路。普通 Wi-Fi 和手机 Wi-Fi 热点使用同一套命令；每次换网后新开连接即可。[实机验收及回滚](docs/37_backup_ssh_recovery_plan.md#mac-日常-ssh-主备入口) · [更换 VPS](docs/vps_registry.md#换机时一并迁移备用-ssh)

11 月 19 日已恢复家中 Linux 到 VPS 的反向 SSH，并采用 IPv6 优先、同代 IPv4 回退。切换前后在 Kwai-Guest 上各新开三条普通 SSH 会话，平均按键回显由 895 降至 568 毫秒。当天早期记录中的 `lab-linux-backup` 是角色更名前的 VPS 入口。[原始测速](docs/37_backup_ssh_recovery_plan.md#生产采用与普通-ssh-按键复测)

### 2026-11-18 更换节点

原节点所在实例已由所有者销毁并新建一台 VPS。本次按[加密凭据部署流程](docs/31_secure_new_node.md)在新 VPS 上首次安装，并接入 Linux。真实端点、凭据与节点名只保存在受保护位置，脱敏过程记录在本机被忽略的 `logs/new-vps-20261118/`。

- **服务端**：先装固定版本 Xray v26.10.21 并在服务器内生成新凭据，再用 `switch_new_vps_backend.py` 转为官方 sing-box 1.14.4。凭据保存在 systemd 加密凭据库，单元名仍是 `rpn-xray.service`。`harden_new_vps.py` 已放行 IPv4 的 TCP 443 并改为仅密钥 SSH，加固后用全新连接复核通过。
- **主机密钥**：ED25519 指纹从 Mac、Linux 两个独立网络位置以及服务器本机读取一致，固定在 `~/Library/Application Support/resilient-personal-network/known_hosts-new-vps-20261118`。所有者尚未在云控制台核对，所以没有写入全局 `~/.ssh/known_hosts`；项目脚本连接新 VPS 时用 `SSH_KNOWN_HOSTS_FILE` 指向该文件。
- **Mac**：用登记的 sing-box 1.12.3 做隔离测试，出口匹配新节点、代理内 DNS 通过、OpenAI API 401、`chatgpt.com` 200，随后存入项目 Keychain 的新条目。Shadowrocket 经它自带的链接接口接入（本机的 Computer Use 被团队管理员关闭，没有做界面自动化）：节点链接在进程内交付，另安装一份不含凭据、策略组按名称引用该节点的配置，再按名称选中并连接。连接后验证：策略组路径与 FINAL 路径的出口均为新节点，OpenAI API 401、Google 204、GitHub 200、百度 200，国内出口直连，Tailscale 保持连接。活动配置和节点字段没有在应用界面里目视核对，结论来自出口测试。
- **Linux**：新配置存入 keyring 的独立条目，旧条目未读取。用实际的 sing-box 1.13.14 隔离测试通过后，由所有者输入 sudo 运行一次性切换事务：只替换非秘密登记并启动 `linux-agent-network.service`，带自检与自动回滚。独立 SSH 复核：出口经两个来源核对匹配新节点，OpenAI API 401、Google 204、GitHub 200，管理路由仍为 `tailscale0`；国内直连只有一个来源的证据。回退入口是 Linux 上的 `~/.local/state/rpn-node-switch-20261118/rollback-node-switch.sh`。
- **Codex 与备用 SSH 恢复**：Linux 的 OpenAI API 401、ChatGPT HTTPS 200 且 TLS 校验通过后，Codex 桌面与原 RemoteControl host 已恢复，原生请求已接受；游戏任务已完成停止处理；通过公开 Goal API 独立读回 `paused`，原会话处于 idle，专属测试进程清理完成。新 VPS 已采用原用途的 `lab-ssh-tunnel` 受限账户，仅开放反向回环端口，保留 root SSH 策略；使用已有 ECDSA 公开身份，未读取或迁移私钥。Linux 原备用隧道服务已采用新公开 transport 并启动；独立 Mac 两跳登录核对主机、UID 和根盘身份通过。日常 SSH Include 与 doctor pin 已采用新 release，`doctor --backup` 返回 `ssh_ready`、两跳认证成功、`physical-direct`、清理完成。Cursor 是否重新启动不在本轮已验收范围。
- **Codex 补丁与恢复验收**：已从 `26.1111.21308` 升级至官方签名候选 `26.1111.71025`，完整安装镜像、元数据、安装脚本及 dpkg 生成的 MD5 记录均核对通过。本次使用一次性兼容事务处理 APT 3.2.1 本地包模拟及生成控制文件差异，保留运行中保护、依赖预演的禁止下载约束和回滚检查；原固定摘要更新入口及 sudo 规则未修改。重新通过 Linux DNS、OpenAI API 401、ChatGPT HTTPS 200 与 TLS 校验后启动新版桌面，原 lab-root RemoteControl 登记的两个原会话原生读取均成功。游戏及恢复任务的 Goal 再次读回 `paused`，会话 idle，未自动续跑。维护期间临时 SSH 限制已按原字节撤除；代理、Tailscale、SSH 和用户备用隧道保持原进程。
- **统一 VPS 入口**：非秘密实例登记和未来更换流程见 [VPS 全局登记](docs/vps_registry.md)。Mac 的中央登记与派生 `rpn-vps` 别名已采用，严格主机校验下登录成功，原 `lab-linux` 等 SSH 别名解析保留；Mac/Linux 全局 Agent 入口规则也已同步。后续换 VPS 先核验新主机公钥及已有身份引用，以当前登记 SHA 做 CAS 显式刷新，再从 checked `load()` 结果生成新的不可变备用 transport release，分别验收 VPS 受限账户、Linux 隧道、两跳 SSH 与各设备代理。登记本身不自动部署或迁移设备 profile。
- **未做与遗留**：账号登录未测试。手机的 sing-box 1.14.4 配置已在 11 月 5 日版本的基础上只换节点字段重新生成，用官方 1.14.4 核心通过 `check` 与回环隔离测试，交付在下载目录等待所有者导入；手机实机的 Wi-Fi 与蜂窝网络均未验证。其他设备尚未处理。常规节点变更事务（R6）仍未实现，本次的切换脚本是一次性的。macOS 模板仍把节点写进配置文件的 `[Proxy]` 段，这种“本地节点”写法正是 10 月 29 日 REALITY 字段丢失的来源；本次用的是一次性的无凭据变体，模板、派生代码与校验脚本尚未同步。Shadowrocket 里旧节点和旧配置仍保留，未删除。

### 2026-11-15 VPN/VPS 子范围与总任务归属

所有者已纠正：本仓库负责VPN/代理、VPS基础网络及基础SSH；Mac与Linux全部连接修复继续归remote-project-review的MLPA-20261025总任务，文件与中继组件归lan-file-share。总计划/Prompt及唯一总进度在RPR原有入口维护，不在本仓库另建Goal或复制总状态。此处[分工说明](docs/mac-linux-repair-20261115/PLAN.md)和[执行入口指针](docs/mac-linux-repair-20261115/GOAL_PROMPT.md)已纠正，原[诊断观察](docs/mac-linux-repair-20261115/FINDINGS.md)保留为静态证据。

本仓库本轮仅完成诊断记录与职责文档修正，尚无VPN/VPS运行配置修改、采用、软件更新或PCH刷新。所有既有新节点/脚本改动保留。后续若实际涉及基础网络，直接修其配置生产者/消费者，机器参数从类型化配置与当前受信登记解析，并把真实变更、版本、验证、回退写回本仓库。

### 既有维护阶段（保留原记录）

当前处于 **多系统接入与操作说明整理阶段**：
- 已建立目录结构与基础文档。
- 已完成 VPS 基础初始化。
- 已完成 Xray 服务端安装与启动。
- 已准备 sing-box / Shadowrocket 客户端配置模板。
- 已完成 iPhone sing-box VT 实机连接验收。
- 已完成健康检查、远程备份、诊断采集和恢复流程。
- 已补齐 Mac 端导入、授权、验证和排障流程。
- 已补齐 Windows v2rayN 配置包和 PowerShell 操作说明。
- 已把 macOS、Windows、Linux/VPS 的命令写法拆分清楚，避免跨系统复制出错。
- 已加入 AI 工作流优先级分流策略：AI / 搜索 / GitHub 显式代理，大陆域名和 IP 直连。
- 已新增默认安全的统一刷新入口，可从活跃 VPS 配置派生并校验九个客户端产物；备份和升级保持显式关闭。
- 本机 Linux 校验使用身份守卫保护的独立 sing-box 1.12.3；原 macOS 外盘守卫按原始字节保留。入口不回退 PATH 或仓库二进制，真实配置与密钥保持原位保护。

本节是仓库维护阶段的唯一状态摘要，供所有者、开发 Agent 与 Hub 读取；已验收的运行时或维护阶段变化时更新。它不替代 VPS 活跃配置，不表示本轮重新验证过真实网络。Linux 和保留的 macOS 入口见 [存储维护](docs/storage_runtime.md)。

2026-10-28 新节点接入验收：
- 新 VPS 使用官方 sing-box 1.14.4 作为 VLESS/REALITY 服务端，凭据保存在 systemd 加密凭据库。服务单元仍沿用本次安装的 `rpn-xray.service` 名称，实际后端由受保护的 `secure-install.json` 登记；维护时不能据单元名称猜测内核。
- 实测 Xray 26.10.21 与现有 sing-box 客户端发生 REALITY 握手不兼容，不能仅凭服务为 active 判定节点可用；参见[上游问题](https://github.com/SagerNet/sing-box/issues/4520)。`switch_new_vps_backend.py` 保留本次新节点凭据并转换服务端，同时为 sing-box 的接口监测保留所需 netlink 地址族，不授予 `CAP_NET_ADMIN`。
- Linux 原有 sing-box 1.13.14 已启用新节点；独立 SSH 验收确认出口匹配、DNS 成功、Google HTTPS 204、OpenAI API 401、代理重启计数为 0，Tailscale 管理路径保留。401 只证明未登录 API 网络路径，不代表账号登录验收。原 Codex 桌面及其 app-server 保持退出，原有 5 个活动 Goal 已原生暂停。
- Mac 2026-10-29 实机更新：所有者已导入并选中新节点，但活动配置的兜底规则为 `FINAL,DIRECT`；代理日志与两个 IP 查询对照确认相关请求走直连。已通过 Shadowrocket 原生规则编辑器把该规则改为 `FINAL,PROXY`，保留国内域名及 CN 直连。独立测试确认 IPinfo、ipify 出口均匹配新 VPS，普通 HTTPS 204、百度 200、OpenAI API 401；Chrome 原 IPinfo 页面刷新后也确认出口匹配。配置保存、原生客户端采用和浏览器出口现均已验证，账号认证未测试。新节点待用配置仍保存在本项目 Mac Keychain；本次修改未提交或推送。
- 同日已把实机确认的 `FINAL,PROXY` 和现有百度直连规则同步到 macOS 模板及已交付的本地配置文件。Mac 检查入口与统一产物校验均会拒绝直连、缺失、重复或不在规则末尾的 FINAL；从项目 Keychain 再次派生时也使用更新后的模板。导入后仍需核对活动配置、首页所选节点与实际出口，不能仅凭本地校验宣称已采用。
- 2026-10-28 晚间补证：Mac 明确经旧节点访问普通 HTTPS 和 OpenAI API 成功；旧 VPS 在原事故窗口持续记录接入连接。旧故障唯一根因仍未确认，不能按节点年龄或新节点恢复推断旧节点被封。完整证据、项目审计和 R1–R7 核心改进轮次见[故障复盘与改进计划](docs/32_resilience_plan_20261028.md)，可交给执行 Agent 的[实施提示词](docs/33_resilience_execution_prompt.md)已准备；这些轮次尚未实施。

```bash
bash scripts/external-sing-box version
env -i PATH=/usr/bin:/bin bash scripts/test_client_generation.sh
# 仅 stdout 输出脱敏 JSON，可重定向为本地保存的验证结果。
env -i PATH=/usr/bin:/bin bash scripts/test_client_generation.sh --json
```

JSON 记录本次隔离 fixture 的起止时间、退出状态、实际产物和负例计数，以及所用代码和现代验证二进制的指纹。失败或未执行的检查保持原状态；旧版 1.11.4 的 schema 检查与实际二进制检查分开记录。这些结果用于追踪客户端生成与验证能力，不代表真实网络连通、线上配置更新或私人节点健康。

## 本项目不做什么
为了保证后续可控迭代，本轮明确不做以下事情：
1. 不把真实密钥写入仓库。
2. 不生成公开可分发的订阅链接。
3. 不写入真实服务器 IP、域名、UUID、私钥、订阅链接。
4. 不在配置模板中保存可直接连接的敏感信息。

## 目录结构说明
```text
resilient-personal-network/
├── README.md
├── .gitignore
├── .env.example
├── docs/
│   ├── 00_project_overview.md
│   ├── 01_terms.md
│   ├── 02_architecture.md
│   ├── 03_security_notes.md
│   ├── 10_vps_init.md
│   ├── 11_install_xray.md
│   ├── 12_client_config_explained.md
│   ├── 20_operations_runbook.md
│   ├── 21_macos_client_setup.md
│   ├── 22_windows_client_setup.md
│   ├── 23_windows_one_click_bundle.md
│   ├── 24_maintenance_schedule.md
│   ├── 25_cross_platform_command_guide.md
│   ├── 26_ssh_key_and_vps_trust.md
│   ├── 28_ai_workflow_priority.md
│   ├── 29_mobile_client_setup.md
│   ├── 30_macos_local_singbox_backup.md
│   └── round_notes.md
├── scripts/
│   ├── init_project.sh
│   ├── snapshot_tree.sh
│   ├── vps_init.sh
│   ├── install_xray.sh
│   ├── validate_xray_config.sh
│   ├── deploy_xray_config.sh
│   ├── fetch_remote_xray_config.sh
│   ├── generate_shadowrocket_link.sh
│   ├── generate_shadowrocket_config.sh
│   ├── generate_shadowrocket_macos_config.sh
│   ├── generate_singbox_config.sh
│   ├── validate_shadowrocket_link.sh
│   ├── validate_client_artifacts.sh
│   ├── test_client_generation.sh
│   ├── scan_tracked_secrets.sh
│   ├── check_xray_health.sh
│   ├── backup_remote_xray.sh
│   ├── restore_remote_xray_config.sh
│   ├── collect_remote_diagnostics.sh
│   ├── update_node_and_clients.sh
│   ├── check_local_singbox_macos.sh
│   ├── check_macos_singbox.sh
│   ├── check_shadowrocket_macos.sh
│   ├── copy_shadowrocket_link_macos.sh
│   ├── prepare_windows_vless_link.sh
│   ├── windows_generate_vless_link_from_vps.ps1
│   └── build_windows_client_bundle.sh
├── configs/
│   ├── server/
│   │   └── .gitkeep
│   └── client/
│       └── .gitkeep
├── templates/
│   ├── xray_server_vless_reality.json.template
│   ├── singbox_client_template.json
│   ├── singbox_client_ios_legacy_1.11.4_template.json
│   ├── shadowrocket_client.conf.template
│   ├── shadowrocket_macos_ai_workflow.conf.template
│   ├── client_link_template.txt
│   └── .gitkeep
├── nodes/
│   └── .gitkeep
├── logs/
│   └── .gitkeep
└── backups/
    └── .gitkeep
```

## 初始化方式
在仓库根目录执行：

```bash
bash scripts/init_project.sh
```

该脚本会：
- 按需创建标准目录与基础文件；
- 遇到已存在文件/目录时仅提示，不覆盖；
- 最后输出初始化完成信息。

## 快照生成方式
在仓库根目录执行：

```bash
bash scripts/snapshot_tree.sh
```

然后查看快照：

```bash
cat docs/tree_snapshot.txt
```

## 先分清系统和终端
本项目同时涉及本机仓库、Windows 客户端和 VPS 远程 Linux。不同终端的命令写法不同。

macOS / Linux / Git Bash / WSL 使用 Bash 写法：

```bash
VPS_HOST="<你的_VPS_IP>" SSH_USER="root" SSH_PORT="22" bash scripts/check_xray_health.sh
```

Windows PowerShell 使用 `$env:` 写法：

```powershell
$env:VPS_HOST="<你的_VPS_IP>"; $env:SSH_USER="root"; $env:SSH_PORT="22"; bash scripts/check_xray_health.sh
```

如果看到 `PS C:\...>`，不要复制 `VPS_HOST="..." \` 这种 Bash 多行写法。
完整说明请看 `docs/25_cross_platform_command_guide.md`。

## SSH 密钥与 VPS 信任
每台本机电脑都需要具备可用的 SSH 登录能力，项目脚本才能通过 SSH 检查、备份或部署 VPS。

你需要分清两件事：

1. SSH 密钥：用于本机登录 VPS。
2. Xray / REALITY 密钥：用于客户端连接代理服务。

不同系统查看、生成和加载 SSH 密钥的方式不同：

- macOS / Linux / Git Bash / WSL：通常使用 `~/.ssh/id_ed25519`。
- Windows PowerShell：通常使用 `C:\Users\<你的用户名>\.ssh\id_ed25519`。
- 首次连接 VPS 时，需要输入 `yes` 把 VPS 主机指纹写入本机 `known_hosts`。

详细步骤请看 `docs/26_ssh_key_and_vps_trust.md`。

## 如何准备 VPS
你需要先在云厂商处创建一台 Linux VPS，并确认以下信息：

1. VPS 公网 IP 或已经解析好的域名。
2. SSH 登录用户，常见为 `root`。
3. SSH 端口，默认通常为 `22`。
4. 本机可以通过 SSH 登录 VPS。

本项目不会保存 SSH 密码。若你的私钥设置了密码短语，终端可能会要求你输入一次本机私钥密码或钥匙串密码，这是正常现象。

如需把私钥加入本机会话的 SSH agent，可先运行：

```bash
ssh-add --apple-use-keychain ~/.ssh/id_ed25519
```

Windows、Linux、WSL、Git Bash 的 SSH 密钥和 `ssh-agent` 配置方式请看 `docs/26_ssh_key_and_vps_trust.md`。

## VPS 初始化方式
在仓库根目录执行：

以下是 Bash 写法，适用于 macOS / Linux / Git Bash / WSL。Windows PowerShell 请参考 `docs/25_cross_platform_command_guide.md`。

```bash
VPS_HOST="<你的_VPS_IP>" \
SSH_USER="root" \
SSH_PORT="22" \
bash scripts/vps_init.sh
```

脚本会在 VPS 上安装基础依赖，并创建 `/opt/resilient-personal-network` 目录结构。
详细说明请看 `docs/10_vps_init.md`。

如果卡在 Ubuntu 软件源下载阶段超过 5 分钟没有任何输出，可以按 `Control + C` 停止后重试；脚本已配置 IPv4、超时和重试参数。

## 域名注册和 DNS 配置提示
当前没有域名也可以完成 Round 1。后续建议准备一个域名，用于长期维护与迁移。

如果你准备了域名，通常需要在 DNS 服务商后台添加：

```text
类型：A
主机记录：@ 或 node
记录值：<你的_VPS_IP>
TTL：默认即可
```

DNS 生效后，可以用以下命令检查：

```bash
dig <你的域名>
```

## 安装 Xray-core
在仓库根目录执行：

以下是 Bash 写法，适用于 macOS / Linux / Git Bash / WSL。Windows PowerShell 请参考 `docs/25_cross_platform_command_guide.md`。

```bash
VPS_HOST="<你的_VPS_IP>" \
SSH_USER="root" \
SSH_PORT="22" \
bash scripts/install_xray.sh
```

脚本会在 VPS 上安装 Xray-core，并写入 systemd 服务文件。
默认不会启动服务，因为真实配置需要先由模板生成。

详细说明请看 `docs/11_install_xray.md`。

## 上传配置到 VPS
先复制模板到本地真实配置文件：

```bash
cp templates/xray_server_vless_reality.json.template configs/server/config.json
```

替换所有 `${...}` 占位符后上传：

```bash
grep -nF '${' configs/server/config.json
bash scripts/validate_xray_config.sh configs/server/config.json
```

确认没有占位符，并看到 `[done] xray config validation passed` 后，再上传：

```bash
scp -P 22 configs/server/config.json root@<你的_VPS_IP>:/usr/local/etc/xray/config.json
```

只有在明确授权的部署窗口，才使用部署脚本执行上传、远程备份、权限设置、UFW 端口放行和重启；这不是客户端刷新步骤：

以下是 Bash 写法，适用于 macOS / Linux / Git Bash / WSL。Windows PowerShell 请参考 `docs/25_cross_platform_command_guide.md`。

```bash
VPS_HOST="<你的_VPS_IP>" \
SSH_USER="root" \
SSH_PORT="22" \
bash scripts/deploy_xray_config.sh
```

登录 VPS 后设置权限，让 `xray` 服务进程可以读取配置：

```bash
chown root:xray /usr/local/etc/xray/config.json
chmod 640 /usr/local/etc/xray/config.json
chmod 755 /usr/local/etc/xray
```

## 启动服务端方法
登录 VPS 后执行：

```bash
systemctl daemon-reload
systemctl enable xray
systemctl restart xray
systemctl status xray --no-pager
```

## 客户端配置导入方法

如果 VPS 已经跑通，推荐使用统一刷新入口。下面是 macOS 终端的 Bash/zsh 可执行写法：

```bash
VPS_HOST="<你的_VPS_IP>" \
SSH_USER="root" \
SSH_PORT="22" \
SSH_AUTH_MODE="publickey" \
SSH_ASKPASS_MODE="macos" \
SSH_KEYCHAIN_MODE="macos" \
ALLOW_REMOTE_OPERATIONS="yes" \
RUN_BACKUP="no" \
UPDATE_XRAY="no" \
FETCH_REMOTE_CONFIG="yes" \
GENERATE_CLIENTS="yes" \
RUN_HEALTH_CHECK="yes" \
COPY_LINK_TO_CLIPBOARD="no" \
CONFIRM="yes" \
bash scripts/update_node_and_clients.sh
```

Linux / Git Bash / WSL 使用相同的 Bash 环境变量语法，但应设置 `SSH_ASKPASS_MODE="none"`、`SSH_KEYCHAIN_MODE="none"`，并使用当前终端或 `ssh-agent` 完成认证，不要复制 macOS 专用认证值。

该脚本会：

1. 只读拉取 VPS 当前活跃的 Xray 配置到本地忽略目录。
2. 在 VPS 上从该配置的 REALITY 私钥派生客户端公钥，不另造或轮换凭据。
3. 在 mode `700` 临时目录中生成并校验全部九个客户端产物。
4. 校验通过后以 mode `600` 原子替换本地忽略文件。
5. 执行只读健康检查。

不带开关运行该入口时，所有远端读取、健康检查和生成动作都默认关闭。上例的 `ALLOW_REMOTE_OPERATIONS=yes` 只确认其中列出的远端读取；它不授权备份、升级、重启、部署、恢复、修改防火墙或轮换凭据，也不会启动 mixed/TUN、修改系统代理/VPN 或复制链接到剪贴板。`RUN_BACKUP=yes` 和 `UPDATE_XRAY=yes` 仍属于另行授权的维护操作。

生成后的九个客户端产物位于：

```text
configs/client/singbox.json
configs/client/macos_singbox.json
configs/client/macos_singbox_mixed.json
configs/client/singbox-ios-legacy-1.11.4.json
configs/client/shadowrocket_link.txt
configs/client/ios_shadowrocket_vless_link.txt
configs/client/android_v2rayng_vless_link.txt
configs/client/shadowrocket.conf
configs/client/shadowrocket-macos.conf
```

`singbox.json` 是通用 modern TUN/GUI 导入配置（typed DNS，面向 sing-box 1.12+；当前 Linux 校验器为受身份守卫保护的 sing-box 1.12.3）；`macos_singbox.json` 和 `macos_singbox_mixed.json` 分别供 macOS CLI 的 TUN 与 mixed 模式使用。`singbox-ios-legacy-1.11.4.json` 是依据官方 v1.11.4 schema 生成的目标配置（address 形态 DNS，无 `type: https` / `type: local`），但本仓库没有用 1.11.4 二进制验证其运行兼容性。`shadowrocket.conf` 是不带 macOS 本地监听器的通用完整 Shadowrocket 配置，`shadowrocket-macos.conf` 是包含 macOS 本地 HTTP/SOCKS 监听设置的版本。三个链接文件内容一致，只按设备用途分别命名。

这些文件包含真实节点信息，已被 `.gitignore` 忽略，不要提交、截图或公开分享。统一只读校验：

```bash
bash scripts/validate_client_artifacts.sh
bash scripts/check_local_singbox_macos.sh
```

校验成功只代表“文件已准备好”，不代表客户端已经连接。实际连接必须在对应 GUI 中启用，或手动运行下文的 CLI 命令。

Windows PowerShell 的等价写法使用 `$env:`，不能复制 Bash 行尾的 `\`：

```powershell
$env:VPS_HOST="<你的_VPS_IP>"
$env:SSH_ASKPASS_MODE="none"
$env:SSH_KEYCHAIN_MODE="none"
$env:RUN_BACKUP="no"
$env:UPDATE_XRAY="no"
$env:FETCH_REMOTE_CONFIG="yes"
$env:GENERATE_CLIENTS="yes"
$env:RUN_HEALTH_CHECK="yes"
$env:COPY_LINK_TO_CLIPBOARD="no"
$env:CONFIRM="yes"
bash scripts/update_node_and_clients.sh
```

### 单独生成某个产物

只有在已经持有可信本地服务端镜像及其派生公钥时，才使用下面的单项生成器。日常刷新优先使用统一入口，避免产物来源和时间不一致。

生成 sing-box / Shadowrocket / Windows 客户端配置前，请按顺序准备：

1. 获取 `configs/server/config.json`（例如从 VPS 拉取）：

```bash
VPS_HOST="<你的_VPS_IP>" bash scripts/fetch_remote_xray_config.sh
```

2. 准备 `NODE_HOST` 和 `XRAY_REALITY_PUBLIC_KEY`（REALITY 公钥来自 `xray x25519` 输出）。

3. 再运行对应的生成脚本（见下方示例）。

如果缺少服务端配置，生成脚本会打印完整前置步骤和可直接复制的下一条命令。

sing-box 客户端：

以下是 Bash 写法，适用于 macOS / Linux / Git Bash / WSL。Windows PowerShell 请参考 `docs/25_cross_platform_command_guide.md`。

```bash
NODE_HOST="<你的_VPS_IP或域名>" \
XRAY_REALITY_PUBLIC_KEY="<REALITY公钥>" \
bash scripts/generate_singbox_config.sh
```

默认生成 modern `tun` 配置（typed DNS），适合 macOS / 新版 sing-box 核心。
仍使用嵌入式 sing-box core 1.11.4 的手机客户端应改用独立 legacy 产物：

```bash
NODE_HOST="<你的_VPS_IP或域名>" \
XRAY_REALITY_PUBLIC_KEY="<REALITY公钥>" \
SINGBOX_DNS_STYLE="legacy" \
bash scripts/generate_singbox_config.sh
```

输出为 `configs/client/singbox-ios-legacy-1.11.4.json`（address 形态 DNS）。不要把 modern 主模板改回 legacy DNS，也不要用兼容环境变量绕过解码失败。
生成的配置内置 AI 工作流优先级分流：OpenAI / ChatGPT、OpenRouter、Cursor、Claude / Anthropic、Google 搜索和 GitHub 显式走代理；大陆域名和大陆 IP 直连，避免中国流量绕到 VPS 再回中国。
如果 sing-box VT 提示旧字段或配置不兼容，请确认 core 版本：1.11.4 可尝试导入 schema-targeted legacy 产物，1.12+ / 1.13.x 导入 modern `singbox.json`；legacy 的结构校验不等于设备端运行证明，不要启用兼容绕过。

生成后检查：

```bash
grep -nF '${' configs/client/singbox.json
jq empty configs/client/singbox.json
grep -nF '${' configs/client/singbox-ios-legacy-1.11.4.json
jq empty configs/client/singbox-ios-legacy-1.11.4.json
```

如果 `grep -nF '${'` 没有输出，才表示占位符替换完毕。
`${SINGBOX_MIXED_PORT}` 和 `${NODE_PORT}` 是数字字段，替换时不要加引号。

Shadowrocket 客户端：

推荐用脚本生成导入链接：

以下是 Bash 写法，适用于 macOS / Linux / Git Bash / WSL。Windows PowerShell 请参考 `docs/25_cross_platform_command_guide.md`。

```bash
NODE_HOST="<你的_VPS_IP或域名>" \
XRAY_REALITY_PUBLIC_KEY="<REALITY公钥>" \
NODE_NAME="<本次独立导出的显示名称>" \
bash scripts/generate_shadowrocket_link.sh
```

然后复制 `configs/client/shadowrocket_link.txt` 里的 `vless://...` 链接，在 Shadowrocket 中从剪贴板或 URL 导入。

如果是在 macOS Shadowrocket 中使用完整分流配置，可以从模板生成本地真实配置：

```bash
NODE_HOST="<你的_VPS_IP或域名>" \
XRAY_REALITY_PUBLIC_KEY="<REALITY公钥>" \
NODE_NAME="<本次独立导出的显示名称>" \
bash scripts/generate_shadowrocket_macos_config.sh
```

输出文件为 `configs/client/shadowrocket-macos.conf`，该文件包含真实节点信息并已被 `.gitignore` 忽略。模板规则请看 `templates/shadowrocket_macos_ai_workflow.conf.template`。

macOS 模板使用 `FINAL,PROXY` 作为兜底，跟随 Shadowrocket 首页选择的节点；国内和百度域名保留直连。导入前运行以下检查，它会拒绝 `FINAL,DIRECT`，以及缺失、重复或不在规则末尾的 FINAL：

```bash
CONFIG_FILE=configs/client/shadowrocket-macos.conf bash scripts/check_shadowrocket_macos.sh
```

导入后确认应用内活动配置的最后一条规则仍为 `FINAL,PROXY`，再刷新 IP 查询页面核对预期出口。本地文件检查通过不替代应用内生效验证。

导入前可以先验证链接字段：

```bash
bash scripts/validate_shadowrocket_link.sh
```

导入后进入节点详情，点 `TLS`，确认 `Reality`、`SNI`、`Public Key`、`Short ID`、`Fingerprint` 都已正确显示。
如果提示“使用中的配置无法删除”，先关闭 Shadowrocket 总开关和 iOS VPN，再删除旧节点。

详细说明请看 `docs/12_client_config_explained.md`。

Android 手机端：

推荐两种方式：

1. 使用支持 sing-box 配置的 Android 客户端，导入 `configs/client/singbox.json`。
2. 使用 v2rayNG / NekoBox 等支持 VLESS + REALITY 的客户端，导入 `configs/client/android_v2rayng_vless_link.txt` 中的 `vless://...` 分享链接。

如果通过 `scripts/update_node_and_clients.sh` 生成，Android 链接会和 iPhone Shadowrocket 链接保持同一组 UUID、公钥、shortId、SNI 和端口。
导入后打开客户端连接，再访问 `https://ipinfo.io`，出口 IP 应显示为 VPS。
详细手机端步骤请看 `docs/29_mobile_client_setup.md`。

## Mac 电脑端接入
Mac 图形客户端可以导入 `configs/client/singbox.json`；macOS CLI 使用统一刷新生成的 `macos_singbox.json`（TUN）或 `macos_singbox_mixed.json`（mixed）。GUI 导入、CLI 只读检查和实际连接是三个不同步骤。

如果只需要刷新配置，运行上面的统一入口，不必单独连接客户端。下面的单项命令仅用于已有可信本地镜像的高级场景：

以下是 Bash 写法，适用于 macOS / Linux / Git Bash / WSL。

```bash
NODE_HOST="<你的_VPS_IP或域名>" \
XRAY_REALITY_PUBLIC_KEY="<REALITY公钥>" \
SINGBOX_MODE="tun" \
bash scripts/generate_singbox_config.sh
```

导入到 Mac sing-box VT 后，先允许 macOS 添加 VPN Profile，再启用配置。

启用前后都可以运行本地检查：

```bash
EXPECTED_EXIT_IP="<你的_VPS_IP>" \
bash scripts/check_macos_singbox.sh
```

启用前如果出口 IP 不一致是正常的；启用后应看到出口 IP 与 VPS IP 一致。
详细说明请看 `docs/21_macos_client_setup.md`。

如果 Mac 上使用的是 sing-box CLI，先做只读检查：

```bash
bash scripts/check_local_singbox_macos.sh
```

本机检查脚本使用登记的外盘程序，先验证磁盘身份，不再从 PATH 或内盘自动选取替代品。`SING_BOX_BIN` 只接受登记程序或本项目守卫入口；这是当前存储治理要求对旧发现顺序的明确覆盖。
需要把入口交给其他终端命令时设置：

```bash
export SING_BOX_BIN="$PWD/scripts/external-sing-box"
```

原 `tools/sing-box/sing-box` 仅是该入口的兼容链接。缺盘时先接回正确外盘；不要安装内盘副本绕过错误。以下连接命令仍需独立明确授权，本轮只做离线占位生成和只读 check。

低风险 mixed 连接（只开本地 `127.0.0.1:2080` 代理，不自动接管系统流量）：

```bash
"$SING_BOX_BIN" run -c configs/client/macos_singbox_mixed.json
```

TUN 连接（会接管系统流量）：

```bash
sudo "$SING_BOX_BIN" run -c configs/client/macos_singbox.json
```

两种方式都在运行终端按 `Control + C` 停止。TUN 连接前必须先关闭 Shadowrocket，不要让两者同时接管系统流量。
完整的二进制选择、mixed 测试和停止步骤请看 `docs/30_macos_local_singbox_backup.md`。

如果 Mac App Store 暂时无法下载 sing-box VT，而你已经安装了 Shadowrocket，并且明确允许把真实链接写入剪贴板，可以运行：

```bash
bash scripts/copy_shadowrocket_link_macos.sh
```

脚本会把已校验的 `vless://...` 链接复制到剪贴板，但不会在终端显示完整链接。
然后在 Shadowrocket 中选择从剪贴板或 URL 导入即可。

## Windows 电脑端接入
Windows 上不要使用只有“服务器、端口、密码、加密方式”的 Shadowsocks 配置界面。
当前节点是 VLESS + REALITY，推荐使用支持 VLESS + REALITY 的客户端，例如 v2rayN。

如果你在 Windows PowerShell 中运行仓库脚本，不要使用 `VPS_HOST="..." \` 这种 Bash 写法。
PowerShell 环境变量应写成 `$env:变量名="值"`，完整示例见 `docs/25_cross_platform_command_guide.md`。
如果只是配置 Windows 客户端，不需要重新运行 `vps_init.sh` 或 `install_xray.sh`。

推荐先在仓库运行统一刷新入口，再把 `configs/client/android_v2rayng_vless_link.txt` 安全传到 Windows；它与另外两个 VLESS 链接来自同一次派生，可由 v2rayN 导入。准备文件不会自动连接，只有在 v2rayN 中选择节点并启用系统代理后才会改变 Windows 网络状态。

Windows 专用的远端生成脚本属于显式备用路径，会写桌面文件和剪贴板；它不是统一刷新默认流程。只有确实需要该副作用时，才按 `docs/22_windows_client_setup.md` 的说明单独运行。

如果是在 macOS / Linux / Git Bash / WSL 上准备链接，也可以运行：

```bash
bash scripts/prepare_windows_vless_link.sh
```

输出文件：

```text
configs/client/windows_vless_link.txt
```

在 Windows v2rayN 中选择从剪贴板导入分享链接，然后启用系统代理。
详细说明请看 `docs/22_windows_client_setup.md`。

也可以直接生成 Windows 一键配置包：

```bash
bash scripts/build_windows_client_bundle.sh
```

生成的 zip 会放在 `exports/windows-client/`，里面包含复制链接、下载 v2rayN、连接检查的 PowerShell 脚本。
详细说明请看 `docs/23_windows_one_click_bundle.md`。

## 初次连接检查
登录 VPS 后确认服务运行：

```bash
systemctl status xray --no-pager -l
ss -lntp | grep ":443"
ufw status verbose
```

在本机检查端口连通：

```bash
nc -vz <你的_VPS_IP> 443
```

如果 `ufw status verbose` 只看到 `22/tcp ALLOW IN`，说明 VPS 只放行了 SSH，需要先放行 Xray 的 TCP 端口：

```bash
ufw allow proto tcp to any port 443 comment 'resilient-personal-network xray inbound'
ufw reload
```

如果端口通但客户端连不上，优先检查 UUID、公钥、shortId、serverName 和 flow 是否与服务端一致。

也可以运行完整健康检查：

以下是 Bash 写法；Windows PowerShell 请参考 `docs/25_cross_platform_command_guide.md`。

```bash
VPS_HOST="<你的_VPS_IP>" SSH_USER="root" SSH_PORT="22" bash scripts/check_xray_health.sh
```

## 稳定性、备份和恢复
如果 VPS 已经配置好，但当前本机缺少 `configs/server/config.json`，可以先从远端拉取当前正在使用的配置：

以下是 Bash 写法；Windows PowerShell 请参考 `docs/25_cross_platform_command_guide.md`。

```bash
VPS_HOST="<你的_VPS_IP>" \
SSH_USER="root" \
SSH_PORT="22" \
bash scripts/fetch_remote_xray_config.sh
```

拉取后的文件会保存到 `configs/server/config.json`，该文件包含真实密钥并已被 `.gitignore` 忽略。
如果本地原来已有同名配置，脚本会先备份到 `backups/`。
如果 Windows 提示缺少 `jq`，拉取脚本可在远端基础校验通过后保存镜像；后续生成客户端配置仍需要按 jq 官方文档为当前系统安装。

节点跑通后，建议先做一次远程备份：

以下是 Bash 写法；Windows PowerShell 请参考 `docs/25_cross_platform_command_guide.md`。

```bash
VPS_HOST="<你的_VPS_IP>" \
SSH_USER="root" \
SSH_PORT="22" \
bash scripts/backup_remote_xray.sh
```

备份包会保存在 VPS 的 `/opt/resilient-personal-network/backups/`，并默认下载到本机 `backups/`。
注意：备份包包含真实服务端配置，不要公开分享，也不要提交到 Git。

如果需要采集排障信息：

以下是 Bash 写法；Windows PowerShell 请参考 `docs/25_cross_platform_command_guide.md`。

```bash
VPS_HOST="<你的_VPS_IP>" \
SSH_USER="root" \
SSH_PORT="22" \
bash scripts/collect_remote_diagnostics.sh
```

诊断日志会保存在本机 `logs/`，并做基础脱敏。

如果配置损坏，需要从备份恢复：

以下是 Bash 写法；Windows PowerShell 请参考 `docs/25_cross_platform_command_guide.md`。

```bash
VPS_HOST="<你的_VPS_IP>" \
SSH_USER="root" \
SSH_PORT="22" \
bash scripts/restore_remote_xray_config.sh backups/<你的备份包>.tar.gz
```

详细说明请看 `docs/20_operations_runbook.md`。

## 定期维护建议
稳定节点不需要频繁改 UUID、REALITY 密钥、shortId、SNI 或端口。
建议每月做一次备份和健康检查，每 1 到 3 个月查看是否有重要安全更新。

详细维护计划请看 `docs/24_maintenance_schedule.md`。

## 后续轮次简介
1. **Round 1：VPS 初始化脚本与文档**
   - 生成 `scripts/vps_init.sh`。
   - 说明如何准备 VPS、SSH、域名和 DNS。
   - 在需要真实 VPS IP、SSH 用户、端口或密码时提示用户输入并暂停。
2. **Round 2：服务端安装与配置模板**
   - 生成 `scripts/install_xray.sh`。
   - 生成 VLESS + REALITY 服务端配置模板。
   - 所有 UUID、密钥、IP、域名都使用 `.env` 或占位符。
3. **Round 3：客户端配置模板与初步连接**
   - 生成 sing-box / Shadowrocket 客户端配置模板。
   - 说明如何替换占位符、导入客户端并进行初次连接检查。
4. **Round 4：稳定性、备份与恢复**
   - 增加节点备份、健康检查、诊断采集和恢复流程。
5. **Round 5：Mac 电脑端接入**
   - 复用当前节点配置，整理 Mac sing-box VT 导入、启用和验证流程。
6. **Round 6：节点资产管理**
   - 增加节点档案、续费信息、变更日志和设备清单。
7. **Windows 电脑端接入补充**
   - 说明 Windows 客户端选择、v2rayN 导入方式和 Shadowsocks 客户端不兼容的原因。
8. **多系统命令写法整理**
   - 区分 macOS/Linux/Git Bash/WSL、Windows PowerShell、VPS 远程 shell 的命令写法。
   - 避免把 Bash 环境变量写法复制到 PowerShell。
9. **SSH 密钥与 VPS 信任配置**
   - 说明不同系统如何生成 SSH 密钥、写入 `authorized_keys`、处理 `known_hosts` 和首次信任。
10. **后续轮次：安全加固与故障切换**
   - 增加 SSH 加固、多节点备份和故障切换流程。

## 安全提醒
- 真实敏感数据只允许通过 `.env`（本地）或安全凭据系统管理。
- 仓库中仅保留模板与占位符。
- 提交前务必检查 `git diff`，避免泄露真实地址、密钥和链接。
- `git commit` 只记录本地代码历史，`git push` 只发布仓库代码；两者都不等于部署到 VPS。远端部署、重启、升级和防火墙修改必须单独明确授权。

## Round 0 验收命令
请按顺序执行以下命令：

```bash
bash scripts/init_project.sh
bash scripts/snapshot_tree.sh
cat docs/tree_snapshot.txt
```

若命令均成功，且 `docs/tree_snapshot.txt` 可读，则 Round 0 骨架验收通过。

## Round 1 验收命令
请按顺序执行。以下为 Bash 写法，Windows PowerShell 请看 `docs/25_cross_platform_command_guide.md`：

```bash
bash scripts/vps_init.sh
ssh -p 22 root@<你的_VPS_IP>
ls -la /opt/resilient-personal-network
cat /opt/resilient-personal-network/logs/vps_init.log
```

若能看到远程目录和初始化日志，则 Round 1 验收通过。

## Round 2 验收命令
请按顺序执行。以下为 Bash 写法，Windows PowerShell 请看 `docs/25_cross_platform_command_guide.md`：

```bash
bash scripts/install_xray.sh
ssh -p 22 root@<你的_VPS_IP>
/usr/local/bin/xray version
cat /opt/resilient-personal-network/logs/xray_install.log
```

若能看到 Xray 版本和安装日志，则 Round 2 的程序安装部分通过。
真实配置上传和服务启动，请按 `docs/11_install_xray.md` 操作。

## Round 3 验收命令
请按顺序执行：

```bash
cp templates/singbox_client_template.json configs/client/singbox.json
grep -nF '${' configs/client/singbox.json
jq empty configs/client/singbox.json
```

注意：复制后需要先替换所有 `${...}` 占位符。
替换完成后，`grep` 没有输出且 `jq` 不报错，则客户端配置文件格式通过。
导入客户端并能连接节点，则 Round 3 初步连接验收通过。

## Round 4 验收命令
请按顺序执行。以下为 Bash 写法，Windows PowerShell 请看 `docs/25_cross_platform_command_guide.md`：

```bash
bash -n scripts/*.sh
VPS_HOST="<你的_VPS_IP>" SSH_USER="root" SSH_PORT="22" bash scripts/check_xray_health.sh
VPS_HOST="<你的_VPS_IP>" SSH_USER="root" SSH_PORT="22" bash scripts/collect_remote_diagnostics.sh
VPS_HOST="<你的_VPS_IP>" SSH_USER="root" SSH_PORT="22" bash scripts/backup_remote_xray.sh
bash scripts/snapshot_tree.sh
```

若健康检查通过、诊断日志生成、备份包生成，且快照可读，则 Round 4 验收通过。

## Round 5 验收命令
请按顺序执行。以下为 Bash 写法，Windows PowerShell 请看 `docs/25_cross_platform_command_guide.md`：

```bash
bash -n scripts/*.sh
jq empty configs/client/singbox.json
EXPECTED_EXIT_IP="<你的_VPS_IP>" bash scripts/check_macos_singbox.sh
bash scripts/copy_shadowrocket_link_macos.sh
bash scripts/snapshot_tree.sh
```

在 Mac sing-box VT 启用配置后，再运行一次：

```bash
EXPECTED_EXIT_IP="<你的_VPS_IP>" bash scripts/check_macos_singbox.sh
```

若启用后脚本显示当前出口 IP 与 VPS IP 一致，则 Round 5 Mac 端验收通过。

## 路线选择：自建、托管订阅与混合模式
本项目不只服务于自建 VPS 路线，也会记录托管订阅方案。

- 短期建议：优先使用托管订阅恢复 ChatGPT / Claude / YouTube / GitHub 等生产力访问。
- 中长期建议：保留并持续建设自建节点，作为备用与学习路线。
- 详细策略请见：`docs/05_managed_provider_strategy.md`。
- AI 工作流优先级分流策略请见：`docs/28_ai_workflow_priority.md`。

## Hub 当前管理映射

由 PCH 按所有者 2026-10-15 的配置补齐授权整理。本节属于本文件，不另建状态源；项目当前任务变化时由原状态写责者同步维护。Status 表示项目管理生命周期，不表示执行过原生 Goal 暂停或恢复。

依据：README 当前阶段与本地 fixture 边界。active 仅为仓库维护生命周期，不声称节点在线或已部署。

Status: active
Objective: 维护当前东京节点上的多系统网络接入与本地客户端配置生成工具
Phase: 东京手动节点 VPN 已交付
Next action: 文件中继由其他 Agent 继续；先核 Linux 文件 proxy 公开绑定期过时问题，不把 2026-10-28 当成当前凭据结论


## SSH 采用脚本的恢复安全（2026-11-16）

本轮只修复备用 SSH 账号采用脚本的恢复安全：创建前持久记录意图，独立记录清理结果，保全配置交换冲突对象，并阻止不确定状态下的 reload。限制策略须先验证并加载，随后才创建账号和公钥。34 项合成测试通过（0 失败、0 跳过），包括真实的非 Root 文件交换与故障注入。原 SSH 限制策略、输入契约、Root 审批和独立登录确认门保持。

本轮没有操作真实 VPS、账号、SSH 配置、服务或网络；源码交付不代表新脚本已部署或被采用。历史采用记录不自动证明改动后版本已采用，现行运行事实继续以原运维记录为准，真实部署仍需另行明确授权。
