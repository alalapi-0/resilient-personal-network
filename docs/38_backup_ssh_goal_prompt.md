# 备用 SSH 恢复与 VPS 换机 Goal 执行提示词

在本项目启用一个原生 Goal。目标是在当前 Kwai-Guest 网络上，恢复并验收 Mac 经当前登记个人 VPS 到 lab-root 的既有备用 SSH；让今后经可信登记更换 VPS 后，能发现三端漂移、完成实际采用、验证和精确回退。按 [实施计划](37_backup_ssh_recovery_plan.md) 直接推进到实机验证。先从仓库和现场判定哪些步骤已经满足。

1. 阅读适用项目指令、README 当前阶段、[全局 VPS 登记](vps_registry.md)、[现有受限账户采用与回退](mac-linux-repair-20261115/SSH_BACKUP.md)和 RPR 当前备用 SSH 交接。读取登记器的 checked 结果与其摘要，核实 Kwai-Guest 及可复用的独立管理入口。核对 Mac、VPS、Linux 的实际采用状态；只输出脱敏结果。
2. 在已有授权内修复 lab-root 普通用户的原反向隧道 unit。按实际 owner、已加载的 unit、凭据引用和 transport 核对身份；保留独立回程，任何远端写之前备份并验证前像，操作限于本次变更。核验用户 manager 的开机/注销条件、原 unit 的启用与运行、VPS 受限账户及仅回环监听。若某项需本人终端或认证，先完成独立工作并说明最小动作。
3. 在 Kwai-Guest 上用当前已验收的 VPS 日常别名（已迁移角色为 `lab-linux`，未迁移为 `lab-linux-backup`） 做严格、无复用的全新两跳登录，以只读命令核对远端主机、用户和根盘身份；通过现有 doctor 的 `--backup` 与实际 socket/接口验证物理第一跳，区分 Linux 反向连接。分别记录认证、路径、远端命令、收尾。其他网络、历史记录或普通 SSH 登录只在其实际覆盖范围内作为旁证。
4. 落地并验证换机触发和三端采用过程。仅用 `scripts/register_vps.py` 在受信公钥与 CAS 摘要校验下显式更新登记，从 checked 登记调用 RPR 已有 transport release 准备器，复用批准 manifest 与 Linux 主机 pin。由项目维护入口串联 VPS 受限账户/回环授权、Linux 原服务、Mac Include/doctor 的采用、摘要比对、漂移报告和回退。当前日常换机入口为 `scripts/register_vps.py register --expected-sha256 … --backup-vps-spec …`，从标准输入读取新登记。按[VPS 维护说明](vps_registry.md#换机时一并迁移备用-ssh)准备两份本机私有文件并核验输入来源。现场已是目标时先使用 `scripts/rotate_backup_ssh.py verify` 实测。中断时按实际状态用同一候选执行 `prepare`、`apply` 和 `verify`。换新实例采用占位 fixture 检验，当前实例做真实连通验收。保留旧 release 和历史证据，禁止用旧地址自动回退或接受陌生密钥。
5. 实际运行适用的定向检查，写回维护入口和脱敏结果。逐项给出已实现、已部署、现场已验证、仅隔离演练及待办，列出缺失证据与限定条件。Goal 完成须有已验证的当前两跳和物理路径、覆盖换机与漂移的操作入口和必要测试。没有真实证据的项目保持待验。网络、代理、DNS、路由、防火墙、账号安全、无关项目服务和进行中的任务保持原状；任何缺失授权的操作只说明最小需求。无需启动其他轮次、购买或销毁实例；未经单独授权不提交或推送。
