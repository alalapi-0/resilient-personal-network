# 三端网络配置修复与家庭 SSH 恢复计划

> 本目标已于 2027 年 1 月 1 日按机主最终要求完成。只交付三端现用配置，停止新增测试。下文为历史计划，未验项不再触发本任务。见[收尾记录](49_three_device_repair_report.md#第二十一轮)。

沿用 RPN-20270101-B，2027 年 1 月 1 日北京时间修订。执行入口为[目标模式 Prompt](51_network_repair_goal.md)，进度与变更决定统一记在[三端报告](49_three_device_repair_report.md)。第十轮起使用本版，接手时先读最后一轮。保留[前版计划](47_three_device_repair_plan.md)、[前版指令](48_three_device_repair_goal.md)及[手机实测](45_singbox_linux_stability_plan.md)供复核。

## 机主最新顺序

先由执行者在手机上更新，接着核实家庭 Linux 生产配置与独立管理、反向 SSH 和 VPS，最后处理 Mac 主用配置。表中序号仅用于定位。以[第十六轮及后续回执](49_three_device_repair_report.md#第十六轮)为准。手机采用须保留原项，按界面要求核对授权。不改用公司网络作参照。

手机已在 5G 加载从原试用项派生的 30 秒 DNS 配置，见[第十八轮](49_three_device_repair_report.md#第十八轮)。保留 iphone-fallback 作回退。下一次自然切换网络时先核对运行周期及错误后的同名同类型查询和实际请求。不要为了获得样本重复投送、导入或停启。Mac 项目根目录的 `/usr/bin/python3 -I -B scripts/prepare_iphone_fallback.py --dns-window --check-vps --stage` 只用于验证并准备独立文件。代际变化须从新登记重新核对，不沿用旧节点或旧授权。

## 修复目标与当前判断

让 iPhone 的 sing-box MT 在稳定网络和切网后能继续解析、访问业务，让家庭 Linux 的生产 TUN 和 Mac 的 Shadowrocket 正常分流、使用当代出口，恢复 Mac 经现役 VPS 到家庭 Linux 的日常 SSH。优先修复能复现的配置缺陷，保留原配置和独立回程。对现机优化和换机分别作出有依据的决定。Linux Codex 保持关闭。

**公司网络不作参照。** 机主确认 Mac 在公司不开 VPN 也能访问外网。Mac 只负责操作、接收远端结果和检查自身配置。禁止用 Mac 网页、出口、延迟、域名响应或双端汇总判断家庭网络、手机、VPS 或模型业务好坏。Mac 能打开外网也不能证明 Shadowrocket 生效。历史记录按发起请求的设备拆分，保留由 Linux 或 VPS 自行发起并经 Mac 接收的实测。SSH 登录和报错只说明管理路径。手机的网络类型要在手机上核实。

原会话最后的限制发生在取得登记锁及读取网状对端时。17:40 家庭 Linux 独立测得普通网络正常、生产代理和 OpenAI 短暂同时失败，17:44 已恢复。此时日常 SSH 仍等不到家庭端标识。手机日志覆盖不完整。两条管理路径、各端业务和应用层须分别判定。

**最新接续**　[第十八轮](49_three_device_repair_report.md#第十八轮)已确认手机新配置、生产 TUN 下载、经现用中继的日常双跳登录和 Mac 已保存的规则。独立管理和经中继取得的身份基准分别验收。日常路径通过后，独立管理出现恢复证据才复核缺失的独立身份。若[第十三轮](49_three_device_repair_report.md#第十三轮)的积压复发，先看家庭本机 SSH 的应答、VPS 回环转发和同一隧道的发送队列、已确认字节、重传及实际使用者。仅凭积压与标识超时不改 VPS 参数或家庭生产代理。单次中断授权不能沿用。

## 开始前先确认执行位置

1. 使用本人 Mac 工作区，核对当前时间、工作树、同一任务的最后报告和其他执行者是否仍有操作。只保留一个写入者。旧窗口显示活动或一条空的进行中记录，都不足以证明它正在执行命令或已经退出。先查前次操作结果，遇到并发修改停止该对象。
2. 用现有受管入口确认中央登记与 SSH 派生一致、可取得登记锁、独立对端身份可验证，再以真实新登录和有时效的业务回执证明权限。区分本地拒绝、路径不受信、缺少回执、网络超时、主机身份、认证和远端命令错误。不要更改卷权限或用历史地址尝试连接。
3. 本机外置卷祖先允许组写，直接从工作树加载备用 SSH 生成器会被拒。经安装回执、启动项、完整发布摘要和文件清单核验后，可调用已安装包中的只读验证器。用当前登记中公钥文件的父目录定位本代说明，核对同目录提案与登记相等。多份历史说明不能按时间挑选。禁止绕过路径检查、修改锁或运行维护协调器的采用流程。

### 在本机重复验证的入口

以下为 Mac 项目根目录的按需命令。先读最新回执，同代同一事件已通过的项目不重跑。18:06–18:10 已完成下列两项，见[第十轮](49_three_device_repair_report.md#第十轮)。

只需核实家庭业务时用 `/usr/bin/python3 -I -B scripts/stability_home_check.py --diagnose --save`，检查家庭绑定、各轮字段和判定。业务故障需要 VPS 同期对照时，用 `/usr/bin/python3 -I -B scripts/compare_network_paths_macos.py`。第十一轮起只采家庭 Linux 与现役 VPS，不发起 Mac 本地网站探测。历史回执的 Mac 列仅保留追溯。若还需对照管理登录，可加 `--compare-management`，分列独立入口和中继的真实角色及结果。命令退出码只表示请求的检查是否全部通过，不作为家庭故障分类。生产传输失败时现有探测可能触发受管的临时隔离测试。只有故障重现或代际变化且需要分族时才用 `--review-families`。不把隔离探测用作正式换机证据。

日常 SSH 再次失效且独立入口仍可用，按[登记说明](vps_registry.md)与[回程验收](37_backup_ssh_recovery_plan.md)分段核实。先读[第十四轮](49_three_device_repair_report.md#第十四轮)和后续结果。需要区分验收子步骤时，从本项目根目录执行一次 `/usr/bin/python3 -I -B scripts/verify_backup_path_macos.py`。它通过独立进程校验受管安装，从核准的安装包导入回程验证逻辑，只分派 `verify`。前后复核登记、采用候选和程序版本。日志只含固定检查项、耗时和失败类别。只有整体 `verified` 才能验收。失败时 `passed` 保留已完成的分项，`failed` 标识首个已知失败。缺失项不能计为通过或逐项失败。主机身份失败时停止后续连接。初始公用字段读取和隧道状态查询仍可能只得到受管模块返回的未确认类别。

下面是受管命令行的原始入口，适用于只需整体结果时。两种入口按需选一种，不在同一条件下接连运行。每次完整核验会新建数次真实连接，失败时 doctor 可保存本机脱敏记录。安装版本和工作树的 Linux 辅助程序可以有差异，不从两套程序混合组装。安装校验失败即停止该路。

```bash
/usr/bin/python3 -I -B - <<'PY'
import json, os, subprocess, sys
from pathlib import Path
os.umask(0o077)
sys.path.insert(0, str(Path("scripts").resolve()))
from install_rotation_maintenance import installed_entry
from lib import vps_registry as reg
try:
    base = installed_entry().parent
    entry, revision = reg.load()
    directory = Path(entry["known_hosts_file"]).parent
    spec = directory / "backup-adoption-spec.json"
    if reg.decode(reg.read_public(directory / "proposed-vps.json")) != entry:
        raise ValueError
    if set(json.loads(reg.read_public(spec))) != {"sshd_config", "account_home", "service", "expected_sha256"}:
        raise ValueError
    result = subprocess.run([sys.executable, "-I", "-B", str(base / "rotate_backup_ssh.py"),
                             "verify", "--expected-sha256", revision, "--vps-spec", str(spec)],
                            stdin=subprocess.DEVNULL, capture_output=True, timeout=300)
    outcome = json.loads(result.stdout)
    if reg.load() != (entry, revision) or installed_entry().parent != base:
        raise ValueError
    if result.returncode or outcome.get("status") != "verified":
        stages = {"LOCAL_ROTATION_LOCK", "CURRENT_REGISTRATION", "VPS_SPEC_READ",
                  "LINUX_PUBLIC_INPUTS", "MANAGEMENT_SNAPSHOT", "TRANSPORT_ACCEPTANCE"}
        stage = outcome.get("stage")
        categories = {s + "_UNCONFIRMED" for s in stages} | {
            "ENTRY_NOT_CURRENT", "IDENTITY", "DOCTOR_TWO_HOP", "PHYSICAL_ROUTE", "LINUX_VERIFY",
            "LINUX_IDENTITY", "LINUX_OPERATION_UNCONFIRMED", "LINUX_SOCKET_NOT_VERIFIED"}
        category = outcome.get("category")
        print({"stage": stage if stage in stages else "unknown",
               "category": category if category in categories else "unknown",
               "details": "unconfirmed"})
        sys.exit(1)
    checks = {key: outcome.get(key) == "verified" for key in
              ("status", "linux_tunnel", "mac_daily_login", "vps_account_listener")}
    checks["independent"] = outcome.get("identity_baseline") == "independent_management"
    checks["physical"] = outcome.get("route") == "physical-direct"
    print(checks)
    sys.exit(0 if result.returncode == 0 and all(checks.values()) else 1)
except Exception:
    sys.exit("verification unconfirmed")
PY
```

## 处理顺序和验收

| 顺序 | 需回答的问题 | 实施依据与实机验收 |
|---|---|---|
| 1　管理回程 | Tailscale 可登录时，经 VPS 的日常登录卡在哪一段？ | 核对独立 Linux 身份基线、VPS 受限账户与仅回环监听、Linux 反向服务实际进程和物理连接。对照家庭本机与 VPS 转发端的 SSH 应答，使用严格主机校验的全新日常登录核对主机、用户、根盘和实际路径。逐跳记录认证、命令、清理。只有监听或进程存活不能验收。 |
| 2　家庭 Linux | 代理传输、地址族、DNS、路由和模型流是否存在独立缺陷？ | 通过独立回程核对已采用代际、服务前后绑定、TUN、物理回程、普通网络、两族入口、出口、API 和 ChatGPT 的 DNS、连接、TLS、首字节及响应。复现时才追加隔离分族和故障分钟对照。只在同代、重复对照支持时修对应字段。配置更新后复核实际加载和多次同路径业务，保留 SSH 回程。 |
| 3　Mac | Shadowrocket 自身配置是否正确？ | 仅查所选配置、与登记相符的导出、规则顺序、加载状态和本机回环绑定。只有可归属给目标应用和出站的证据才验收实际采用。未取得时留待核实。不用公司网络连通性评分或外推。确认配置偏差才更新对应项。备用 sing-box CLI 单独记账，禁止再启 TUN 或接管系统代理。 |
| 4　iPhone | 关闭错误之后能否恢复同类查询和真实请求？ | 由执行者按手机镜像指引核对试用项、核心、计时、初始接口及新增日志。按运行周期去重，区分 A、AAAA、HTTPS 记录、别名链和网页请求。检查稳定网络超时、切换后连续失败时长、IPv6 无路由及回退。复用已完成的往返测试。必要且获准时才重测或换独立候选，保留原项并恢复进入本轮时的网络，核验接口、计时、流量和实际 HTTPS。 |
| 5　现役 VPS | 有无能解释多端异常的本代配置问题？ | 同窗核实当前服务、监听、资源、入站连接重传增量、队列和服务器自身出站。按请求阶段查因，全机统计不外推到某台设备。只在有可验证收益和反证条件时试一项改动。无收益或回程恶化即按已核验前像恢复。 |

先看各端同一故障分钟的证据。每次按**只读排查 → 先写诊断 → 最小修复 → 复测并记结果**推进。报告先列观察、假设与反证、字段与对象、权限、前像、验收和回退。允许的变更须从已采用登记派生，校验实际目标版本和格式，确认备份可用、没有并发变化、独立管理仍在。分别记录生成、写入、选中、加载、回归。故障加重时只撤销本轮未漂移的改动，再验恢复。证据不足时保留现状，列出可区别原因的下一项检查。

## 操作边界和结束条件

- 原生 Goal 只安排执行。远端写入、服务中断、部署、系统网络切换或恢复须有相应的当次授权。不得启动 Linux Codex、app-server 或无关任务。当前若出现机主防护规则命中的实例，按全局规则处理。保留 Tailscale、SSH、业务和其他会话。禁止降低 TLS、SSH 或目录校验。
- 家庭实证达到[维护计划](40_global_node_maintenance.md)的正式判据才交[唯一维护入口](41_global_node_goal_prompt.md)。保留订单和旧机锁。不另行下单、删机、迁移或用换机流程强制切族。不得将管理失联、手机切网或公司网络异常作为采购依据。
- 公开文档只写脱敏状态。敏感材料保留在受保护位置，临时目录 0700、文件 0600，清理本轮临时原文。不暂存、不提交、不推送。按改动范围做静态检查、隔离测试和实机复验。
- 每项对照写明已修复并实测、已验证无需改动、已准备待采用、仍失败或证据不足。未确认的错误不计为已修复。短请求、后台自动化 GET 500 与真实模型长流分列。不能为补样唤醒 Linux Codex。保留真实业务未验项，不能用脚本通过或一次恢复宣告全部完成。
- 相同前提下重复失败继承原次数，最迟第三次换可区分原因的方法。只剩外部条件才保留断点、恢复条件和下一动作，按原生状态规则处理。实际需要的配置已采用、受影响路径和管理回程复验通过、剩余业务验收有证据后才能关闭目标。
