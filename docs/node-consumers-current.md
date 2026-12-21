# 节点消费者与设备交付

2026 年 11 月 20 日在 Mac 实机核对。管理登记、设备上的代理、转发 SSH 和离线设备的导入文件分别记录。中央登记经 checked loader 核对后，IPv4 与本次新机代理地址相同。

| 消费者 | 当前来源与采用证据 |
| --- | --- |
| Mac Shadowrocket、Mac / 家庭 Linux 巡检 | 已有新机的实机出口和正式巡检回执。[代理采用记录](39_home_proxy_and_vultr_candidate.md) |
| Mac 的 RPR、LeafLoom、编辑器 SSH | RPR 的受信 doctor 从当前登记生成并校验不可变发布。现场通过 `current_backup_config()` 逐项核对运行时、目标、身份引用和主机公钥，再通过 `verify_primary()` 核对实际 OpenSSH 配置，包括日常主路 `lab-linux`、编辑器 `lab-linux-cursor` 及通往 Tailscale 的备路。LeafLoom 的 Linux runner 入口使用 `lab-linux`。注册名 `lab-root` 单独由 Codex RemoteControl 处理。 |
| 全局 Codex 指引 | 已部署的个人 `~/.codex/AGENTS.md` 指向中央 `current-vps.json`、派生 SSH 别名 `rpn-vps`，以及 Linux 的 `/etc/resilient-personal-network/linux-node.json`。节点未写入个人指令。 |
| Mac 原生 Keychain 和 CLI 隔离验证 | 从新机受信 SSH 导出当前节点后写入本项目的 Keychain，并读回核对。无参数运行 `scripts/check_secure_node.py` 会从当前发布读取 Keychain 项引用。Mac 注册的 sing-box 1.12.3 在独立回环 mixed 模式实测出口匹配、代理内 DNS 正常、OpenAI API 未登录返回 401、ChatGPT 返回 200。 |
| iPhone sing-box MT | 在之前交付的 1.14.4 配置上保留 TUN、DNS、国内分流和内联规则集，用新机凭据派生 IPv4、IPv6 两份文件。二者均经已认证的新机实际 sing-box 1.14.4 执行 `check -c stdin`。尚无手机端导入、家庭 Wi‑Fi 或蜂窝网络回执。 |
| Windows v2rayN、Android v2rayNG、Shadowrocket 的节点导入 | 两条私有 VLESS 链接分别使用同一新机的 IPv4、IPv6。生成时核对实际业务端口、地址、UUID、Vision 和 REALITY 参数；含 IPv6 字面量的 URI 使用方括号。Windows / Android 设备未取得可操作的受管入口。 |
| LANFileShare 独立文件中继 | Mac 的正式 visitor 在 launchd 中已登记，检查时为 `not running`、上次退出 65。已安装的公开 relay 资格于 2026-10-28 到期。其 IPv4 经精确比较，既不属于此次退役实例，也不属于新机。该业务沿用自己的 STCP、中继身份、证书签发和受控采用流程。 |
| 其他工作区 | 扫描七个 Git 项目的跟踪文件与未忽略的工作区源码/配置，并核对另一个非 Git 工具目录的 237 个代码/配置文件；没有检出此次退役 VPS 的完整 IPv4 字面量。抽查的 Mac 用户 SSH、常用部署配置、Codex 配置与个人技能文本也没有该旧地址。这些检查覆盖所列路径；归档、凭据、历史备份以及未经识别的设备应用不在扫描范围。 |

## 本机导入文件

Finder 的「前往文件夹」输入 `~/Library/Application Support/resilient-personal-network/device-profiles/current/`。该入口以原子方式切换到已完成校验的本地发布。目录 0700，所有文件 0600。

| 文件 | 用途 |
| --- | --- |
| `iphone-singbox-ipv4.json`、`iphone-singbox-ipv6.json` | iPhone sing-box MT 导入所选地址族的整份配置 |
| `vless-ipv4.txt`、`vless-ipv6.txt` | 读取本机对应文件中的单行节点链接，供兼容 VLESS/REALITY 的客户端原生导入 |
| `client-reference.json` | Mac 诊断工具解析当前 Keychain 引用时使用；不用导入设备 |

首次给尚未配置自动设备管理的手机或其他终端采用时，需要通过本人的受信本地传输方式导入。项目不公开托管带凭据的订阅。实际核对手机时，在家中 Wi‑Fi、蜂窝各新建一个请求，分别记录出口是否匹配。

## 换机时刷新

Mac 使用新机已经独立核准的主机公钥，通过严格 SSH 从活动服务进程对应的 systemd 凭据派生本代客户端。以后保持稳定目录，各代注册文件只作为参数传入。可以从已有的合格私有手机配置初始化。已有发布时，工具从上次采用的手机策略派生。

```bash
/usr/bin/python3 -I -B scripts/refresh_device_profiles.py \
  --candidate "${RPN_APPROVED_CANDIDATE:?本代已核准的私有双栈登记}"
/usr/bin/python3 -I -B scripts/check_secure_node.py
```

若在中央管理登记提交前准备配置，显式提供 `--registration` 对应本代已核准的私有六字段 VPS 登记。首次运行提供 `--phone-base` 指向之前使用的私有 iPhone sing-box MT 配置文件。源登记、活动凭据、目标核心或文件核对失败时，当前发布指针保持原位。旧代受保护的导出和验收历史保留。

## 仓库外的默认配置与旧维护命令

2026-11-20 在已采用的 Mac 上检查了环境、被 Git 忽略的本地配置和已注册任务。仓库根目录没有 `.env`，当前进程没有设置节点地址或旧服务端配置覆盖项。`configs/server/` 和 `nodes/` 仅有占位文件。`configs/client/` 保留四份带日期的旧配置（权限均为 0600），通用文件名没有指向这些文件。日常导出从上文的 `device-profiles/current/` 取用。仓库示例和独立 Xray 导出命令已去掉旧节点显示名称默认值。

- Mac 上已经注册的巡检及轮换两个 launchd 任务，实查均未在 plist 中写入历史端点，也未引用旧的仓库配置目录或 `.env`。
- 已采用受保护客户端发布的 Mac 执行旧 Xray 远程维护会在 SSH、网络探测或远程写入前退出。旧剪贴板复制、Windows 链接生成和 Windows 打包在依赖默认输入时同样退出，并指向本文。用于独立旧格式转换时须显式给出链接和对应服务端文件。
- 实机传入占位主机调用旧抓取和健康检查，并调用上述三个本地默认入口，五项均在保护检查处退出。占位环境的九个客户端产物通过生成和校验。此 Mac 未安装 PowerShell 或 ShellCheck；PowerShell 的显式标签要求已做源码核对，未做 Windows 运行验收。
