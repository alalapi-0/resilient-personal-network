# 家庭代理故障与 Vultr 候选实例

## 2026-11-20 实测（北京时间）

| 从哪里测 | 结果 | 能说明什么 |
| --- | --- | --- |
| 公司网络上的 Mac | 10:17 巡检成功，代理出口匹配当前登记 | 当时这条入口可用 |
| 家庭 Linux 的物理 Wi-Fi | 网关连续 3 次可达，国内直连 HTTPS 返回 200 | 当时 Wi-Fi 已关联，普通互联网可用 |
| 家庭 Linux 的生产代理 | 10:39 两轮 HTTPS 超时。10:42 再做两轮，提供新解析的目标 IPv4 并保留 TLS 域名校验，经实际 TUN 访问 OpenAI、ChatGPT 和两个中立出口检测站，均在建连阶段超时 | 家庭代理业务故障，单独修复域名解析无法解释全部结果 |
| 家庭 Linux 到当前 VPS | 物理网络直连当前 IPv4 的代理端口和 SSH 端口，各两次均超时。同一 VPS 的 IPv6 SSH 两次完成主机公钥校验，约 233 和 210 毫秒 | 故障集中在家庭到这个实例的 IPv4 路径。VPS 的生产代理只监听 IPv4，现有 IPv6 管理链路无法接管代理流量 |
| 当前 VPS | 10:38 服务端 sing-box 正在运行，自 11 月 18 日启动后自动重启 0 次，检查时存在已建立连接，近 24 小时无内核 OOM 记录 | VPS 在检查时仍能服务部分来源。单凭此项无法判断某个接入网的业务健康 |

现有记录无法定位丢包发生的具体网络，也无法证实攻击。SSH 日志中有无效用户名尝试，核查窗口中未见密码认证成功。对本地 Git 可达历史的路径核查未发现受保护路径内的真实配置被跟踪，检查的客户端文件权限为 0600。单纯保存旧日志不会向公网发布节点信息。客户端沿用旧配置、从外部泄露秘密属于不同情形，本次均未获得指向它们的证据。

Linux Codex 收到正常关窗请求后窗口消失，桌面主进程与其直属 app-server 仍存活。本次未发送终止信号。原 VPS、管理 SSH、家庭代理和客户端登记均未切换。

## 在 Mac 当前用户下配置 Vultr API

1. 登录持有当前实例的 Vultr 账号。2026-11-20 在当前账号的 Chrome 实测入口为 **右上角个人姓名 → Manage User → API Access → API Keys → Create API Key**。也可直接打开 [API Access](https://console.vultr.com/user/apiaccess/)。可命名为 `rpn-mac` 并选择有效期。按下一步先让 Mac 终端等待输入，再从网页复制仅显示一次的新密钥。[Vultr 密钥生成说明](https://docs.vultr.com/platform/iam/organizations/manage-user-api-access/how-to-create-an-api-key-for-a-user)
2. 在 Mac 本机终端运行下面的命令。看到“第 1 次”时，从 Vultr 的 **API Access** 网页复制 API 密钥，粘贴并按回车。看到“第 2 次”时，再粘贴同一份 Vultr API 密钥并按回车。两次输入都隐藏。若以前误存了 Mac 登录密码，两次输入一致后会覆盖旧条目。这个入口只保存到钥匙串，不访问云账号。

   ```bash
   python3 -B "$HOME/PycharmProjects/resilient-personal-network/scripts/vultr_candidate.py" save-api-key
   ```

3. 密钥保存在当前 macOS 用户的钥匙串，可跨项目目录、终端会话复用。创建脚本会查询服务 `rpn.vultr.api` 和当前用户名，其他工具可按同一约定接入。无需 sudo、shell 启动文件或项目内的明文配置。如果账户限制了 API 来源，在 **Access Control** 核对实际 API 请求的公网出口。单一 IPv4 的前缀是 /32，单一 IPv6 是 /128；切换网络后出口可能改变。[Vultr 访问控制](https://docs.vultr.com/platform/other/api/manage-api-access-control)

## 创建与对账

在仓库根目录使用 macOS 的 Python 3。先执行只读预演：

```bash
python3 -B scripts/vultr_candidate.py plan
```

它使用中央登记查找同账号下匹配的运行实例，核实日本地区、原套餐、当地标价与库存、全新 Ubuntu LTS 公共镜像，以及账号中唯一匹配当前 Mac 登记身份的 SSH 公钥。SSH 公钥用于实例首次启动时授权登录，云 API 密钥用于查询和创建实例。当前入口支持数值 IP 登记，域名登记会返回 `registry_numeric_endpoint_required`。

本次授权是一台同区同套餐、约每月 6 美元的候选，保留原机。核对预演的实际月价后，用本次报价摘要提交；结果不明只做对账：

```bash
python3 -B scripts/vultr_candidate.py create --expected-quote 'QUOTE_FROM_PLAN'
python3 -B scripts/vultr_candidate.py reconcile
```

将 `QUOTE_FROM_PLAN` 替换为预演输出的 `quote`。提交前程序在用户私有目录持久保存订单标记。调用结果不明时，同一个本地回执阻止重复发单。对账核对同一订单及云端运行和分配地址状态。另行付费的选项未启用。[Vultr 实例创建说明](https://docs.vultr.com/products/compute/instances/cloud-compute/provisioning)

## 家庭网络验收与本次进度

候选申请公网 IPv4 和 IPv6。实际部署需独立核对新机 SSH 主机公钥，并从家庭 Linux 的物理网络分别测试两个地址族到候选的真实业务入口。单独验证服务端监听和防火墙覆盖两个地址族，再用隔离客户端分别核对代理出口、DNS、OpenAI HTTPS 和国内直连；保持 TLS 校验。手机蜂窝与家庭 Wi-Fi 各自验收。一次管理 SSH 登录、云端分配了 IPv6 或公司 Mac 出口成功，都不足以替代这些结果。验收通过后另行决定生产采用，按[全局登记迁移说明](vps_registry.md)同步主机信任、管理 SSH 与设备配置。

首次运行 `plan` 时返回 `credential_unavailable`。所有者在 Mac 钥匙串覆盖密钥后，已使用该条目通过 Vultr 账号的只读验证。下单前从账号实时匹配了旧实例所在的大阪地区、同款 `vhp-1c-1gb-amd` 套餐，以及唯一一把与 Mac 登记身份相符的 SSH 公钥。

**11 月 20 日 11:19（北京时间）实购验收。** 创建接口接受了一笔订单，使用全新 Ubuntu 24.04 LTS x64 公共镜像，请求中选入上述 Mac SSH 公钥。大阪当地基础报价为每月 6 美元、每小时 0.008 美元。根据本笔订单独有的标记和本地回执，从云账号查回一台候选，状态为 `active / running / ok`，公网 IPv4、IPv6 均已分配。同次读回确认原实例仍为 `active / running`。当前生产登记继续指向旧机。

11:20:27，从家庭 Linux 绑定物理 Wi-Fi 并核实源地址后，连接新机的标准 SSH 端口。IPv4、IPv6 首次均收到 SSH 协议标识，从连接到收到标识分别耗时 509 和 527 毫秒，每个地址族各测一次。

### 新机身份与 Mac 公钥登录

从订单回执核对唯一候选及两族地址后，Mac 先扫描 ED25519 公钥。随后在已登录的 Vultr 控制台打开同一候选的 **View Console**，在该机 tty 直接读取主机公钥，逐字节对应的 SHA-256 指纹比对成功。退出带外会话后，Mac 将已核准的公钥保存到该候选独立的私有信任文件，使用当前登记的 Mac 私钥以及严格主机公钥校验新建 SSH 连接。实际登录的用户为 root，系统是 Ubuntu 24.04 amd64。候选端点、信任文件和 SSH 配置由订单及原登记派生。

11:28 再次确认家中 Linux 的生产代理无法访问 OpenAI。按所有者对本次事故的明确授权，核实身份后分别向原 Codex 桌面及其直属 app-server 定向发送 SIGTERM。11:28:40 两个原进程均已退出。Mac 的 Shadowrocket 导入及连接由所有者自行操作。

### 候选代理与家庭双栈实测

新机在安装前保存了本次部署路径与防火墙前像。两个归档与官方固定版本的 SHA-256 匹配。最终运行后端为 sing-box 1.14.4，服务已启用、已启动，IPv4、IPv6 的业务监听均已核实归属；UFW 各新增一条业务 TCP 入站规则。加密凭据存放在新机系统凭据库。防火墙前像与本次规则回执保存在新机的 `/root/.local/share/rpn-candidate-deploy/`，切换后端时保存的候选原单元与状态在 `/var/lib/resilient-personal-network/backend-recovery/`。

家庭 Linux 使用实际安装的 sing-box 1.13.14，在生产切换前分别启动两个有界的本地代理测试，逐个绑定无线物理接口和候选实例的指定地址族。每个测试只含一个 VLESS 出口，并确认了测试进程的本地监听与实际远端连接。两次测试进程均已清理。

| 家庭到候选的实际传输 | HTTPS 出口核对 | OpenAI API | ChatGPT |
| --- | --- | --- | --- |
| IPv4 | HTTP 200，公网出口匹配候选 | TLS 通过，未登录返回 401 | TLS 通过，HTTP 200 |
| IPv6 | HTTP 200，公网出口匹配候选 | TLS 通过，未登录返回 401 | TLS 通过，HTTP 200 |

两行的地址族描述家庭到代理的入口；两次出口核对都使用返回 IPv4 的观察站。没有使用 OpenAI 账号凭据。后续换机可运行 [家庭隔离验收](../scripts/check_home_candidate.py)，从已核准的新机管理连接将客户端导出直接经 stdin 交给它。业务端口取自服务端导出的节点，双地址由订单记录取得。

Mac 从同一份受保护导出生成 IPv4、IPv6 节点链接和各自的分流配置，分别核对地址族、REALITY 字段和规则引用。目录权限为 0700，五个文件权限均为 0600，随附中文导入说明。真实交付文件在 Mac 私有目录中。[手动配置导出入口](../scripts/export_candidate_shadowrocket.py)

### 家庭 Linux 正式采用

已在家庭 Linux 的 Secret Service 分别保存并校验同一候选的 IPv4、IPv6 生产配置。现有管理反向隧道继续使用旧机。生产配置保留它的物理网络回程，另为候选的两个地址设置 TUN 排除项。正式事务先留存旧登记，再尝试 IPv6；启用时验证失败则尝试同一新机的 IPv4。如果新建管理连接无法确认、或两族均失败，事务恢复前像。成功启用后，当前登记选择已通过验收的一个地址族；这次切换时的回退逻辑没有安装成常驻的自动选路任务。

机主在 Mac 本机终端运行本代私有的 `启用家庭Linux代理.command`，根据中文提示向家庭 Linux 的 sudo 输入一次本机登录凭据。管理端随后经全新 SSH 会话核对真实出口、OpenAI 和旧机回程，并等候 Linux 返回 `confirmed-ipv6` 或 `confirmed-ipv4`。阶段状态在 Linux 本人私有的 `~/.local/state/rpn-home-node/<generation>/reply/status`。输入授权之前，网络服务继续使用原登记。[预备入口](../scripts/stage_home_linux_node.py) · [生产事务](../scripts/adopt_home_linux_node.py) · [Mac 认证与外部复核](../scripts/finish_home_linux_node.py)

**11 月 20 日正式切换完成。** 机主完成 sudo 认证后，启动器经独立管理连接取得 `confirmed-ipv6`，同步了 Linux 的巡检出口期望，正式巡检返回 `egress_match`。[巡检刷新与回退入口](../scripts/refresh_home_patrol.py)

北京时间 12:57，Mac 经旧 VPS 新建 SSH 会话登录家庭 Linux，再次读回 `confirmed-ipv6` 和活动的网络服务。在家庭 Linux 普通用户的生产网络上，出口 HTTPS 返回 200 并匹配新机，OpenAI API 返回未登录的 401，ChatGPT 和国内 HTTPS 对照均返回 200。四次请求都通过了 TLS 校验。生产采用的是家庭到新机的 IPv6 入口，出口观察站返回的是新机公网 IPv4。

12:57:46 只读复核时，巡检期望已指向新机。切换后经正式服务入口触发的 12:56:30 样本为 `healthy / egress_match`，首次探测通过。半小时计时器处于 `active` 且 `enabled`，上次自然触发为 12:45，下次计划为 13:15（北京时间）。

### Mac Shadowrocket 导入验收

11 月 20 日 13:20（北京时间），按机主随后授权，在这台 Mac 上分别向 Shadowrocket 的原生节点导入接口交付两条单行 VLESS 链接，再通过「配置 → 导入…」逐份打开对应的 `.conf`。导入前已核对两条链接的地址族、Vision 和 REALITY 参数，以及规则对各自节点的名称引用。应用首页「本地节点」列出了 IPv4、IPv6 两个新节点，「配置 → 本地文件」列出了两份同地址族的分流配置，各出现一次。

导入后，首页的「使用节点」仍指向原节点。应用记录中的选中节点标识及现用配置文件名均与导入前一致，macOS 报告 VPN 持续连接，连接起始标记相同。Mac 新节点的实际出口留待机主切换后验证。手动切换时，在「本地节点」选择所需地址族，并在「配置 → 本地文件」使用相同后缀的 `IPv4-rules.conf` 或 `IPv6-rules.conf`。

**11 月 20 日 14:01，Mac 正式采用新机 IPv4。** 13:52 核实时，首页已选新 IPv4 节点，正在使用的配置仍将代理组指向 11 月 18 日的旧节点。通过系统 HTTPS 代理向 IPinfo 和 ipify 新建请求，两次均返回旧出口。经机主确认，在「配置 → 本地文件」对配套的 IPv4 规则执行「使用配置」。随后读回的活动节点和规则均匹配新机。两个出口服务都返回新机 IPv4，刷新机主原有的 Chrome IPinfo 标签页也显示同一出口。OpenAI API 未登录请求返回 401，ChatGPT 首页返回 200，TLS 校验通过。旧节点及其规则保留用于回退。

Mac 巡检现按本次核准登记中的代理 IPv4 比对出口，管理 VPS 登记继续指向原来的 SSH 中转。14:04:31，重新加载的正式 LaunchAgent 首次探测即返回 `healthy / egress_match`，每小时 17、47 分的日历调度仍已注册。Mac 另用日常 `ssh lab-linux` 新建会话，核对了家庭主机身份。[下次刷新巡检期望的命令](proxy-patrol.md#部署暂停与移除)
