# 非秘密 VPS 全局登记

Mac 当前账户的唯一实例登记为 `~/Library/Application Support/resilient-personal-network/current-vps.json`；相邻 `ssh-current-vps.conf` 只由登记派生，提供稳定 `rpn-vps` 别名。默认 home 从系统账户数据库解析，不使用环境变量或项目目录。现有 `runtime.json` 仍只登记校验二进制，两者职责不同。

父目录必须由本人预先建立、归当前 UID 所有且为 700。登记、派生和锁文件为 600，拒绝符号链接、硬链接及不安全祖先；系统所有的 sticky 临时祖先只供隔离测试。默认登记操作只在本机进行。原有中央目录及管理身份由所有者提供。显式传入下文的备用 SSH 换机选项时，程序会连接三端并采用候选。登记仅接受以下六个字段，多余字段（包括 UUID、token、密钥内容）一律拒绝：

```json
{"schema":1,"endpoint":"vps.example.invalid","ssh_port":22,"username":"fixture","identity_file":"/ABSOLUTE/ALREADY-EXISTING-IDENTITY","known_hosts_file":"/ABSOLUTE/ALREADY-VERIFIED-KNOWN-HOSTS"}
```

示例均为占位值。实际 identity 与已通过独立可信渠道核验的 known_hosts 必须由本人提供，均须是当前 UID 所有、600、非空的普通文件；登记器只检查文件元数据，不校验公钥来源、不读取私钥、不做 TOFU。DNS 名必须符合安全标签规则，IPv4/IPv6 地址允许，带 scope 的 IPv6 拒绝。SSH 路径允许空格，拒绝换行、控制字符及 token/环境展开字符，防止配置注入。

在仓库根目录，首次从 stdin 输入本人准备的受限 JSON：

```bash
python3 -I scripts/register_vps.py register < /PATH/TO/NONSECRET-REGISTRATION.json
python3 -I scripts/register_vps.py status
```

`status` 和 `show` 仅输出状态、schema、登记 SHA-256 和固定别名，不输出端点、用户名或路径。后续更换实例使用当前登记 SHA 做 CAS，一条命令重生成别名：

```bash
python3 -I scripts/register_vps.py register --expected-sha256 CURRENT_SHA256 < /PATH/TO/NEW-NONSECRET-REGISTRATION.json
```

入口使用同目录 flock 串行化本登记器；不声称防止其他有权写入该目录的进程。先原子提交登记，再原子写派生文件，各自 fsync；两文件不是跨文件原子事务。中断时读取登记的消费者 `scripts.lib.vps_registry.load()` 拒绝不一致；直接 SSH 不读取 JSON，可能仍使用最后生成、带严格公钥 pin 的旧端点，不能声称它也会基于 JSON 拒绝连接。此处没有 Match exec、hook 或后台进程。安装或更新全局 Include 前必须先通过本模块 `load()` / `status` 检验，再核对 `ssh -G` 和真实登录结果；这些采用步骤由调用方执行。后续换 VPS 必须经登记器显式刷新，不支持手工修改 JSON。

若登记已提交而派生写入中断，先对非秘密 `current-vps.json` 取 SHA，再显式恢复：

```bash
shasum -a 256 "$HOME/Library/Application Support/resilient-personal-network/current-vps.json"
python3 -I scripts/register_vps.py recover --expected-sha256 OBSERVED_CURRENT_SHA256
```

恢复只依据当前登记重建派生，不回放旧连接或猜测实例。若登记本身缺失/无效则拒绝恢复，需要本人核实。新登记和恢复均保留 SSH 严格主机校验、独立已知公钥文件、`IdentityAgent none`、`IdentitiesOnly yes`、Keychain，以及禁止 agent forwarding、持久复用和代理跳转等选项。

全局 Include 由所有者另行接入，须置于会抢先设置这些选项的 `Host *` 默认块之前。OpenSSH 对多数选项采用首个值，多个 IdentityFile 还会累加，其他配置或命令行覆盖不属于此入口的保护能力；不要把任意混合配置当作已验收。独立使用派生文件可执行 `ssh -F /ABSOLUTE/ssh-current-vps.conf rpn-vps`。

备用 SSH 的公开派生入口复用 RPR `native/vps_transport_release.py` 的 `prepare()`：调用方先通过本登记模块的 checked `load()` 获取登记与 SHA，再交给准备器生成新的不可变 release；准备器不是第二个端点来源，也不替调用方读取任意未经校验的登记。它复用原批准 manifest/runtime 与 Linux 公钥 pin，替换 VPS 公开端点及公钥引用，生成 transport、SSH 配置与新 adoption manifest，并用原 doctor loader 验证派生一致性。当前该备用生成器仅接受 IPv4 登记；登记器支持 DNS/IPv6 不代表备用 transport 已支持。旧 release 和历史证据保留，不能就地改 IP 后继续使用旧哈希。

新 release 生成后仍须分别采用和验收：VPS 上的受限隧道账户及已有公开身份、反向监听仅回环、Linux 隧道服务使用的新 transport、Mac Include 与 doctor pin，以及独立两跳登录的目标主机/用户/根盘身份。`rpn-vps` 管理登录成功不代表反向隧道已运行；生成 release 也不部署账户或启动服务。2026-11-18 本轮中央别名、受限账户、Linux 隧道、Mac 日常入口与 doctor 已完成上述实际采用，当前结果见 [README 当前阶段](../README.md#2026-11-18-更换节点)。

默认登记操作只提交本地登记及派生文件，并在本机已有备用 doctor 时准备候选。各设备 profile 与 relay 必须另行迁移和做真实连通验收。

## 换机时一并迁移备用 SSH

此处“备用 SSH”沿用早期发布工具的名称。Mac 采用日常角色后，公开的 `ssh lab-linux` 经当前 VPS；`ssh lab-linux-backup` 与 `ssh lab-linux-tailscale` 显式走 Tailscale。只有在工具指定的独立发布配置（`-F`）内，历史名称 `lab-linux-backup` 才表示 VPS 通道。换机时，两台主机的公钥校验、Linux 反向隧道、Mac 的日常别名及其诊断分别验收。

在仓库根目录用 Mac 的 Python 3 执行。先用独立来源核准新 VPS 的主机公钥，准备新的六字段非秘密登记与备用 SSH 采用说明文件，并保留到 lab-root 的独立管理通道。现有 RPR 生成器依赖相邻的 `remote-project-review` 工作副本和已批准的 doctor 安装。基础备用 transport 使用已登记的 IPv4；Linux 反向段可另行采用下文的 IPv6 优先模式。变量指向本机私有文件，示例中的路径均为占位符。

```bash
RPN_NEW_REG=/absolute/path/to/new-registration.json
RPN_SSH_SPEC=/absolute/path/to/backup-adoption-spec.json
RPN_OLD_SHA=$(python3 -I -B scripts/register_vps.py status | python3 -c 'import sys,json; print(json.load(sys.stdin)["sha256"])')
python3 -I -B scripts/register_vps.py register --expected-sha256 "$RPN_OLD_SHA" \
  --backup-vps-spec "$RPN_SSH_SPEC" < "$RPN_NEW_REG"
```

采用说明文件须归当前账户所有，权限为 `0600`。它只包含四个字段。通过受信管理会话找到实际服务当前管理连接的 sshd 主进程和所属 systemd 单元，查明进程使用的 `-f` 配置文件（采用系统默认时为 `/etc/ssh/sshd_config`），并在新 VPS 上对该文件取 SHA-256。已存在的受限账户从账户数据库核实家目录。首次创建时填写所有者批准且尚不存在的专用绝对路径。以下内容为格式示例。

```json
{
  "sshd_config": "/absolute/path/to/active/sshd_config",
  "account_home": "/absolute/path/to/approved/tunnel-account-home",
  "service": "example-ssh.service",
  "expected_sha256": "<新 VPS 当前 sshd 主配置的 SHA-256>"
}
```

项目从 lab-root 当前受管配置和已发布的公钥取得受限用户名、公钥和回环端口。SSH 管理端口来自登记。换机命令先提交登记，再准备不可变候选、检查或采用 VPS 受限账户、更新家中 Linux 的原用户服务、采用 Mac 日常入口，最后从 Mac 新登录并验收。检查输出中的 `backup_ssh.activation.status`，值为 `adopted` 才表示这次换机通过。普通 `register` 仍可用于仅更新本地登记，已有 doctor 时会准备备用候选。已采用新日常角色的 Mac 每次连接都会核对中央登记和已采用版本。换机登记领先于 Mac 采用时，主入口会拒绝连接旧 VPS，请使用下文的续办入口，或通过 `ssh lab-linux-tailscale` 独立管理。

如登记已提交而后续中断，用 `status` 读取**新登记**摘要，以相同候选继续。每种操作都有单独入口。准备阶段会保存受保护的候选和前像；核验阶段不切换服务。

```bash
RPN_CURRENT_SHA=$(python3 -I -B scripts/register_vps.py status | python3 -c 'import sys,json; print(json.load(sys.stdin)["sha256"])')
python3 -I -B scripts/register_vps.py backup-prepare --expected-sha256 "$RPN_CURRENT_SHA"
python3 -I -B scripts/rotate_backup_ssh.py prepare --expected-sha256 "$RPN_CURRENT_SHA" --vps-spec "$RPN_SSH_SPEC"
python3 -I -B scripts/rotate_backup_ssh.py apply --expected-sha256 "$RPN_CURRENT_SHA" --vps-spec "$RPN_SSH_SPEC"
python3 -I -B scripts/rotate_backup_ssh.py verify --expected-sha256 "$RPN_CURRENT_SHA" --vps-spec "$RPN_SSH_SPEC"
```

`backup-status` 只核对本地材料。三端复核及日常 SSH 验收使用上面的 `verify`。并发修改、无法识别的账户和无法核准的主机公钥均需先查明。回退和中断处理见[实施计划](37_backup_ssh_recovery_plan.md)。

## Linux 到 VPS 的反向 SSH 地址族

IPv6 优先只作用于 lab-root 上原用户服务向 VPS 发起的反向 SSH 连接。Mac 的日常入口为 `ssh lab-linux`，VPS 管理入口为 `rpn-vps`，两者均使用已登记的主机公钥。中央登记继续使用相同六字段，无需填写额外 IPv6 地址。准备时经严格校验的管理连接在**当前 VPS** 上查找持有该管理连接本地地址的网络接口，选取唯一符合条件的稳定全局 IPv6，核对 SSH 监听及 ED25519 公钥与登记 pin 一致，再在 Linux 侧验证物理路径。派生材料绑定当前登记与发布摘要。

已采用 IPv6 优先的 Linux 服务，按上节正常换机时先采用并验收新 VPS 的 IPv4 基线，再为该代重新发现并尝试 IPv6。允许的降级须有该代 IPv4 连接和日常登录复核；检查换机结果的 `home_tunnel_family`、`family_adoption`。裸 `register` 只准备候选，正式采用仍走上节入口。旧实例的地址、公钥或回执不能作为新实例的输入。

在 **Mac 仓库根目录**检查、启用或复核，使用当前登记摘要。以下各行是独立操作；`status` 查看当前运行 socket，`prepare` 准备当代材料，`apply` 会切换 Linux 反向隧道并从 Mac 复核日常入口，`verify` 专门验收活动 IPv6 反向连接。

```bash
RPN_CURRENT_SHA=$(python3 -I -B scripts/register_vps.py status | python3 -c 'import json,sys; print(json.load(sys.stdin)["sha256"])')
python3 -I -B scripts/manage_backup_family.py status --expected-sha256 "$RPN_CURRENT_SHA"
python3 -I -B scripts/manage_backup_family.py prepare --expected-sha256 "$RPN_CURRENT_SHA"
python3 -I -B scripts/manage_backup_family.py apply --expected-sha256 "$RPN_CURRENT_SHA"
python3 -I -B scripts/manage_backup_family.py verify --expected-sha256 "$RPN_CURRENT_SHA"
```

同一实例的独立管理通道暂时不可用时，可以在上述命令末尾加 `--via-current-backup`，经已采用的备用 SSH 操作。Linux 本机接管已经准备好的切换和超时回退，Mac 重新登录成功后才确认。完整三端复核也支持 `rotate_backup_ssh.py verify --via-current-backup`，仍需传入当前摘要及该实例的私有说明文件。换新 VPS 的 `rotate_backup_ssh.py apply` 需要独立管理通道。

已确认的服务在**新建或重连**时优先使用物理接口上的 IPv6，连接不可达或 SSH 横幅超时可自动走同一代 IPv4。已建立的会话不会热迁移；公钥不符或协议异常需排查。切换未及时确认时，Linux 本地保护程序按该次回执恢复原 IPv4 入口。人工恢复时先读 `status`，将该次输出中的 `expected` 回执填入下列命令，再核对 `status` 的 `family=ipv4` 及日常登录。回执与中央登记的 SHA 是两个不同的参数。

```bash
RPN_FAMILY_RECEIPT='<本代 status 的 expected 回执>'
python3 -I -B scripts/manage_backup_family.py rollback --expected-sha256 "$RPN_CURRENT_SHA" --receipt "$RPN_FAMILY_RECEIPT"
python3 -I -B scripts/manage_backup_family.py status --expected-sha256 "$RPN_CURRENT_SHA"
```

SSH 选项依据 [OpenSSH ssh_config 官方源码文档](https://github.com/openssh/openssh-portable/blob/master/ssh_config.5)。
