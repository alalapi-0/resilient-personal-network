# 新 VPS：加密凭据与分阶段接入

本流程用于一台尚未部署 Xray 的新 Ubuntu/systemd VPS。它不覆盖或迁移旧节点，不切换 Mac 或 Linux 的现有网络。先验证新节点，再按所有者指定的顺序接入 Linux 和 Mac；客户端启用需要相应授权。

## 管理连接与安装包

首次管理连接应通过已登录云控制台独立确认主机公钥指纹。仅在 SSH 连接内再次读取同一指纹不属于独立确认。控制台难以登录时，可经已由所有者建立的 SSH 连接向服务器本地终端显示非秘密校验标记及公钥指纹，再在云控制台实际读取核对。核对后固定主机记录。

项目 SSH 默认采用 `personal-strict`，需要显式绝对路径 `SSH_IDENTITY_FILE`。此模式隔离用户 SSH 配置和 ambient agent，禁止转发、密码、askpass、连接复用和自动接收主机密钥。可通过 `SSH_KNOWN_HOSTS_FILE` 指定已有信任记录；Mac 可设 `SSH_KEYCHAIN_MODE=macos` 使用已保存的个人密钥密码。`SSH_SECURITY_MODE=legacy` 仅供原有明确管理的兼容流程，不能用于本流程。

从 [Xray 官方发行页](https://github.com/XTLS/Xray-core/releases) 选择固定版本，校验官方摘要。部署器拒绝 `latest`，在解包和执行前再次比较 SHA-256，仅提取确定的 Linux 可执行文件，不执行下载的安装脚本。

## 服务端

先经严格 SSH 上传经过审查的代码、两个占位模板和已校验的发行 ZIP，全部不含真实连接凭据。下列命令运行在 VPS 上：

```bash
bash scripts/provision_secure_vps.sh preflight
# NODE_HOST、NODE_NAME、XRAY_SERVER_NAME 由受控调用方传入环境。
bash scripts/provision_secure_vps.sh apply \
  --archive /absolute/verified-release.zip \
  --sha256 '<official-archive-sha256>' \
  --version '<fixed-release-tag>' \
  --server-template templates/xray_server_vless_reality.json.template \
  --unit-template templates/rpn-xray.service.template
```

`preflight` 只检查。`apply` 只接受首次安装，在服务器内生成新的独立节点凭据，经管道交给 `systemd-creds` 加密。持久文件位于 `/etc/credstore.encrypted/`，服务读取 systemd 提供的受保护内存凭据目录。服务身份为 `rpn-xray`，只保留绑定监听端口所需能力，没有 `CAP_NET_ADMIN`，不输出访问记录或可能含凭据的诊断内容。主机密钥加密保护静态文件，但不能抵御已经取得该 VPS root 权限的攻击者，不能把它描述为独立硬件保险箱。

应用前进行加密往返校验、unit 校验、同一凭据边界内的 Xray 配置检查，再启动并启用服务。程序不会改 SSH 或防火墙；操作者应先保存非秘密预像，再只放行所需 SSH 和节点 TCP 端口。确认个人公钥登录成功后，才可进行所授权的 SSH 加固，并在现有管理会话之外验证新连接。

程序拒绝已存在的安装路径、服务或旧 Xray 配置。失败时只清理内容仍与本次写入一致的文件；保留加密恢复材料，不盲目覆盖重试。凭据不可解密或配置校验失败时不启动新服务。后续重新部署或密钥轮换不是这个首次安装入口的隐含功能。

## 客户端与验收

服务端 `export-client` 只允许非终端输出，核对正在运行的安装与服务端字段后导出客户端所需值，不包含 REALITY 私钥。调用方必须用进程管道直接接入 [受保护客户端存储](secure_client_store.md)，不得把输出显示在聊天、终端、普通文件或日志里。

Mac 凭据保存到本项目命名 Keychain 条目。普通配置仍复用现有 AI 优先、大陆与管理网段直连的模板。Linux 需要根据实际服务的凭据存储接口接入；不能把 Mac 上保存的配置算作 Linux 已安装。Mac 由所有者手动导入、手动切换时，保持当前 Shadowrocket 选择与系统代理不变。

```bash
# 只读取本项目指定 Keychain 条目，启动有界的 loopback mixed 测试。
python3 -B scripts/check_secure_node.py '<node-name>'
```

测试配置经 stdin 传入验证器，没有普通配置文件，只有一个指定代理出口，明确通过本地 SOCKS 访问外部服务。必须同时验证出口匹配、代理 DNS、TLS 与 OpenAI HTTP 响应；公司网络直连成功不能代替这些检查。测试关闭自己创建的子进程，不改变系统代理或启动 TUN。OpenAI 401 证明请求到达未登录 API，并不证明账号授权；ChatGPT 403 也不能当作登录成功。

Mac 本地验证器使用 [显式运行时登记](storage_runtime.md)，固定官方程序哈希与版本，不依赖旧外盘或未经登记的 PATH 程序。Linux Codex 的恢复仍遵守所有者网络规则：先验证预期 Linux 出口，再单独恢复桌面和 RemoteControl，不能自动恢复无关任务。

参考：[systemd 凭据](https://www.freedesktop.org/software/systemd/man/latest/systemd-creds.html)、[sing-box stdin 配置读取源码](https://github.com/SagerNet/sing-box/blob/v1.12.3/cmd/sing-box/cmd_run.go)。
