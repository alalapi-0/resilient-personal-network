# Linux 新节点接入

本入口用于已经安装 `linux-agent-bootstrap` 的既有 Linux 主机。它保留已审核的主机身份、路由和 sing-box 检查，不覆盖 bootstrap 源码，不读取或覆盖旧 keyring 项。它不会打开 Codex，也不会恢复项目任务。

## 准备独立凭据

先从已验证的新 VPS 派生 Linux sing-box 配置，保留双栈 TUN 捕获、IPv4 DNS 策略和 Tailscale 排除项。源配置必须包含 `100.64.0.0/10` 与 `fd7a:115c:a1e0::/48`；原有 helper 继续添加实际 LAN 前缀。不能用删除 IPv6 TUN 捕获来替代 IPv4 出口选择。

计算源对象的规范 JSON SHA256：按 key 排序、紧凑分隔符、UTF-8、尾部一个换行；只在内存中计算。安装时还必须登记实际 bootstrap 源码、sing-box 二进制和候选 adapter 的 SHA256。

作为 Linux 桌面所有者执行 `scripts/lib/linux_node_runtime.py store`，参数为 `--username`、`--profile`、`--bootstrap-sha256`、`--binary-sha256`、`--config-sha256`，真实配置仅从受保护的 stdin 管道进入。凭据位于 SecretService 的独立 `project=resilient-personal-network, kind=network, profile=<node-name>` 项。已有同名项、锁定集合、模糊匹配或身份不符均拒绝，不能自动解锁或降级到文件。profile 名由本次任务独占；并发创建相同 keyring 属性不受这个入口授权。

保存并校验 keyring 不代表网络已经切换。不得把传输 JSON 显示到终端、聊天、日志或写入普通文件。

## 一次授权激活

在 Root 独立审查候选后，把无凭据的源码传到 Linux，确认真实文件哈希，再由所有者在自己的终端输入 sudo 密码运行 `scripts/activate_linux_node.py --apply`。参数还包括：

- `--runtime-source`：已审核 adapter 的绝对路径。
- `--runtime-sha256`：该源码的审核哈希。
- 前述 username、profile、bootstrap/binary/config 哈希。
- `--management-peer`：当前管理端的 Tailscale 地址。
- `--closed-desktop-pid` 与 `--closed-app-server-pid`：本次故障中已经核实归属并退出的桌面及其 app-server 的精确进程 ID。安装前、重启前和重启后都要求这两个进程不存在；PID 被复用也会停止操作，交由人工核实。检查不会停止任何进程，独立 CLI daemon 保持不变。

安装器在任何服务变更前核对原 helper 的真实路径、root 所有权、权限、哈希以及主机身份；通过同一 helper 适配源配置，并使用实际 sing-box 从 stdin 执行 check。配置始终只存在于 keyring 和进程内存。

首次安装只允许新增：

- `/usr/local/lib/resilient-personal-network-linux/linux_node_runtime.py`
- `/etc/resilient-personal-network/linux-node.json`（仅非秘密登记信息）
- `linux-agent-network.service.d/50-rpn-node.conf`
- `/var/lib/resilient-personal-network-linux/`（非秘密预像及结果）

任何这些自有安装位置已经存在都会拒绝盲目重装。完整原 unit 组合、现有 drop-in、enablement 和进程状态先被记录。原 `20-lan-routes.conf` 等 drop-in 保留。新 drop-in 只更换 ExecStart 和禁用 core dump；不更改原重试策略，不停止 SSH 或 Tailscale。

安装后再次 check，才执行一次人工授权的网络服务 restart。安装器检查服务活动状态、管理路由继续使用 tailscale0、出口匹配新节点以及 OpenAI TLS 请求返回未登录的 401。失败时只移除内容仍与本次写入一致的 drop-in 和文件，并恢复原服务行为；原服务本来失败时，恢复原状不等于网络已经修好。加密 keyring 新项和原项都不在自动清理范围内。出现并发变化时停止回滚，保留现场。

安装器成功仍需管理端新建 SSH 连接、确认实际应用路径和任务停止状态。不能把本机路由检查当作外部 SSH 已验证，也不能把 OpenAI 401 当作账号登录成功。Mac 导入与切换是另一步，由所有者手动执行。

## 诊断与测试

新 runtime 将 sing-box 错误流限制在进程内存的小缓冲区，仅输出固定原因类别，例如规则集、端口占用、权限或超时。不会将原始错误或配置写入 journal。

```bash
python3 -B -m unittest discover -s tests -p test_linux_node_runtime.py
```

这些测试使用占位数据和模拟系统调用，不启动 TUN、不连接 keyring、不修改远程服务。实际 helper、SecretService 和网络链路必须在目标 Linux 分阶段验证。
