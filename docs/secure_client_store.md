# 内存派生与客户端凭据存储

`scripts/lib/secure_client.py` 接收新节点服务端派生的 `rpn.node.v1` JSON。输入只通过受保护的管道传递，不在参数、shell 历史、日志、普通 JSON 文件或备份里保存。它复用仓库的 sing-box、Shadowrocket 与 VLESS 模板，在内存中派生 Mac mixed、Linux TUN、Shadowrocket 配置及链接。

`check` 只检查输入和模板派生，输出固定状态；它不是 sing-box 二进制检查，也不证明网络连通。`save-keychain` 将同一组数据写入 macOS 原生 Keychain 的 `resilient-personal-network` 服务项，账户名为节点名。它不覆盖已有条目、不使用 iCloud 同步、不自动解锁钥匙串，也不调用 shell 传递秘密。钥匙串不可用或拒绝访问时直接失败，没有普通文件降级路径。

这些操作保存的是**待导入的非活动配置**。保存到 Keychain 不表示 Shadowrocket 已导入，不表示 Linux 服务已接收配置，也不表示任一系统已切换。导入、Linux 凭据存储与实际连接要分别验证。此模块不访问剪贴板、不启动客户端、不改变系统代理，也不启动 TUN。

供受控调用方使用的 Python API：

- `derive_profiles(node, mixed_port=2080)`：仅返回内存对象。
- `save_keychain(node)`：保存到新 Keychain 条目，重复条目拒绝覆盖。
- `load_keychain(name)`：读取本项目指定条目到内存，并从节点重新派生当前模板；没有向 stdout 导出的命令。

调用方不得打印返回对象、把它们写入普通文件，或放入进程参数。需要真实连通验证时，使用 `singbox-mixed-test`：它只监听 IPv4 loopback，只有指定 VLESS 出站和经该出站的 DNS，且没有直连、选择器或分流规则。测试应显式指定此本地代理，避免把公司网络直连误当作节点成功。正常 mixed 和 Linux TUN 配置继续沿用仓库的 AI 优先、大陆/管理网段直连策略。

本入口连接 IPv4 VPS，DNS 使用 `ipv4_only`，Mac Shadowrocket 配置按所有者偏好设为 `ipv6 = false`。Linux TUN 仍保留模板的 IPv4/IPv6 双栈捕获，避免缓存或其他来源的 AAAA 目的地址绕过隧道；这不表示 VPS 必须有 IPv6，也不会禁用系统 IPv6。Linux TUN 的 `route_exclude_address` 明确排除 Tailscale 管理网段 `100.64.0.0/10` 和 `fd7a:115c:a1e0::/48`，部署端还须按实际管理路径追加物理局域网段。实际启用 TUN 前仍须验证现有 Shadowrocket 接管和 Linux 管理连接。

离线测试使用占位数据和模拟凭据存储，不读写真实 Keychain：

```bash
python3 -m unittest discover -s tests -p 'test_secure_client.py'
```
