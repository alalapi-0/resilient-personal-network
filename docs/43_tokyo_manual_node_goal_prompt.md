# 东京手动新机接入 · Goal / Loop 启动指令

```text
/goal
把所有者指定的东京手动 VPS 部署为新的 VPN 节点，并完成 Mac、家庭 Linux、管理 SSH 和双端同步项目的配置迁移；按 docs/42_tokyo_manual_node_plan.md 验收，通过后收束。

/loop
监督同一任务，沿用本仓库维护入口持续推进并接续断点，验收通过后收束。

在 /Users/alalapi/PycharmProjects/resilient-personal-network 执行。先读 docs/42_tokyo_manual_node_plan.md 和 docs/31_secure_new_node.md。
东京实例以所有者已给出的地址为准，真实节点参数只留在受保护位置，不写入仓库。
自动创建流程本轮只保留分析，不改购买与部署代码。不删除大阪旧机。
新节点未验收前，不切换 Mac 和家庭 Linux 的现用代理。
双端同步只改 lan-file-share 自己的采用配置，不把中继逻辑搬进本仓库。
每轮可交付变更后同步到该仓库的 GitHub main：该提交的提交，凭据和忽略文件不提交；不是本轮新改但可安全公开的既有变更一并交付。推送后核对远端 main。
```
