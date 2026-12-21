# 家庭主机恢复与管理 VPS 迁移

## 2026 年 11 月 20 日现场记录

恢复前，Mac 的日常 `ssh lab-linux` 经原 VPS 完成了两次主机认证，doctor 成功执行了家庭 Linux 的登录命令。Mac 的 Tailscale 客户端当时为 `Stopped`。家庭 Linux 的正式代理服务为 `active`，在普通用户生产网络上解析 OpenAI 成功，未登录的 API 请求返回 401，ChatGPT 首页返回 200，两个请求的 TLS 校验均通过。

家庭 Linux 桌面包与先前安装的版本一致，现场最初没有原桌面主进程。通过图形会话已有的用户服务管理器启动该包后，核对到桌面进程和它直属的 app-server。Mac 再次枚举到了原先名为 lab-root 的 RemoteControl 主机，向这个注册标识发起只读原生会话列表请求并取得结果。期间没有向其他会话发消息或恢复任务。

本次迁移复用了已核准的新 VPS 主机公钥、现有 Mac 身份文件及家庭受限隧道的公钥。旧管理登记经 CAS 摘要核对后，前像保存在候选私有目录的 `previous-vps.json`。Mac 的 Tailscale 恢复 Running 后，独立通道通过了真实普通用户 SSH 登录和远端机名核验。

**实机结果：新机已正式承担管理 SSH。** 11 月 20 日，三端采用事务返回 `verified / physical-direct / ipv6`。新 VPS 的受限账户只提供反向回环监听。家中 Linux 已通过物理网络使用新机的 IPv6，Mac 的日常 SSH 通过新 VPS 实际新建连接并匹配独立通道基线中的家庭主机、普通用户及根盘身份。Mac doctor 使用新代，完成两跳认证和收尾。另由 Mac 新机管理别名回读确认反向监听存在。原实例保留。Mac 的代理和管理 SSH 都使用新机，来往家庭 Linux 的备用管理仍经 Tailscale。

14:28 后再用一个禁用会话复用的日常 SSH 登录家庭 Linux，出口查询与新中央登记匹配；OpenAI API 返回 401，ChatGPT 返回 200，TLS 校验通过。再次确认运行中的桌面进程拥有包内直属 app-server。

## 未来同类换机

管理采用入口接收本代双栈登记和从独立渠道核准的新机 SSH 主机公钥文件。两者均由编排器传入绝对路径，路径由当前候选回执解析。本步骤应在家庭候选代理测试通过后执行。

```sh
/usr/bin/python3 -I -B scripts/rotation_management.py adopt \
  --candidate "$RPN_CANDIDATE_FILE" --known-hosts "$RPN_APPROVED_HOST_PINS"
```

工具在候选私有目录保留旧管理登记、其摘要及本例的 sshd 采用参数，核对新旧主机公钥不同，并首先登录独立的家庭 SSH。它通过中央登记器的 CAS 入口生成 `rpn-vps` 和管理发布，复用项目的三端反向 SSH 事务。成功结果要求新机限制账户及监听、家庭反向隧道、Mac 新登录和对应 doctor 均已核验。普通运维继续使用 `ssh lab-linux`，独立管理使用 `ssh lab-linux-tailscale`。中途中断时保留同代工作目录和原实例，在修复报告的条件后复用同一入口。无法建立独立管理通道时，工具会在变更中央登记前报告 `INDEPENDENT_HOME_SSH_REQUIRED`。[登记和三端事务](vps_registry.md#换机时一并迁移备用-ssh)

### 旧管理线路完全中断

购前运行 `python3 -I -B scripts/rotation_management.py preflight-offline`。它通过独立 Tailscale SSH 检验家庭用户服务及运行配置、加密凭据引用和反向隧道公钥，在 Mac 核对本代管理发布、doctor 和已采用规格的前像。2026 年 11 月 20 日实机返回 `verified / independent_mesh`。当次真实旧管理链路仍然可用，整段黑洞恢复仅有隔离用例覆盖。已测试旧用户服务处于 systemd 的 `auto-restart`、没有旧 socket 时仍可采用并验证新链路。购前检查不能提前证明新实例上的回程成功。

### 家庭业务与桌面恢复

`scripts/rotation_desktop.py restore --incident "$INCIDENT_ID" --candidate "$CANDIDATE_FILE"` 由编排器在新家庭业务及巡检绑定通过后调用，使用独立 SSH。缺少该事故守卫实际正常退出桌面的凭据时，返回 `no_guard_exit`。本机经独立 SSH 已验证此分支，桌面及其他任务未受影响。将来如可验证的正常退出接口上线，守卫应在确认桌面及其直属服务退出后，生成当前 Linux 用户权限 0600 的 `~/.local/state/rpn-rotation-owner/<incident>/desktop-quit.json`。字段包括 `schema=1`、事故 ID、`had_running`、`did_quit`、`method=normal_quit` 以及桌面、直属服务和启动器的受信二进制设备号及 inode。恢复端验证系统包身份、当代业务 DNS/TLS/出口和已有图形会话，启动同包并核对直属 app-server，在本事故目录落已恢复标记。

本次实际安装的软件没有查到受支持的无人值守正常退出动作，因此现有守卫无法产生这类凭据。用户手动退出也不会触发代为重开。4 项隔离测试覆盖无凭据、未由守卫退出、业务不可证和恢复去重。实际已运行桌面的重开和原注册 RemoteControl 只读请求，见本页本次实机记录。未来从普通 launchd 调用此模块时，桌面进程和直属服务核验与原生 RemoteControl 请求应分项报告。后者需有 Codex 原生主机会话请求能力。
