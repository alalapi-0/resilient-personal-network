# VPS 邮件通知中心

当前 VPS 负责向所有者选择的邮箱发信。Mac 登录钥匙串保存本项目的 SMTP 配置，作为 VPS 更换时重新部署发信服务的来源。家庭 Linux、Mac 巡检和通知中心应通过项目定义的认证事件入口连接；收件地址与 SMTP 凭据只交给发信端。

## 在 Mac 首次配置或更换发信账户

请从你准备使用的发信邮箱服务商获取 SMTP 服务器、加密方式、端口、SMTP 用户名和 **SMTP 专用密码／应用专用密码**。发信地址须为该服务商允许此账户使用的地址。收件地址由你选择，可以与发信地址不同。

在 Mac 的终端中进入本项目后运行以下命令。

```bash
/usr/bin/python3 -I -B scripts/notification_mail_setup.py configure
```

所有输入均隐藏，每项填完按回车。加密方式按邮件服务商的说明输入 `starttls` 或 `tls`。两次密码提示都填**邮件服务商签发的同一个 SMTP 专用密码／应用专用密码**。Mac 登录密码和 Vultr API 密钥用于各自原有服务。最后一个提示填写你希望接收故障邮件的单个邮箱地址。

首次保存会在当前用户的本机登录钥匙串新建专用条目 `rpn.notification.smtp.v1`。重复配置会原子更新这一个条目，保留访问控制并在内存中核验读回内容。检查是否可读可运行：

```bash
/usr/bin/python3 -I -B scripts/notification_mail_setup.py status
```

此命令只报告可读与字段校验结果。SMTP 专用密码和邮箱地址均不输出，也不写入项目文件、环境变量和命令行参数。

## 部署与验收

部署程序从本机调用 `scripts.notification_mail_setup.load_config()`，获得当前钥匙串中的配置，使用当前 VPS 或经验证的候选新机的固定身份 SSH 通道传递。服务端通过 systemd 的 `LoadCredentialEncrypted` 为发信服务加载 `rpn-mail-smtp` 凭据，加密文件位于 `/etc/credstore.encrypted/rpn-mail-smtp.cred`。换机重新从 Mac 钥匙串配置新代，无需从退役 VPS 导出凭据。更换或撤销 SMTP 专用密码时，请在 Mac 重新运行配置，再重新部署至当前通知中心。

在项目目录执行登记驱动的部署入口。

```bash
/usr/bin/python3 -I -B scripts/rotation_mail_deploy.py install-current
```

检查部署输出中的 `notification_center_verified` 以及 `smtp_configured` 或 `waiting_for_configuration`。以下命令分别用于查看当前中心、向自己的收件地址发一封标记测试，以及按第一条测试返回的编号核对回执。首次配置完成后再发测试。

```sh
/usr/bin/python3 -I -B scripts/rotation_mail.py status
/usr/bin/python3 -I -B scripts/rotation_mail.py test
/usr/bin/python3 -I -B scripts/rotation_mail.py receipt "$TEST_ID"
```

`local_pending` 表示事件还在 Mac，`queued` 表示 VPS 已接收，`smtp_accepted` 表示服务商已接受。收件箱中可以用测试邮件的事件号核对。若已提交但回执丢失，记录为不确定；同一事件不会转交另一代 VPS 再发一次。

验收应分别记录四项：Mac 钥匙串可读，VPS 新代服务加载了发信凭据，SMTP 服务商实际接受带测试 ID 的邮件，所有者在收件箱或垃圾邮件中看到同一测试 ID。SMTP 服务器接受邮件后，仍需收件端证据才能记录为已收到。

## 初次核对结果

2026-11-20 在项目私有配置中未找到可复用的 SMTP 配置，按项目用途限定检查的钥匙串专用名称也没有命中。通过固定主机密钥的 SSH 连接当前 VPS，核对了常见系统发信程序、系统 SMTP 配置和 systemd 服务凭据引用，均未发现已有可用项。Mac 本机用独立临时测试项验证了新增、读回、原子覆盖、再次读取和清理。初次核对时，机主选择稍后配置发信邮箱。

**2026-11-20 16:02（北京时间）核对投递结果。** 机主随后在 Mac 保存 SMTP 配置并部署到当前 VPS，服务返回 `smtp_configured` 和 `smtp_ready=true`。正式测试 `mail-test-5d94ee0a74a7` 首次返回 `queued`，查询同一事件的回执得到 `smtp_accepted`。用其完整 Message-ID 精确检索 Gmail 收件箱，匹配到一封「巡检测试」邮件。该时间为验收查询时间。

## 家庭机独立心跳

家庭 Linux 的普通用户计时器 `rpn-home-heartbeat.timer` 每五分钟启动一次同名 oneshot。已核对该用户 `Linger=yes`，退出 SSH 或 Mac 关机后，家庭机上的用户级 systemd 仍可调度。发送时从正在采用的家庭管理 SSH 单元解析 VPS 登记、管理端口与主机公钥。连接优先使用已验证的 IPv6 物理路径并允许 IPv4 回退，心跳使用单独的 Ed25519 密钥，私钥始终保存在家庭机。VPS 收到指定格式后才更新服务器侧的接收时间。缺少心跳能说明该通道联系中断；家庭机断电、Wi-Fi 故障及通往 VPS 的路径故障都可能产生此现象。

在 Mac 的项目目录安装、恢复或立即验证家庭发送端：

```bash
/usr/bin/python3 -I -B scripts/home_heartbeat.py install
/usr/bin/python3 -I -B scripts/home_heartbeat.py check
```

`check` 走已安装的正式 systemd service，收到 VPS 的肯定回执后输出 `heartbeat_accepted`。只暂停家庭发送任务可运行 `/usr/bin/python3 -I -B scripts/home_heartbeat.py pause`。有计划地长时间暂停时，VPS 仍可能按失联策略发信。更换 VPS 时，部署程序向新代接收端登记家庭机原有的专用公钥，家庭发送端自动跟随已正式采用的管理登记。

2026-11-20 已在家庭 Linux 验证计时器为 enabled、active，且用户 Linger 已启用。北京时间约 14:50:53，手动触发正式 service，拿到肯定回执；当前 VPS 的 sshd 记录确认这次专用账户公钥登录经 IPv6，VPS 判定程序也确认新鲜心跳属于当前代。两个地址族均配置，以上仅对本次实际使用的 IPv6 作验收。

北京时间 14:55:08，家庭机计时器的 LastTrigger 与正式 service 的启动时间一致；14:55:12 收到肯定回执并以状态 0 退出。下一次调度时间为 15:00。这是系统自然触发的记录。仅 IPv4 的已采用管理发布也有对应读取路径，通过占位验收验证了三份已采用资产的摘要和主机公钥漂移拒绝；当前家庭机使用双栈发布。
