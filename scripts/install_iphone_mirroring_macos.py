#!/usr/bin/env python3
"""Local install or scoped update for this Mac's personal skills source and Codex.
Does not change system preferences, launch clients, perform Git actions or use a network.
"""
import argparse
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile


NAME = "iphone-mirroring"
FIRST_RELEASE = """---
name: iphone-mirroring
description: 在 Mac 上用 Apple 的 iPhone 镜像实际操控机主的 iPhone。适用于查看手机应用状态、复现操作、读取和脱敏应用日志、在本人设备间传输文件、按授权验证和切换配置。仅在需要实际操作 iPhone 时使用。
---

# 在 Mac 操作 iPhone

先确定本次目标、授权动作、机主正在使用的设备、成功证据和回退点。只访问相关应用和可见界面，不扩大到其他聊天、照片或账号。使用当前环境支持的原生电脑操作工具。账号认证、系统口令与设备解锁由机主完成。授权以当次工具和用户指令为准。

## 连接和操作

- 复用现有“iPhone 镜像”窗口。Mac 原生应用标识为 `com.apple.ScreenContinuity`。手机放在附近并锁屏，Mac 保持可用。若提示手机正在使用，先让机主完成本机操作。提示超时后根据当前页面重新连接，区分镜像授权、USB 信任与应用自身权限。
- 在支持 cua 的环境中，按工具文档调用 `cua.getApp`，操作后读 `getAXState`。镜像窗口常只暴露 Mac 工具栏。看见主屏或应用切换器控件后，再从手机画面确认目标应用。可用 Command+1 返回主屏，Command+2 查看切换器，Command+3 打开搜索。先核实当前快捷键，不能假定键入已经送达。
- 优先可访问性控件。手机内部按新截图定位。动画、键盘、横幅或弹层会改变坐标。等布局稳定，重新识别文字和控件后再点。避免复用其他设备或上一个弹层的坐标。提交动作前回读真实选中项，提交后核对应用结果。
- 对日志、配置和通知使用不自动输出的读取方式，如 `getAXState({emit:false})`、`getScreenshot({emit:false})`。仅显示必要的安全区域。不能安全裁切时不要显示原图。只回报验证结果、统计与时间。不要把日志原文、设备标识、个人资料、凭据或配置收进 Skill、上传或存入公共目录。
- 收尾时核对真实生效状态。按需恢复原页面，结束自己建立的镜像并关掉临时窗口。不能关闭用户原有会话或把断开镜像当作关闭 VPN。

## 已验证的操作与故障处理

以下为 2027-01-01 在本机观察的行为。升级后以实机为准。

- **系统日志缺少应用报错。** Mac 控制台可读到手机系统活动，仍可能缺少应用内部日志。设备配对接口的统计无法代替手机 VPN 统计。改用镜像打开目标应用。sing-box MT 日志页右上圆形菜单 → 保存 → 到剪贴板。只读取本次明确复制的日志，优先在本机内存聚合。相邻快照按前一份尾部与后一份头部的连续重叠去重，不按相同行全局去重。相对秒没有可靠锚点时不要强行对齐其他机器的时间。
- **USB 文件共享无目标应用。** 不能把名称相似的应用当作接收方。可经批准用 Finder 隔空投送。比对连接设备、本人身份、类型和唯一收件人，存在歧义就停。只传已核验的单个文件，看到“已发送”后在手机文件选择器核对名称、时间和大小。敏感配置只用本人受信本地通路，禁用公共链接、云盘中转和整份配置粘贴。
- **投送横幅遮挡导航。** 按当前画面上滑收起横幅。点通知没有跳转时，改从目标应用的导入选择器找最近项目。判断是否已收到，避免重复发送。
- **弹层仍在滑动时误入手动创建。** 等待“新建配置”菜单稳定，重新定位“从文件导入”。sing-box MT 使用仪表 → 配置旁加号 → 从文件导入 → 最近项目。文件名可自动填充。确认类型为本地、文件为导入、路径及名称正确后再创建独立副本。
- **镜像粘贴取到手机旧剪贴板，长日志导致表单无响应。** 不向手机粘贴整段日志或密钥。优先自动命名，必要时先核对焦点，试一个无敏感性的短输入并回读。出现旧内容立即停止提交，返回或 Escape 退出未保存草稿。分辨镜像和应用是否分别响应，必要时回主屏再恢复目标应用。重新检查原配置、草稿与隧道，避免重复创建或误关网络。
- **选中与运行可能不同步。** 查看设置 → 核心核实实际版本。旧版命令行预检、文件送达、导入、打勾、核心加载和真实业务通过分别核验。先保留原项。切换或重载 VPN 前按工具要求确认影响和授权，保留原项作为回退。核对新启动日志、运行时长、出入流量和业务请求。只看到“已启动”不能证明新版本已加载。异常按授权切回原项，再验实际恢复。

## 操作中持续回写

每次 iPhone 操作遇到故障、尝试失败、策略变化、替代路径或新限制时，立即记录脱敏要点，在本次任务交付前写回本 Skill。按触发条件、现象、原做法、改用方法、实测结果和剩余限制记录。区分成功、失败与未验证。重复情况合并到相应条目，保留仍有用的失败边界。操作顺利且无新信息时无需重复追加。

本机先核对个人维护源 `mac-personal-skills/skills/iphone-mirroring` 和当前用户 Codex 的 `skills/iphone-mirroring`。比较改动前内容和同名入口，保留已有修改。更新维护源并同步用户级副本，核对两份正文一致，验证格式、后续会话可发现性与实际操作分别记录。仅维护此技能，不自行提交、推送或更改全局权限。若无写权限，先保留可安全应用的增量并说明待同步项。不得声称已经全局生效。
"""


LESSONS = """- **镜像提示窗口被用户改变。** 第一次点击不一定送达。立即重新读取窗口、当前页面和按钮状态。若机主正在使用，先让出手机。只在确认动作尚未发生后再操作一次。本机切换 Mac 应用后也出现过此提示，回读发现隧道仍在运行，重新定位后才能停机。不能自动重复点击开关。
- **应用卡顿和隧道中断要分开核实。** 工具红点可来自“崩溃报告”中的本地卡顿。一次误粘旧日志后，卡顿时间早于导入，新配置尚未运行。回到应用核对旧项与旧隧道仍在，不清报告、不上传内容。选中独立副本后若计时仍沿用数小时，不能假定已重载。获本次操作确认后，等待停止动画结束、三角启动按钮稳定，再点一次。实测计时归零、双向流量恢复，日志出现新的核心启动与默认接口记录。
- **辅助功能会重复返回全文。** 本机文本编辑的输入区与焦点描述各有相同一份日志。先去除颜色控制码和界面前缀，核对两个连续副本的每一行及上下文，仅在确认为控件重复时取一份。读取其他时点的日志再做独立快照去重。不能用集合丢弃真实的重复报错。需要临时接收时先在本机私有目录创建空白纯文本文件，核对窗口路径与焦点，禁止粘贴到默认云盘文稿。完成即清空本次缓冲、关闭并清理自己创建的临时文件。
- **镜像控制中心有系统版本限制。** 在本机 macOS 26.6.2，右上角下拉与 Command+4 均未打开控制中心。[Apple 说明](https://support.apple.com/zh-cn/120421)列出该快捷键需要 macOS 27 或更新版本。实测已连接的公司网络仅提供忽略、自动加入等选项。不要点忽略、关闭无线局域网总开关、更改自动加入或改 Mac 网络。没有临时断开入口时先退出镜像，请机主在手机控制中心轻点 Wi-Fi 并重新锁屏，再连接镜像。区分机主意愿与实际接口。按状态栏和日志核对是否进入蜂窝、是否返回原网络。避免跑带宽型测速或擅自恢复设置。
"""
MARKER = "\n## 操作中持续回写"
SECOND_RELEASE = FIRST_RELEASE.replace(MARKER, LESSONS + MARKER)
CONTROL = """- **在镜像里打开控制中心。** macOS 26.6.2 的右上角下拉和 Command+4 均未生效。[Apple 说明](https://support.apple.com/zh-cn/120421)列出该组合键需 macOS 27 或更新版本。改用 iPhone 自带“快捷指令”。优先检查本人已有的“显示控制中心”，确认其唯一动作为“显示 控制中心”再用。没有时进入所有快捷指令 → 加号 → 控制 → 导览 → 显示控制中心。使用逐页滚动浏览，Mac 镜像的滚动参数为页数，拖拽和像素参数实测不可用。点编辑器右下角运行，第一帧仅有绿色完成反馈，待动画结束再读新画面。本机已实测显示真实控制中心，无需机主触碰手机。保留这个只显示面板的入口复用，勿添加常驻自动化或混入其他操作。
- **在不破坏镜像的前提下切网。** 按工具要求在实际变更前确认本次切换、少量流量、影响与恢复方式。先确认蜂窝数据已开启，记录初始关联状态。仅点[控制中心的无线局域网按钮](https://support.apple.com/zh-cn/102412)暂时断开，保留无线功能与蓝牙。不要忽略网络、改自动加入、关无线总开关、碰飞行模式或改 Mac。若有首次提示，核实其含义。不能仅凭控制中心同时出现运营商或 4G 文字判断已切换。核对 Wi-Fi 图标变化、日志中的默认接口、隧道计时、实际低流量请求与错误。恢复时按约定再开控制中心，核对当前状态后尝试重连原网络，待关联和业务结果确认。任一步失败先读实际状态，杜绝盲点重试与大流量测速。
"""
THIRD_RELEASE = FIRST_RELEASE.replace(MARKER, LESSONS.split("- **镜像控制中心")[0] + CONTROL + MARKER)
EXPERIENCE = """- **本机实测切换与恢复。** 运行上述单动作快捷指令，确认 Wi-Fi 为蓝色、蜂窝已启用。经确认点一次 Wi-Fi 后变白，手机先显示 4G 后转 5G，VPN 与镜像均保持。Escape 未关闭面板时点面板底部的空白处。Command+2 回到快捷指令，重新运行后核实无线按钮仍是白色再按一次，按钮变蓝时可能仍在搜索，要等状态栏 Wi-Fi 图标恢复并检查应用。只见 Wi-Fi 图标不能证明接回同名网络。实际测试时机主全程没有触碰手机。不把单次结果当成所有系统都支持的承诺。
- **搜索键入可能未送达。** Spotlight 看见插入点后普通按键仍可能无效。先回读，未生效时优先从应用切换器或已核对的建议图标回到目标应用。本次改从 sing-box MT 设置 → 文档打开官方小页面，核验蜂窝显示、代理出站、解析、页面与流量，再回 Wi-Fi 复查。不要向搜索框试粘未知剪贴板，不用带宽测速代替小请求，不把可见的缓存页当作业务成功。
- **文本区可能只返回可见尾部。** 实测辅助功能仅给出末尾 16 行两份，完整纯文本有 1172 行。两份完全相同也不能证明完整。用手机画面左侧的首末相对秒与导出核对。覆盖不符时，在本人 Mac 新建 0700 临时目录和 0600 空白纯文本文件，检查焦点与路径，拷贝本次日志，保存后核实实际权限，立即在本机按行聚合整份文件。只回传白名单统计。清空并关闭专用文稿，删除本次原文及临时目录。禁止在云同步位置暂存。时间跳跃、截断与后台缺样须标明，不能以可见部分无错误下结论。
- **切网期间的 DNS 报错。** 同一秒多行关闭错误可能只涉及少量域名。按时间、连接、域名与记录类型分别聚合，核对后续别名链、地址应答和实际 HTTPS。回到 Wi-Fi 的同秒关闭与持续超时分开报告。没有重试的名称不判定恢复或持续失败。首次转蜂窝若缺日志，保留状态栏与业务旁证并注明无法量化恢复时延。
"""
FOURTH_RELEASE = THIRD_RELEASE.replace(MARKER, EXPERIENCE + MARKER)
RECHECK = """- **再次接管时先读当前接口。** 上次已回 Wi-Fi，本次重连时实际是 5G。一次实测在 29 秒内出现五次默认接口变化，期间有缺默认接口和 DNS 连接关闭。逐次记录运行秒、接口方向、首次重新出现地址应答及实际业务，不将每一行都算成一次断网。不假设机主一直留在原网络，不为恢复历史状态擅自切网。当前约定的初态和恢复目标有冲突时先核对。
- **重复导出按运行周期去重。** 核对选中项、服务计时、日志顺序和重叠区间。若计时重置或存在截断，应另分窗口。相同运行秒可能有多条真实记录，边界秒要比对原行次序或单独列为不确定。时序空白不算在线或离线。DNS 的 HTTPS 类型不等于网页请求，CNAME 后要沿同一别名链确认地址应答。保持所有名字和目的地址仅在本机内存中处理。
"""
FIFTH_RELEASE = FOURTH_RELEASE.replace(MARKER, RECHECK + MARKER)
FRESHNESS = """- **镜像画面可能停在旧帧。** 本机曾出现 Mac 工具栏可读、仪表显示已启动，手机时钟和隧道计时却一直不变，切换日志页及 App 切换器也未见反馈。先对照独立时钟和仪表读数，确认导航已响应再采样。截图字节有变化不能证明手机画面更新。不要继续试点开关，也不要把旧帧当作 VPN 中断证据。本次关闭镜像窗口的请求超时，随后应用清单显示镜像已退出。遇到超时先查窗口和运行状态，避免重复关闭。仅结束自己建立的镜像，恢复后重新核对接口、计时与日志覆盖。
"""
SIXTH_RELEASE = FIFTH_RELEASE.replace(MARKER, FRESHNESS + MARKER)
LIVE_CAPTURE = """- **读到旧截图时先检查取图步骤。** 实测在持续运行的交互环境中，裁切函数引用了定义时的第一张截图。后续虽然重新取图，旧函数仍显示 18:12，同轮传入新图时已经是 18:31。每次从当前镜像窗口读取新状态和截图，例如 `getAXStateAndScreenshot({emit:false,disableDiffing:true})`。把本次返回的截图字节显式传给解码及裁切函数，不能让函数从先前作用域取图。只看必要的安全区域。先交叉检查手机时钟、实时计时、页面响应或日志末秒。截图字节改变不能单独证明画面刷新。未排除取图问题前，不判断镜像卡死或 VPN 断开，不要求机主反复锁屏，不重复点击。前次动作可能已经发生，先确认当前页面和实际状态。
- **关闭镜像请求超时。** 本机曾在关闭超时后经应用清单确认镜像已退出。先查窗口和运行状态，避免重复关闭。仅结束自己建立的镜像。重新连接后核对接口、计时与日志覆盖。
"""
SEVENTH_RELEASE = FIFTH_RELEASE.replace(MARKER, LIVE_CAPTURE + MARKER)
RELOAD_NOTE = """- **选中、新核心周期和系统 VPN 时长分开看。** sing-box MT 本次创建独立副本后已自动打勾。经授权确认该项时出现“重新连接中”，随后流量重新计数，系统 VPN 时长却继续走。先确认是否已重载，已生效就不要再点选。按核心启动记录与相对秒数归零分段，旧周期末尾的取消或超时单列。用新周期独有的功能日志、双向流量和真实请求交叉核对。本次 DNS 缓存日志在第 31 秒才出现，其他配置和版本不一定相同。不要为把系统计时归零而停启 VPN。
- **坐标和关闭结果。** 本次原生应用接口用截图像素数组 `[x, y]`。传坐标对象时报元素索引必须为整数。遇到此类错误先查当前工具说明与新截图，按实际缩放和裁切偏移还原位置，不照搬固定倍数或旧坐标。关闭临时编辑窗口后可能报告没有可用窗口，先检查窗口和本次临时文件的实际状态，避免重复关闭其他文稿。只清理已确认属于本次的临时副本。
"""
EIGHTH_RELEASE = SEVENTH_RELEASE.replace(MARKER, RELOAD_NOTE + MARKER)
MOBILE_CHECK = """- **输入、复制和关闭 Safari 单页。** 本次镜像逐字输入网址时冒号、问号丢失，单独按键还出现全角冒号。没有提交错误地址。先在已确认的本地纯文本区备好无敏感内容的短网址，精确核对选区和目标焦点，再复制粘贴，等画面稳定并复核实际字符后单独提交。剪贴板可能滞后，禁止向地址栏粘入未知内容。网页只有一行时，本次长按后复制仍取到旧值，三击选中整行后成功。先核对选区和结果格式再判断。Command+W 曾关闭镜像而手机标签仍在。重新核对同一页后长按 Safari 标签按钮选“关闭此标签页”，避开关闭全部。切换动画结束前不要读取页面正文。
- **手机版 ChatGPT 实测。** 机主要求时用镜像“显示 → 聚焦”查找 ChatGPT，确认搜索结果后选“新聊天”，在空白页打开临时聊天并核对提示。只发一条已核对的普通测试请求，使用独特首尾标记及连续编号。分开记录思考提示、首次看到正文、中途新增段落和完整结尾。评分弹窗可点“以后”，不作评分。界面观察延迟或超时时先回读同一会话，不重发。复制本次回答时可能发生换行折叠，按标记之间的实际编号确认连续性，避免把提示词当回答。计时为界面采样范围，日志空白和无连接标识的累计告警均不能证明该请求中断。手机结果不代替其他设备验收。
"""
CONTENT = EIGHTH_RELEASE.replace(MARKER, MOBILE_CHECK + MARKER)
KNOWN = {"first": FIRST_RELEASE.encode(), "second": SECOND_RELEASE.encode(),
         "third": THIRD_RELEASE.encode(), "fourth": FOURTH_RELEASE.encode(),
         "fifth": FIFTH_RELEASE.encode(), "sixth": SIXTH_RELEASE.encode(),
         "seventh": SEVENTH_RELEASE.encode(), "eighth": EIGHTH_RELEASE.encode()}


def ensure(condition):
    if not condition:
        raise ValueError("unsafe destination or conflicting skill")


def validate(path):
    import yaml
    payload = (path / "SKILL.md").read_text(encoding="utf-8")
    ensure(payload == CONTENT)
    meta = yaml.safe_load(payload.split("---", 2)[1])
    ensure(meta["name"] == NAME and len(meta["description"]) > 20)
    ensure(all(key in payload for key in ("com.apple.ScreenContinuity", "自动命名", "持续回写",
                                          "实测结果", "回退", "截图字节显式传给", "不重复点击",
                                          "新核心周期", "系统 VPN 时长", "截图像素数组",
                                          "关闭此标签页", "手机版 ChatGPT 实测", "临时聊天")))
    validator = Path.home() / ".codex/skills/.system/skill-creator/scripts/quick_validate.py"
    ensure(validator.is_file() and not validator.is_symlink())
    proc = subprocess.run([sys.executable, "-I", "-B", str(validator), str(path)],
                          timeout=10, capture_output=True)
    ensure(proc.returncode == 0)


def revision(dest):
    if not os.path.lexists(dest):
        return "absent"
    ensure(dest.is_dir() and not dest.is_symlink() and dest.stat().st_uid == os.getuid())
    f = dest / "SKILL.md"
    ensure(f.is_file() and not f.is_symlink() and f.stat().st_nlink == 1)
    ensure(f.stat().st_uid == os.getuid() and not (f.stat().st_mode & 0o022))
    data = f.read_bytes()
    for tag, baseline in KNOWN.items():
        if data == baseline:
            return tag
    validate(dest)
    return "current"


def existing(dest):
    return revision(dest) == "current"


def publish(stage, dest, previous):
    import ctypes
    lib = ctypes.CDLL(None, use_errno=True)
    rename = lib.renamex_np
    rename.argtypes = (ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint)
    rename.restype = ctypes.c_int
    ensure(revision(dest) == previous)
    if previous == "absent":
        ensure(rename(os.fsencode(stage), os.fsencode(dest), 4) == 0)  # RENAME_EXCL
        return
    ensure(previous in KNOWN)
    # Swap just this file, retaining the old inode until the exact bytes are rechecked.
    left, right = stage / "SKILL.md", dest / "SKILL.md"
    ensure(rename(os.fsencode(left), os.fsencode(right), 2) == 0)  # RENAME_SWAP
    if left.is_symlink() or left.read_bytes() != KNOWN[previous]:
        if (right.is_symlink() or right.read_bytes() != CONTENT.encode() or
                rename(os.fsencode(left), os.fsencode(right), 2) != 0):
            # Keep a concurrent edit outside the staging directory.
            rescue = Path(tempfile.mkdtemp(dir=dest.parent, prefix=".iphone-conflict-"))
            left.rename(rescue / left.name)
        raise ValueError("concurrent change")


def install(roots):
    # Verify both destinations before creating anything. Never overwrite other work.
    for root in roots:
        st = root.lstat()
        ensure(root.is_absolute() and root.resolve(strict=True) == root and stat.S_ISDIR(st.st_mode)
               and st.st_uid == os.getuid() and st.st_mode & 0o022 == 0)
        revision(root / NAME)
    for root in roots:
        dest = root / NAME
        previous = revision(dest)
        if previous != "current":
            with tempfile.TemporaryDirectory(dir=root, prefix=".local-iphone-") as sub:
                stage = Path(sub) / NAME
                stage.mkdir(mode=0o700)
                with (stage / "SKILL.md").open("x", encoding="utf-8") as fd:
                    fd.write(CONTENT)
                    fd.flush()
                    os.fsync(fd.fileno())
                validate(stage)
                publish(stage, dest, previous)
        ensure(existing(dest))
    print("Mac source and Codex user skill: verified" if len(roots) == 2 else "fixture: PASS")


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    ensure(sys.platform == "darwin" and os.getuid() != 0)
    if args.self_test:
        with tempfile.TemporaryDirectory() as d:
            root = Path(d).resolve()
            install([root])
            install([root])
            path = root / NAME / "SKILL.md"
            for baseline in KNOWN.values():
                path.write_bytes(baseline)
                install([root])
                ensure(path.read_bytes() == CONTENT.encode())
            path.write_text("local modification")
            try:
                install([root])
            except ValueError:
                ensure(path.read_text() == "local modification")
                print("conflict left intact: PASS")
            else:
                raise ValueError
        return
    source = Path(__file__).resolve().parents[2] / "mac-personal-skills"
    ensure((source / ".git").is_dir() and (source / "README.md").is_file())
    codex = Path(os.environ.get("CODEX_HOME") or Path.home() / ".codex")
    install([source / "skills", codex / "skills"])


if __name__ == "__main__":
    try:
        main()
    except Exception as problem:
        print("Installation not verified:", type(problem).__name__, file=sys.stderr)
        sys.exit(1)
