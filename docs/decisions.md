# 设计决策

记录 CCGuard 的主要取舍。日期是做出决定的日期；细节与验证见 [CHANGELOG](../CHANGELOG.md)。

## D1 只读、监测不联网（2026-11-15）

监测只读本机状态，不修改防火墙、路由、代理配置，不需要管理员。10 项检查不发起任何出站请求，所以可以长期开着，也不会把机器信息发给任何人。查询失败、权限不足或数据缺失一律记为“未知”，不推测为正常。

## D2 状态与日志不含 IP 和路径（2026-11-17）

状态文件会交给托盘和本地网页，检测日志也会显示在界面上，所以只写进程名、网卡名、数量和判定结论，不写 IP 地址和文件路径；测试强制检查。检测日志在判定处同时生成，不另写一套解释，避免日志和判定不一致。

## D3 WebView 面板，tkinter 回退（2026-11-17）

tkinter 的外观和刷新性能达不到要求，默认面板改用 pywebview + Edge WebView2（Windows 10/11 自带）。页面只经 JS 桥接调用 Python，不开端口、不发网络请求。pywebview 或 WebView2 不可用时自动回退 tkinter 面板。pywebview 在界面线程上同步执行 `closing` 回调，回调里不能等待页面，否则窗口卡死。

## D4 中文字体（2026-11-17）

界面几乎全是中文，正文必须用有完整中文字形的字体，否则逐字回退、同一行混用两种字体。安装版打包 Noto Sans SC（OFL），各机一致；Python 运行时按已安装字体选，最低回退到 Windows 自带的 Microsoft YaHei UI。字体在构建时从固定提交下载并校验哈希，不进 git。

## D5 联网功能只在点击时运行（2026-11-17）

出口评分和检查更新是仅有的联网功能，都只在用户点击时运行，只联系固定地址（Cloudflare `1.1.1.1/cdn-cgi/trace`、`ip.net.coffee/api/iprisk`、GitHub 本仓库发布列表），从不访问 claude.ai 或 anthropic.com。ip.net.coffee 的完整检测页会从浏览器测 Claude 的可用性，所以面板只在用户的默认浏览器里打开它，自己不加载。出口评分评的是 Cloudflare 看到的出口，代理规则让 claude.ai 走不同节点时以浏览器页为准。界面只显示 IP 前两段，评分结果不落盘。

## D6 安装程序在 CI 上构建（2026-11-17）

用户不必安装 Python。PyInstaller 文件夹版（启动快，误报少于单文件版）+ Inno Setup 按当前用户安装，不需要管理员。安装程序由 GitHub Actions 从源码构建，附到 Release 前做静默安装、自检、卸载验证，任何人都能对照源码和构建记录。未做代码签名（证书是付费服务，需另行确认），README 写明 SmartScreen 的放行方法和哈希核对。

## D7 版本号与更新（2026-11-17）

版本号只写在 `scripts/version.py`，发布标签不一致时构建失败。检查更新只列出新版本和说明，由用户在浏览器里下载安装程序；不做自动下载和安装，因为安装程序没有签名，静默替换程序风险较高。面向用户的更新日志随程序打包，必须与版本号同步更新。

## D8 独立仓库（2026-11-17）

CCGuard 最初在一个 Skill 仓库的 fork 中开发，但代码只依赖标准库和 pywebview，不用 Skill 的其他部分；共用仓库让每次改动都要跑与 CCGuard 无关的测试和 macOS 作业。经用户决定拆为独立仓库，保留 CCGuard 文件的提交历史，CI 只跑 Linux 与 Windows。

## D9 Claude 后台状态与开机自启（2026-11-18）

Claude 桌面版关窗口后仍在后台联网，用户容易误以为已退出，随后断开代理或换网络造成漏连。面板常驻显示它是否在后台运行，并提供关闭；判断只用进程路径和可见窗口，不连接 Claude。关闭和关自启都要用户确认，只动名字含 Claude／Anthropic 的条目；关自启用系统自己的“已禁用”标记（StartupTask `State=1`、`StartupApproved`），不删除条目，用户随时可在系统设置或任务管理器里恢复。组策略控制的启动任务不改。

0.7.1 补充：安装包注册的 `CoworkVMService` 会在 Claude 退出后继续运行并开机自启。关闭 Claude 时一并停止它（服务允许已登录用户停止）；它的开机启动经用户决定不管，不列入开机自启（0.7.1 曾提供改为手动，之后移除）。

## D10 Claude Code 检查清单（2026-11-18）

ip.net.coffee 的 Claude Code 指南给出了稳定使用的做法，用户希望融进软件。清单用自己的话整理并注明来源，能由现有检查、出口评分和代理配置判断的项自动给结果，其余标“自查”。读代理配置只取模式、计数和规则序号，不留节点名和地址，与 D2 一致。

## D11 软件内安装更新（2026-11-18）

修订 D7：用户要求可选的自动检查和软件内安装。自动检查默认开启、每天最多一次（2026-12-01 改为默认开启，可在“关于”页取消勾选）。安装前用同一 Release 的 SHA-256 清单校验，只接受本仓库发布页地址和规范文件名；安装程序由 CI 从源码构建并验证，校验通过后静默安装并重新打开。安装程序仍未签名，校验能挡住下载损坏和非本仓库文件，不能代替签名。

## D12 暂时放行防火墙出站（2026-12-01）

修订 D1：整机默认出站阻止在关掉代理使用游戏加速器等场景下会让本机完全断网。新增独立受限模块 `firewall_control.py`（监测引擎 `monitor.py` 仍保持 100% 只读无提权），仅在用户主动点击状态页“暂时放行出站 / 恢复出站阻止”、二次弹窗确认并通过 Windows 原生 UAC 授权后，才调用 `Set-NetFirewallProfile` 切换三档防火墙的 `DefaultOutboundAction`。放行前必须确认 Claude 桌面版（含后台进程与 `CoworkVMService`）已关闭并复核，关闭失败或复核仍运行时硬拦截中止，避免直连漏出。

## D13 macOS 版定位与网络采集策略（2026-12-08）

推出 macOS 版（首版仅支持 Apple Silicon `arm64`，macOS 13+），按 macOS 实际生态实现而不照搬 Windows 机制：
1. **TUN 与分裂路由**：macOS 代理客户端普遍在 `utun*` 上启用 IPv4，而保留 `default -> en0` 并通过更具体的分裂网段路由（如 `1/8..128/1` 或 `0/1 + 128/1`）接管公网流量；系统自带的 iCloud / Continuity `utun` 只有链路本地地址。因此 `macos_probes.py` 按带 IPv4 地址或承载公网分裂路由识别代理 `utun*`，并用纯内存最长前缀匹配判定公网实际出接口，零发包、不写 IP。
2. **Claude 桌面版检测**：通过 `ps` 与 CoreGraphics `CGWindowListCopyWindowInfo`（Layer 0 窗口几何信息）区分窗口可见与后台驻留，不需要辅助功能或屏幕录制权限；开机自启仅扫描并可逆禁用 `~/Library/LaunchAgents` 下的 Claude 条目。

## D14 macOS PF 独立锚点控制（2026-12-08）

macOS 内置应用防火墙只管入站，出站阻断依赖内核 PF，且普通用户默认无权读取 `/dev/pf`。为坚持 D1（日常监测无需管理员权限），`quickstart` 在 macOS 上默认 `expect_default_block: false`、`min_allow_rules: 0`；当配置未要求阻止或规则下限为 0 时记为正常，仅在用户主动开启校验且无法读 `/dev/pf` 时如实记 `unknown`。状态页“暂时放行出站 / 恢复出站阻止”只通过 macOS 原生管理员弹窗操作独立的 PF anchor `ccguard`，绝不覆盖 `/etc/pf.conf` 中的其他系统规则。

## D15 macOS 独立菜单栏进程与系统原生字体（2026-12-08）

macOS 顶部菜单栏使用独立后台子进程（`tray_mac.py`，`NSApplicationActivationPolicyAccessory` 无额外 Dock 图标），复用跨平台纯 Python 告警引擎 `tray_alerts.py` 与 `state.json`/`show.request`/`quit.request` 协议，使主进程异常退出时仍能发出“CCGuard 已停止”通知。界面字体在 macOS 直接使用系统自带的 `PingFang SC` 与 `SF Mono`，不再在 `.dmg` 中打包 18 MB 的 Noto Sans SC。

## D16 Apple Silicon `.app` / `.dmg` 与软件内更新（2026-12-08）

macOS 安装包由 GitHub Actions `macos-latest`（Apple Silicon）从源码构建 `CCGuard.app` 并打包为 `CCGuard-<version>-macOS-arm64.dmg`，使用 ad-hoc 签名（无付费 Apple Developer 证书）并附 `SHA256SUMS-macos-arm64-<version>.txt`，构建阶段自动挂载 DMG 并对包内 `.app` 执行 `--self-test`。应用内更新按系统与架构下载并校验对应 `.dmg` 哈希后用 `open` 挂载，由用户拖入“应用程序”完成替换。
