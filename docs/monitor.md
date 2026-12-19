# 实时监测与通知（本机只读面板）

在 Windows 与 macOS 上检查代理、路由、DNS 和 IPv6 配置，失效时通过托盘或菜单栏和系统通知提醒。本机检查无法证明每个连接的实际路径，也无法预测账号处置。请核对 [Claude 支持地区](https://support.claude.com/en/articles/8461763-where-can-i-access-claude) 和 [官方停用及申诉说明](https://support.claude.com/en/articles/8241253-safeguards-warnings-and-appeals)。

## 用途与边界

- **只读**：监测引擎不修改防火墙、不重启代理核心、不改任何配置，不调用 `Set-*`。
- **监测不联网**：10 项检查只读本机。联网的只有手动点的[出口评分](#exit-score)和检查更新，都不连接 Claude。
- **不需要管理员**：以普通用户运行，日常监测不做任何需要提权的操作。
- **支持系统**：Windows 10/11，以及 macOS 13+（Apple Silicon `arm64`）。

## 支持范围

| 项目 | 说明 |
| --- | --- |
| 系统 | Windows 10/11（PowerShell 5.1）；macOS 13+（Apple Silicon `arm64`） |
| 代理客户端 | FlClash、Clash Verge Rev、Clash Nyanpasu、Clash for Windows、Mihomo / Clash.Meta / Clash Party / ClashX Meta、sing-box / SFM、Hiddify、v2rayN / V2rayU、NekoRay / NekoBox、Shadowrocket、Surge、Stash；也可自定义进程名与 TUN 名称片段 |
| Python | 3.10+；核心只用标准库。WebView 面板可选依赖 pywebview（`requirements-desktop.txt`，BSD 许可），未安装时自动回退 tkinter |
| 依赖服务 | 无；不安装系统级服务、不建计划任务；默认不写开机自启，可选开启当前用户 Startup 快捷方式（Windows）或 `~/Library/LaunchAgents` 启动代理（macOS） |
| 界面 | `gui --ui auto`（默认）优先 WebView 桌面面板（Windows 用 Edge WebView2，macOS 用内置 WKWebView，页面 `assets/monitor/panel.*`，经 JS 桥接调用 Python，不开端口、不发网络请求），不可用时回退 tkinter 面板；`--ui web`／`--ui tk` 强制其一。另有本地网页（`serve`）备选；托盘／菜单栏通知与面板实现无关。WebView 面板启动后按状态页内容自动调整窗口尺寸，十个检查项不滚动即可全部看到 |
| 状态历史 | 两个面板都把状态变化写入配置旁的 `history.jsonl`（只含时间、检查项 ID 和状态，以及监测开始、心跳、退出标记），启动时删除 7 天前的记录；写不进去时只在内存中保留。WebView 面板“历史”页显示 1 小时、24 小时或 7 天时间线。已监测按有记录的区间合并，包含未知状态。多项同时失效只计一次，失效与降级重叠时优先计入失效。最近异常按窗口内起点列出最多五段，点击查看该项当前状态和处理指引 |
| 处理指引 | 点开检查卡片显示该项检查什么、当前结果代码对应的处理步骤（`monitor_guide.py`）、最近 24 小时时间线和最近一次变化；tkinter 面板弹出同样的说明和步骤，不含时间线 |
| 字体 | Windows 安装版自带思源黑体 Noto Sans SC（SIL OFL 1.1，构建时从 google/fonts 固定提交下载并校验 SHA-256，随程序附 `OFL.txt`）；macOS 版直接使用系统自带的苹方（`PingFang SC`）与 `SF Mono`。Python 版不带字体文件，按已安装字体选；没有中文字形的 Anthropic Sans 不用于正文；英文字标用 Anthropic Serif（自备时）或 Georgia，检查码用 Anthropic Mono／`SF Mono`／`Cascadia Mono`／`Consolas`。`fonts/` 与 `assets/monitor/fonts/` 都不进 git |
| 采集方式 | Windows：单次常驻 PowerShell 查询；macOS：`ps`、`ifconfig`、`netstat -rn -f inet`、`networksetup`、`scutil --dns` 与（权限允许时）`pfctl` |
| 采集间隔 | 默认 5 秒，配置项 `alerts.interval_seconds` |

## 客户端预设与自动识别

`proxy.client` 可选内置预设，预设会自动填入进程名、TUN 名称片段和配置格式；`process_names`、`tun_adapter`、`config_format` 仍可在配置里覆盖。不填 `client` 时按 `process_names` 或已知核心名自动匹配。

| `client` | 默认进程名（节选） | TUN 名称片段（节选） | 配置格式 |
| --- | --- | --- | --- |
| `flclash` | `FlClashCore`、`FlClash` | `flclash`、`meta tunnel` | Clash YAML |
| `clash-verge-rev` | `verge-mihomo`、`clash-verge` | `clash`、`mihomo`、`meta` | Clash YAML |
| `clash-nyanpasu` | `clash-nyanpasu`、`mihomo` | `nyanpasu`、`mihomo` | Clash YAML |
| `clash-for-windows` | `Clash for Windows`、`clash-win64` | `clash` | Clash YAML |
| `mihomo` | `mihomo`、`clash-meta` | `mihomo`、`meta tunnel` | Clash YAML |
| `sing-box` | `sing-box` | `sing-box`、`sing-tun` | sing-box JSON |
| `hiddify` | `Hiddify`、`HiddifyCli`、`sing-box` | `hiddify`、`sing-tun` | sing-box JSON |
| `v2rayn` | `v2rayN`、`xray`、`v2ray` | `v2rayn`、`tun2socks` | Xray JSON |
| `nekoray` | `nekoray`、`nekobox`、`sing-box`、`xray` | `nekoray`、`nekobox` | 自动 |

- **TUN 自动识别**：`tun_adapter` 默认 `auto`，按网卡名称和描述里的片段匹配。客户端改网卡名后通常不用改配置；名称完全对不上时用 `tun_match` 加一个片段。
- **进程名**：`process_names` 不填时使用预设；显式填写优先于预设；`client` 与 `process_names` 都不填时，任一已知代理核心在运行就算通过。
- **配置格式**：`config_format` 默认 `auto`。`.yaml`/`.yml` 按 Clash/Mihomo 解析；`.json` 按顶层键区分 sing-box（`route`、`tun` 或 `inbounds[].type`）与 Xray（`routing`）。也可以强制指定 `clash`、`sing-box`、`xray`。
- **运行配置路径**：填客户端实际加载的那一份。留空（`""`，quickstart 生成的配置就是空的）时，只在有明确默认位置的客户端里自动查找：FlClash 的 `%APPDATA%\com.follow\clash\config.yaml`、Clash Verge Rev 的 `%APPDATA%\io.github.clash-verge-rev.clash-verge-rev\clash-verge.yaml`；没指定客户端时取其中最近修改的一份。其他客户端不猜路径，找不到时三项配置检查为 `unknown`，检测过程里写明“没有找到运行配置”。常见位置如下，仍以客户端当前设置为准。

| 客户端 | 常见运行配置位置（示例，需自行确认） |
| --- | --- |
| FlClash | `%APPDATA%\com.follow\clash\config.yaml` |
| Clash Verge Rev | `%APPDATA%\io.github.clash-verge-rev.clash-verge-rev\` 下当前 profile 生成的运行配置 |
| Clash Nyanpasu | `%APPDATA%\io.github.clash-nyanpasu.clash-nyanpasu\` 下当前 profile |
| sing-box | 客户端设置里显示的实际配置文件（`config.json`） |
| Hiddify | 客户端生成的 `config.json`（以界面显示的路径为准） |
| v2rayN | 客户端生成的 `config.json`（以界面显示的路径为准） |
| NekoRay / NekoBox | `%APPDATA%\nekoray\config\config.json` 或客户端当前 profile |

不同格式能表达的项目不同：Clash/Mihomo 能读 `ipv6`、`tun.enable`、`tun.strict-route`、`dns-hijack`；sing-box 能读 `tun`／`inbounds[type=tun]` 的 `enable`、`strict_route`、`inet4/inet6_address` 或 1.11+ 的 `address` 列表，以及 `route.rules` 的 `hijack-dns`；Xray 能读 `dns.queryStrategy`、`routing.domainStrategy` 和 `sniffing.destOverride` 里的 `dns`。读不出的项显示 `unknown`，不按通过处理。

## 双击启动与安装

**Windows 安装程序（推荐）：**Release 附带的 `CCGuard-Setup-<版本>.exe` 由 GitHub Actions 从源码构建（PyInstaller + Inno Setup），按当前用户安装到 `%LOCALAPPDATA%\Programs\CCGuard`，不需要 Python 和管理员。未做代码签名，SmartScreen 可能提示“更多信息 → 仍要运行”。

**macOS 安装包（Apple Silicon）：**Release 附带的 `CCGuard-<版本>-macOS-arm64.dmg` 由 GitHub Actions `macos-latest` 从源码构建（PyInstaller + ad-hoc 签名）。打开 DMG 将 `CCGuard.app` 拖入 `/Applications`（应用程序）即可。因未使用付费开发者证书签名，首次打开若 Gatekeeper 拦截，可在“系统设置 → 隐私与安全性”里点击“仍要打开”，或核对 SHA-256 后运行 `xattr -dr com.apple.quarantine /Applications/CCGuard.app`。

**Python 版：**Windows 可双击 `CCGuard.pyw` / `CCGuard.cmd`，macOS 可运行 `python3 scripts/monitor.py quickstart`。首次运行会自动生成配置（Windows 写入 `%LOCALAPPDATA%\CCGuard\monitor.json`，macOS 写入 `~/Library/Application Support/CCGuard/monitor.json`）并打开面板。

## 快速开始（推荐）

一条命令生成配置并打开面板：

```sh
python scripts/monitor.py quickstart
```

- 自动读取本机主机名，识别正在运行的已知代理核心与 TUN，写入默认配置路径，然后打开窗口 + 托盘／菜单栏。已有配置不会覆盖。
- macOS 上由于普通用户无权直接读取 `/dev/pf`，`quickstart` 默认设置 `firewall.expect_default_block: false`、`min_allow_rules: 0`；Windows 上默认 `expect_default_block: true`、`min_allow_rules: 0`。
- `--no-launch` 只生成配置；`--client <预设>` 指定客户端；`--runtime-config <绝对路径>` 指定运行配置；`--autostart` 同时开启开机自启。
- 快速配置默认不校验放行规则数量（`min_allow_rules: 0`），也不校验 DNS 期望值（`expect_dns_servers: []`）；需要时在设置页或 JSON 里补。
- 配置里没有订阅、节点、密码或令牌；`runtime_config` 留空时三项配置检查显示 `unknown`。

## 首次配置

1. 确认防护已部署：默认出站 Block、`guardian-*` 放行规则存在、TUN 正常。想省去手工填写，用上面的 `quickstart`。
2. 把 `assets/monitor/config.example.json` 复制到本机私有目录。
3. `target` 填 `python -c "import platform; print(platform.node())"` 的精确输出。
4. `proxy.client` 填上表里的预设；TUN 名称不确定就保持 `auto`。
5. `proxy.runtime_config` 填客户端实际加载的运行配置绝对路径；不想检查配置项就留空。
6. `proxy.process_names` 可省略（用预设）或填核心进程名；`proxy.tun_match` 只在自动识别不到时补充。
7. 不填写任何订阅、节点、密码或令牌；配置里没有这些字段。

## 启动与入口

```sh
python scripts/monitor.py quickstart                                    # 一条命令生成配置并打开面板（推荐）
python scripts/monitor.py detect                                        # 只读列出候选核心与 TUN 网卡（不需要配置）
python scripts/monitor.py check  --config <private>/monitor.json          # 单次采集，输出 JSON
python scripts/monitor.py gui    --config <private>/monitor.json --tray   # 独立窗口 + 托盘（默认入口）
python scripts/monitor.py serve  --config <private>/monitor.json          # 本地网页（备选）
python scripts/monitor.py desktop --config <private>/monitor.json --output <新目录>
python scripts/monitor.py autostart-enable --config <private>/monitor.json    # 可选：登录后自动打开面板到托盘
python scripts/monitor.py autostart-disable      # 关闭开机自启
python scripts/monitor.py autostart-status       # 查看开机自启状态
python scripts/monitor.py register-notifier --config <private>/monitor.json   # 可选：通知以 CCGuard 署名（在开始菜单建一个入口）
python scripts/monitor.py unregister-notifier     # 撤销上一项
python scripts/monitor.py notifier-status         # 查看是否已注册
```

- **候选识别**（`detect`）：不需要配置，只读列出正在运行的已知代理核心、候选 TUN 网卡（名称／描述／状态）和可能的 `client` 预设，用来填写首次配置；只在 Windows 上可用，不联网。
- **开机自启**（`autostart-*`）：默认关闭。`autostart-enable` 只在当前用户 Startup 目录创建一个带 CCGuard 身份的 `CCGuard.lnk`，目标为 `gui --config <配置> --tray --start-hidden`，登录后自动打开面板并隐藏到托盘；不需要管理员。`autostart-disable` 只删除这个快捷方式，`autostart-status` 查看状态。移动程序目录或配置文件后需要重新开启。面板左侧栏的「开机自启」复选框调用同一组动作。
- **通知名称**：Windows 按发送程序给通知署名，托盘运行在 PowerShell 里，所以默认显示「Windows PowerShell」。未打包的程序要用自己的名字，必须有一个带程序身份（`System.AppUserModel.ID` = `CCGuard.Monitor`）的开始菜单快捷方式；只写注册表的身份会被 Windows 静默丢弃（Windows 11 26300 实测）。`register-notifier` 只在当前用户的开始菜单目录（`%APPDATA%\Microsoft\Windows\Start Menu\Programs\CCGuard.lnk`）创建这一个快捷方式，不需要管理员；它同时是启动面板的入口。同名快捷方式不属于 CCGuard 时拒绝覆盖。`unregister-notifier` 只删除带本程序身份的这一个快捷方式。托盘只在快捷方式存在、且系统里 CCGuard 的通知未被关闭时发 Toast（首次发送前系统报告的开关值为空，按未关闭处理）；被关闭或系统通知接口不可用时回退为气泡，告警不丢。重启托盘后生效；移动程序目录或配置后需重新注册。需要用户确认后再执行注册。

- **独立窗口**（`gui`）：tkinter 面板，左侧栏导航（状态 / 日志 / 设置）+ 状态卡片 + ttk 设置控件；设置页可调采集间隔、通知冷却、通知项和暂停提醒，并可「打开配置」直接编辑 JSON；左侧栏「开机自启」可切换登录自启。`--start-hidden` 与 `--tray` 一起用时，启动后直接隐藏到托盘（autostart 入口使用）。窗口图标与托盘图标是按整体状态换色的盾牌，内含白色符号，色弱时也能区分：绿 ✓ 正常、橙 ! 降级、红 ✕ 失效、灰 — 未知。
- **关闭窗口**会先询问：隐藏到托盘（监测与托盘提醒继续）或直接关闭（停止监测）；取消则保持打开。未启动托盘时只提供关闭或取消。隐藏后双击托盘，或用托盘菜单「打开面板」，即可恢复窗口。
- **网页备选**（`serve`）：只监听 `127.0.0.1` 的随机端口，路径带随机会话令牌，并校验 `Host`、`Origin`、`Sec-Fetch-Site`，带严格 CSP。
- `--idle-minutes` 只作用于 `serve`（默认 15 分钟无访问自动退出；`0` 表示不自动退出）。
- `desktop` 生成 `.lnk`（只支持 Windows），不写自启项；入口固定带 `--tray`，关掉页面后托盘继续提醒。移动程序目录或配置后需要重新生成。需要登录自启时用 `autostart-enable`，它单独创建当前用户 Startup 快捷方式。

## 检查项与判定

| ID | 检查 | 失败时 |
| --- | --- | --- |
| `proxy_core` | 配置的进程名、客户端预设或已知代理核心是否在运行 | `fail` |
| `tun_adapter` | 配置的 TUN 网卡或自动识别到的 TUN 存在且 Up | `fail` |
| `default_route` | `0.0.0.0/0` 最低度量路由的接口是否为 TUN | `fail` |
| `firewall_block` | 三档防火墙启用且默认出站为 Block | `fail` |
| `guardian_rules` | 启用的放行规则数量是否达到配置下限 | `degraded` |
| `core_ipv6` | 运行配置是否关闭 IPv6（按 Clash／sing-box／Xray 分别解析） | `degraded` |
| `strict_route` | 运行配置是否开严格路由（Clash `tun.strict-route`、sing-box `strict_route`） | `degraded` |
| `dns_hijack` | 运行配置是否接管 53 端口 DNS（Clash `dns-hijack`、sing-box `hijack-dns`、Xray DNS sniffing） | `degraded` |
| `dns_servers` | 物理网卡 DNS 等于期望值 | `degraded` |
| `os_ipv6` | 物理网卡 IPv6 绑定已禁用 | `degraded` |

`overall`：任一 `fail` → `fail`；否则任一 `degraded` → `degraded`；全部 `ok` → `ok`；其余 → `unknown`。查询失败、权限不足或数据缺失一律记 `unknown`，不推测为通过。

`core_ipv6`、`strict_route`、`dns_hijack` 是尽力而为的映射：所选格式无法表达、键名版本不同或配置留空时记 `unknown`，需人工核对，不当作通过。

物理网卡按接口描述排除自动识别到的 TUN 以及 `Meta Tunnel`、`sing-tun`、`Mihomo`、`Clash`、VMware、Hyper-V、ZeroTier、Bluetooth、回环等虚拟网卡；只检查状态为 Up 的接口。

## 通知

- **独立窗口**：WebView 面板左侧栏导航（状态 / 出口 / 防漏与清单 / 历史 / 日志 / 设置 / 关于），顶部标题随页面切换更新；状态页横幅提供“暂时放行出站 / 恢复出站阻止”开关（需要二次确认和 Windows 管理员 UAC 授权，仅切换三档防火墙的默认出站；放行前会先强制关闭并复核 Claude 桌面版与 `CoworkVMService` 已停止，防止关闭代理使用加速器等工具时出现 Claude 直连漏出；点“恢复出站阻止”前会免提权只读检查 `HNetCfg.FwPolicy2`，核对代理核心、TUN 网卡与配套出站放行规则/接口排除是否就绪，缺少规则时弹出警告并附管理员 PowerShell 放行命令以防误锁断网）；状态页在`防护已失效`且 Claude 仍在运行时显示联动提醒并提供一键关闭；日志页与关于页支持一键复制脱敏诊断摘要（不含 IP、路径或节点名）。WebView 设置页可直接调整客户端预设、配置格式、运行配置路径（支持自动查找与浏览选择）以及采集间隔、通知冷却、通知项和暂停提醒，并可「打开配置」直接编辑 JSON。tkinter 回退面板保留状态、日志和通知设置页。「保存到配置」先完整校验再原子替换文件，校验不过时原配置不动；`alerts.paused` 是可选布尔值。左侧栏「开机自启」是显式开关，默认关闭。
- **关闭窗口**：用 `--tray` 启动且托盘仍在时，可选隐藏到托盘、直接关闭或取消；没有托盘时只提供关闭或取消，避免窗口隐藏后无法找回。
- **托盘**：`--tray` 启动后常驻，每 2 秒读取监测进程写出的 `state.json`；图标与悬停文字按整体状态换色换字。通知规则（`tray-alerts.ps1`）：
  - 任一检查变为**失效**立即通知，不受冷却限制，包括恢复后再次失效、从降级升级为失效；
  - `alerts.notify_states` 里的其他状态（默认降级）每项在冷却时间内最多通知一次；
  - 从失效或降级回到正常时提示恢复；从未知回到正常（例如启动时第一轮较慢）不提示；
  - 连续 30 秒所有检查都是未知（读不到本机状态）时提醒一次，恢复后再提示；
  - 状态超过 3 个采集周期且至少 60 秒没有更新时提示「监测已停止更新」；
  - 监测进程意外退出或被结束时提示「CCGuard 已停止」，10 秒后托盘退出（`-OwnerPid`）。正常退出会先关闭托盘，不会误报。
  - 从状态写入到发出通知实测约 1 秒；加上采集间隔，防护失效到收到通知通常在 8 秒内。
- **暂停**：面板设置里的「暂停提醒」写入状态的 `paused` 字段，托盘同时生效；托盘菜单里的「暂停提醒」只影响本次托盘进程。面板修改的采集间隔与冷却也经 `state.json` 同步给托盘，「已停止更新」按当前间隔判断。
- **网页备选**：点击「开启通知」授权后，检查项状态跃迁时弹出浏览器通知。
- 只报告状态与检查项名称，不含 IP、路径、节点或配置值。
- Windows 专注助手或通知设置可能吞掉气泡；以面板显示为准。

## 故障时怎么办

1. 先看面板哪一项变色，按 ID 对照上面表格。
2. `fail` 项按既有流程处理：核心与 TUN 由客户端恢复；防火墙默认出站被改回 Allow 时按回滚命令恢复。
3. `degraded` 项通常是配置漂移：订阅更新或客户端升级可能改回 DNS 覆写、关闭严格路由或更换配置键名，恢复后重新核对。
4. 核心、TUN 或配置项长期显示 `unknown`：先用 `detect` 核对进程名和网卡名，再检查 `config_format` 与 `runtime_config` 是否指向客户端实际加载的配置。

<a id="principles"></a>
## 检测原理与检测日志

监测每 5 秒（`alerts.interval_seconds`）用一次 PowerShell 查询读取本机状态，再在 Python 里逐项判定。每一项都会记下它读了什么、为什么得出这个状态，面板里点开检查卡片的“检测过程”就是这些记录；`check` 命令输出的 JSON 里是每项的 `source` 和 `evidence`。

| 检查 | 数据来源 | 判定 | 检测过程里写什么 |
| --- | --- | --- | --- |
| 代理核心 | `Get-Process` | 期望的进程名（配置、客户端预设或已知核心）里至少一个在运行 | 读到的进程数、期望的进程名、实际在运行的那个 |
| TUN 网卡 | `Get-NetAdapter` | 按配置的网卡名或 TUN 特征找到网卡，且状态为 Up | 网卡数、查找方式、找到的网卡名和状态 |
| 默认路由 | `Get-NetRoute`（IPv4 默认路由） | 跃点之和最小、实际生效的那条默认路由走 TUN 网卡 | 每条默认路由的接口和跃点、生效的是哪块网卡 |
| 防火墙默认阻止 | `Get-NetFirewallProfile` | 三个配置文件都启用，且默认出站为阻止 | 每个配置文件是否启用、默认出站是允许还是阻止 |
| 放行规则 | `Get-NetFirewallRule -Direction Outbound -Action Allow -Enabled True` | 名称以 `guardian-` 开头的规则数量达到下限 | 出站放行规则总数、匹配前缀的数量和下限 |
| 核心 IPv6、严格路由、DNS 接管 | 代理核心的运行配置文件（Clash YAML、sing-box／Xray JSON，只读白名单字段） | IPv6 关闭、严格路由开启、53 端口 DNS 被接管 | 配置格式，读到的值（`ipv6 = false` 这类） |
| 网卡 DNS | `Get-DnsClientServerAddress -AddressFamily IPv4` | 已连接的物理网卡 DNS 等于配置的期望值 | 物理网卡名、期望地址个数、每块网卡是否一致 |
| 系统 IPv6 | `Get-NetAdapterBinding -ComponentID ms_tcpip6` | 已连接的物理网卡都禁用了 IPv6 绑定 | 每块物理网卡的 IPv6 绑定状态 |

- 查询由一个常驻、无窗口的 PowerShell 进程执行：启动时加载一次网络和防火墙模块，之后每轮只发一个“采集”请求，本机实测每轮约 1 秒（每轮新开 PowerShell 时约 15 秒，偶尔超时）。放行规则列表查询较慢（约 4 秒）且很少变化，每 60 秒刷新一次，其余各项每轮都读。某轮超过 20 秒没有结果，就结束这个进程，下一轮换新的；CCGuard 退出时它随之退出。
- 托盘在状态超过 3 个采集间隔且至少 60 秒没有更新时，才提示“监测已停止更新”。
- 查询失败、权限不足或数据缺失记为“未知”，检测过程里写明读取失败，不推测为正常。
- 检测过程只写进程名、网卡名、配置文件名、数量和判定结果，**不写 IP 地址和文件路径**：状态文件会交给托盘和本地网页，同样的规则在测试里强制检查。
- 物理网卡按接口描述排除 TUN 和常见虚拟网卡，只看状态为 Up 的接口。

<a id="exit-score"></a>
## 出口评分（联网，手动）

第三方评分仅反映地址信誉。面板“出口”页点“检测”（或命令行 `monitor.py ip-score`）时查询当前出口，只发两个请求，都走本机当前网络：

1. `https://1.1.1.1/cdn-cgi/trace`：Cloudflare 返回它看到的出口 IP 和接入节点。
2. `https://ip.net.coffee/api/iprisk/<出口 IP>`：返回该 IP 的信任分、类型（住宅／机房／移动）、所在地、运营商、时区，以及 VPN／代理／Tor／滥用标记。

- **不连接 Claude：**两个请求都不访问 claude.ai 或 anthropic.com，检测本身不会在 Claude 那边留下访问。完整检测页 https://ip.net.coffee/claude/ 会从浏览器访问 claude.ai，所以面板只在你自己的浏览器里打开它。
- **评分规则与页面一致：**95 分以上“极度纯净”，80 以上“纯净”，50 以上“良好”，25 以上“中性”，更低为“可疑”；出口在中国大陆、香港、澳门、俄罗斯、朝鲜、伊朗、叙利亚、古巴、白俄罗斯、委内瑞拉时记 0 分（不可访问）。面板颜色：80 分以上绿色，50–79 橙色，其余红色。出口为 IPv6 时单独提示。
- **发出了什么：**出口 IP 会以完整形式发给 ip.net.coffee（写在请求路径里），Cloudflare 会看到你的连接。面板、日志和命令行输出只显示前两段（如 `203.0.*.*`），结果只留在内存里，不写入历史文件。
- **与浏览器页的差别：**这里评的是 Cloudflare 看到的出口。若代理规则让 claude.ai 走另一个节点，Claude 看到的出口可能不同；以浏览器打开的详情页为准。
- **显示的信息**：位置；地区核对（Cloudflare 判断的地区与 IP 库国家是否一致）；类型（住宅／机房／移动）；ASN 与网络；运营商类型与名称（机房 IP 附机房名）；风险标记（VPN、代理、Tor、滥用记录、爬虫逐项）；滥用评分；反向解析（只显示域名部分，去掉含 IP 的主机名）；RPKI 路由来源校验；出口时区与本机时区（本机时区由面板在本地读取，不发出）；Cloudflare 接入节点、TLS 与 HTTP 版本。网段（CIDR）和完整反向解析含 IP，不显示。
- **检测过程**列出每个请求、返回的节点和地区、得分与标记；地区不一致时单独提示；请求失败时写明原因。

<a id="claude-app"></a>
## Claude 运行状态与开机自启

Claude 桌面版以 MSIX 包安装（包名 `Claude_pzs8sxrjxfjjc`），关掉窗口后通常仍在后台运行，Claude Code 会话也由它托管。安装包还注册了 Windows 服务 `CoworkVMService`（显示名 Claude，以 LocalSystem 运行，开机自动启动，程序为包内的 `cowork-svc.exe`）。以为它已经退出、随后关掉代理或切换网络，后台的 Claude 就会用新网络连出去。

- **使用建议**：防漏与清单页写明建议使用 Claude 桌面版（Desktop），不建议使用命令行版 Claude Code（CLI）。
- **运行状态**：每 5 秒读一次进程列表（Toolhelp 快照 + 进程映像路径），路径在 `\WindowsApps\Claude_` 或经典安装的 `\AnthropicClaude\` 下的算 Claude 桌面版，路径含 `\claude-code\` 的子进程算 Claude Code 会话；再看这些进程有没有可见窗口。`CoworkVMService` 在运行也算 Claude 在运行。没有窗口但在运行时，面板顶部显示“Claude 后台运行”，侧栏“防漏与清单”页标出“后台”。只看进程，不连接 Claude，不读它的数据。单独安装的 Claude Code 命令行不在其中。
- **关闭**：确认后依次：对 Claude 的根进程执行 `taskkill /T /F`，结束整棵进程树，包括它托管的 Claude Code 会话；按进程的包标识结束剩下的 Claude 附属进程（如它的 RuntimeBroker）；用 `sc stop` 停止 `CoworkVMService`（服务的访问控制允许已登录用户停止，不需要管理员）。未保存的输入会丢失。
- **开机自启**：查三处，只列名字含 Claude 或 Anthropic 的项：
  1. MSIX 应用启动任务：`HKCU\Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\SystemAppData\<包名>\<任务名>` 的 `State`（0 已禁用、1 用户已禁用、2 已启用、3 策略禁用、4 策略启用）。关闭时写 `State=1`，与“设置 → 应用 → 启动”里关掉开关相同；3、4 由组策略控制，不改。
  2. `HKCU\...\CurrentVersion\Run` 里的值。
  3. 当前用户启动文件夹里的快捷方式。
  后两项关闭时在 `StartupApproved` 里写入“已禁用”标记，与任务管理器的“禁用”相同，原条目保留，可在任务管理器里重新启用。“打开系统启动设置”直接跳到“设置 → 应用 → 启动”。

<a id="claude-code-checklist"></a>
## Claude Code 检查清单

条目参考 [ip.net.coffee 的 Claude Code 稳定使用指南](https://ip.net.coffee/claude/claudecode.html)，作为本机排查参考，共 13 项。每项写明为什么、怎么做，能判断的给出“正常／需调整／未知”，不能从本机判断的标“自查”；顶部汇总各状态数量，未测出口时提供“去检测出口”按钮，存在需调整项时支持一键展开。

| 项 | 依据 |
| --- | --- |
| 出口 IP 类型与地区 | 出口评分：住宅、无 VPN／代理标记、地区可用为正常 |
| 出口 IP 固定 | 本次运行最近两次成功的手动检测以随机密钥计算地址摘要后比较，失败不覆盖基准。关闭面板进程即清空，无法观测两次采样之间的变化 |
| 本机时区与出口一致 | 出口评分返回的 IANA 时区与本机 UTC 偏移比对 |
| 只走 TCP | 自查（关闭节点的 UDP／QUIC） |
| TLS 指纹 | 代理配置的 `global-client-fingerprint` 或节点的 `client-fingerprint` |
| DNS 走代理 | DNS 接管与网卡 DNS 两项检查 |
| 关闭 IPv6 | 核心 IPv6 与系统 IPv6 两项检查 |
| Claude 分流规则 | 配置里是否覆盖 `anthropic.com`／`claude.ai`／`claude.com`，是否指向 `DIRECT` 或含 `REJECT` |
| 规则顺序 | Claude 规则是否排在 GEOIP、GEOSITE、MATCH 等大范围规则之前 |
| 长连接 | `disable-keep-alive` 没有打开 |
| 并发与使用节奏 | 自查 |
| 网络路径短 | 出口评分：出口所在地区位于亚洲或北美为正常 |
| 保护账号与登录凭据 | 自查账号、会话和密钥是否共享 |

只读取 Clash／Mihomo 格式的运行配置，结果里只有模式、计数、规则序号、是否缺失必需域名和是否含直连／拦截标记，不含节点名、分组名、地址和凭据。

<a id="tray-quit"></a>
## 托盘退出与打开面板

- 托盘菜单“退出”先弹出确认；确认后托盘写一个退出请求文件，面板收到后连同监测一起退出，不会再自动恢复窗口。只是托盘进程意外退出时，面板仍会重新显示，避免没有任何入口。
- “打开面板”会恢复最小化的窗口并把它放到最前面。
- 托盘进程按每显示器 DPI 感知运行，高分屏下菜单文字清晰。

<a id="updates"></a>
## 检查更新与安装

- **关于页**：显示当前版本、作者（`SumitaRinku`）、开源许可（`GPL-3.0-only`）以及 GitHub 仓库、问题反馈、发布页和复制诊断摘要入口。
- 手动：“关于”页点“检查更新”，只读 GitHub 上本仓库的发布列表。GitHub 接口未登录时同一 IP 每小时只给 60 次，代理出口 IP 常被多人共用，可能返回 “rate limit exceeded”；这时改读不受该限制的普通页面：`github.com/SumitaRinku/CCGuard/releases/latest` 的跳转给出最新版本号，该版本附带的 `release-notes.json`（raw.githubusercontent.com）给出更新日志，安装程序和校验文件按发布的固定文件名下载，照样校验 SHA-256。
- 自动（默认开启，可关闭）：每天最多检查一次，时间记在配置旁的 `prefs.json`，有新版本时面板顶部提示；可在“关于”页取消勾选。
- 安装（仅安装版）：点“下载并安装”并确认后，从本仓库 Release 下载 `CCGuard-Setup-<版本>.exe` 和 `SHA256SUMS-installer-<版本>.txt`，哈希一致才运行；CCGuard 先退出，安装程序以 `/SILENT /RELAUNCH` 静默覆盖安装后重新打开 CCGuard。只接受本仓库发布页下的地址和规范的文件名，哈希不符时删除下载、不安装。安装程序存放在配置旁的 `updates` 目录。

## 不做的事

- 监测引擎不改系统设置；防火墙仅在状态页点击“暂时放行出站 / 恢复出站阻止”且经管理员 UAC 确认后切换默认出站，恢复阻止前的放行规则检查（`HNetCfg.FwPolicy2`）只读且不提权，不修改或增删 `guardian-*` 放行规则，不改路由和代理配置，不重启代理核心。
- 只在你确认时结束 Claude 进程或关闭它的开机自启（或放行出站前先中止运行中的 Claude）；不启动、不登录 Claude，不读它的数据。
- 不读取代理节点、订阅链接与凭据。
- 只在你开启时写开机自启（当前用户 Startup 里一个快捷方式）和通知署名用的开始菜单入口，都可撤销。

## 已知限制

- 托盘依赖 PowerShell 与 WinForms；通知可能被系统专注助手抑制，以面板显示为准。
- 客户端升级可能改变进程名、TUN 名称或配置键名；自动识别不到时用 `process_names`、`tun_match`、`config_format` 显式指定。
- 开机自启依赖程序目录和配置路径不变，移动后重新开启。
