"""Optional user-initiated toggle for Windows Firewall default outbound action (Allow/Block).

Monitoring itself (monitor.py) stays strictly read-only without elevation. Only when the user
clicks the status-page toggle and confirms the native Windows UAC prompt does this module
invoke an elevated PowerShell command to switch DefaultOutboundAction across Domain, Private
and Public profiles. Only the two whitelisted actions ('Allow', 'Block') are ever accepted.

Before restoring 'Block', inspect_block_readiness performs a non-elevated read-only check of
active firewall rules, excluded interfaces, proxy processes, and TUN adapters so the UI can warn
about missing outbound allow rules before locking the host offline.
"""
import json
from pathlib import Path, PurePosixPath
import platform
import re
import subprocess

ACTIONS = ('Allow', 'Block')
PROFILE_BITS = (1, 2, 4)
PROFILE_NAMES = {1: '域', 2: '专用', 4: '公用'}
PF_ANCHOR = 'ccguard'
PF_ANCHOR_FILE = PurePosixPath('/etc/pf.anchors/ccguard')
PF_CONF_FILE = PurePosixPath('/etc/pf.conf')


class FirewallError(Exception):
    pass


class FirewallCancelledError(FirewallError):
    pass


def macos_command(action):
    """Elevated osascript command toggling the isolated `ccguard` PF anchor."""
    if action not in ACTIONS:
        raise FirewallError('不支持的防火墙动作。')
    if action == 'Allow':
        shell = '/sbin/pfctl -a %s -F rules' % PF_ANCHOR
    else:
        shell = '/sbin/pfctl -a %s -f %s && (/sbin/pfctl -e 2>/dev/null || true)' % (
            PF_ANCHOR, PF_ANCHOR_FILE.as_posix())
    script = 'do shell script "%s" with administrator privileges' % shell.replace('\\', '\\\\').replace('"', '\\"')
    return ['osascript', '-e', script]


def command(action):
    """Elevated Set-NetFirewallProfile command for a whitelisted action; prompts via Windows UAC."""
    if action not in ACTIONS:
        raise FirewallError('不支持的防火墙动作。')
    inner = (
        'try { Set-NetFirewallProfile -Profile Domain,Private,Public -DefaultOutboundAction %s '
        '-ErrorAction Stop } catch { exit 1 }' % action
    )
    outer = (
        'try { '
        "$p = Start-Process -FilePath powershell.exe "
        "-ArgumentList '-NoProfile','-NonInteractive','-WindowStyle','Hidden','-Command','%s' "
        '-Verb RunAs -WindowStyle Hidden -PassThru -Wait -ErrorAction Stop; '
        'exit $p.ExitCode '
        '} catch { '
        '$ex = $_.Exception; '
        'if (($ex -and $ex.PSObject.Properties["NativeErrorCode"] -and $ex.NativeErrorCode -eq 1223) '
        '-or ($ex.InnerException -and $ex.InnerException.PSObject.Properties["NativeErrorCode"] '
        '-and $ex.InnerException.NativeErrorCode -eq 1223) '
        '-or ($ex -and $ex.Message -match "canceled|取消")) { exit 1223 } '
        'exit 1 '
        '}'
    ) % inner
    return ['powershell.exe', '-NoProfile', '-NonInteractive', '-WindowStyle', 'Hidden', '-Command', outer]


def set_default_outbound(action, run=subprocess.run, system=None):
    """Switch Windows Firewall default outbound action or macOS PF `ccguard` anchor."""
    sys_name = system or platform.system()
    if sys_name == 'Darwin':
        argv = macos_command(action)
        try:
            proc = run(argv, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                       encoding='utf-8', errors='replace', timeout=120)
        except (OSError, subprocess.TimeoutExpired):
            raise FirewallError('无法启动管理员授权以修改 macOS PF 防火墙。') from None
        if proc.returncode == 0:
            return {'ok': True, 'action': action}
        err = (proc.stderr or '').lower()
        if '-128' in err or 'user canceled' in err or 'cancel' in err or '取消' in err:
            raise FirewallCancelledError('已取消管理员授权，防火墙未修改')
        raise FirewallError('修改 macOS PF 出站策略失败（退出码 %s）' % proc.returncode)
    if sys_name != 'Windows':
        raise FirewallError('只支持在 Windows 和 macOS 上修改防火墙。')
    argv = command(action)
    try:
        proc = run(argv, capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=120,
                   creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
    except (OSError, subprocess.TimeoutExpired):
        raise FirewallError('无法启动管理员授权以修改防火墙。') from None
    if proc.returncode == 0:
        return {'ok': True, 'action': action}
    if proc.returncode == 1223:
        raise FirewallCancelledError('已取消管理员授权，防火墙未修改')
    raise FirewallError('修改防火墙默认出站失败（退出码 %s）' % proc.returncode)


def readiness_probe_command():
    """Read-only non-admin PowerShell probe of outbound allow rules, exclusions, cores, and adapters."""
    script = (
        "$ErrorActionPreference = 'SilentlyContinue'; "
        "[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false; "
        "$fw = New-Object -ComObject HNetCfg.FwPolicy2; "
        "$rules = New-Object 'System.Collections.Generic.List[object]'; "
        "foreach ($r in $fw.Rules) { "
        "if ($r.Enabled -and $r.Direction -eq 2 -and $r.Action -eq 1) { "
        "$app = ''; "
        "if ($r.ApplicationName) { "
        "try { $app = [System.IO.Path]::GetFileName([string]$r.ApplicationName) } catch { $app = '' } "
        "} "
        "$ifaces = New-Object 'System.Collections.Generic.List[string]'; "
        "if ($r.Interfaces) { foreach ($i in @($r.Interfaces)) { if ($i) { $ifaces.Add([string]$i) } } } "
        "$rules.Add([pscustomobject]@{ profiles = [int]$r.Profiles; app = $app; interfaces = $ifaces.ToArray(); remote = [string]$r.RemoteAddresses }) "
        "} "
        "} "
        "$excluded = [ordered]@{}; "
        "foreach ($p in @(1, 2, 4)) { "
        "$list = New-Object 'System.Collections.Generic.List[string]'; "
        "$ex = $fw.ExcludedInterfaces($p); "
        "if ($ex) { foreach ($i in @($ex)) { if ($i) { $list.Add([string]$i) } } } "
        "$excluded[[string]$p] = $list.ToArray() "
        "} "
        "$adapters = @([System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() | ForEach-Object { "
        "[pscustomobject]@{ Name = [string]$_.Name; InterfaceDescription = [string]$_.Description; Status = [string]$_.OperationalStatus } "
        "}); "
        "$procs = @([System.Diagnostics.Process]::GetProcesses() | ForEach-Object { $_.ProcessName } | Sort-Object -Unique); "
        "$out = [ordered]@{ active_profiles = [int]$fw.CurrentProfileTypes; excluded = $excluded; rules = $rules.ToArray(); processes = $procs; adapters = $adapters }; "
        "[Console]::Out.WriteLine(([pscustomobject]$out | ConvertTo-Json -Depth 4 -Compress))"
    )
    return ['powershell.exe', '-NoProfile', '-NonInteractive', '-WindowStyle', 'Hidden', '-Command', script]


def _as_list(value):
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return list(value)
    return [value]


def _ps_quote(text):
    return str(text).replace("'", "''")


def _rule_slug(text, fallback):
    cleaned = re.sub(r'[^a-z0-9]+', '-', str(text or '').lower()).strip('-')
    return cleaned or fallback


def evaluate_block_readiness(probe, core_names, tun_name='', tun_up=True, proxy_core_running=True, running_cores=()):
    """Check whether proxy core + TUN outbound allow rules/exclusions are ready for DefaultOutboundAction=Block."""
    probe = probe if isinstance(probe, dict) else {}
    try:
        active_profiles = int(probe.get('active_profiles') or 0) & 7
    except (TypeError, ValueError):
        active_profiles = 0
    required = active_profiles or 7
    core_targets = {str(n).casefold().removesuffix('.exe') for n in (core_names or ()) if n}

    raw_rules = probe.get('rules')
    if isinstance(raw_rules, dict):
        raw_rules = [raw_rules]
    elif not isinstance(raw_rules, list):
        raw_rules = []

    raw_excluded = probe.get('excluded') if isinstance(probe.get('excluded'), dict) else {}
    excluded = {
        str(b): {str(i).casefold() for i in _as_list(raw_excluded.get(str(b))) if str(i).strip()}
        for b in PROFILE_BITS
    }

    tun_cf = str(tun_name or '').strip().casefold()
    core_rule_ok = False
    core_rule_partial = False
    tun_rule_ok = False
    tun_rule_partial = False
    claude_bypass_rule = False

    for rule in raw_rules:
        if not isinstance(rule, dict):
            continue
        try:
            profiles = int(rule.get('profiles') or 0)
        except (TypeError, ValueError):
            profiles = 0
        app_raw = str(rule.get('app') or '').strip()
        app_stem = Path(app_raw).name.casefold().removesuffix('.exe') if app_raw else ''
        ifaces = [str(i).strip() for i in _as_list(rule.get('interfaces')) if str(i).strip()]
        ifaces_cf = {i.casefold() for i in ifaces}
        remote = str(rule.get('remote') or '*').strip()
        covers_required = (profiles & required) == required
        covers_any = (profiles & 7) != 0

        if app_stem and app_stem in core_targets:
            if covers_required:
                core_rule_ok = True
            elif covers_any:
                core_rule_partial = True

        if tun_cf and not app_stem and remote in ('', '*') and tun_cf in ifaces_cf:
            if covers_required:
                tun_rule_ok = True
            elif covers_any:
                tun_rule_partial = True

        if (profiles & required) != 0 and app_stem == 'claude' and not ifaces:
            claude_bypass_rule = True

    if tun_cf and not tun_rule_ok:
        required_bits = [b for b in PROFILE_BITS if (required & b) != 0]
        if required_bits and all(tun_cf in excluded.get(str(b), ()) for b in required_bits):
            tun_rule_ok = True

    core_choices = [str(n).strip() for n in (running_cores or ()) if str(n).strip()] or [
        str(n).strip() for n in (core_names or ()) if str(n).strip()
    ]
    preferred_raw = core_choices[0] if core_choices else '代理核心'
    preferred_core = preferred_raw[:-4] if preferred_raw.lower().endswith('.exe') else preferred_raw
    tun_label = tun_name or 'TUN 网卡'

    issues = []
    if not proxy_core_running:
        issues.append({'code': 'PROXY_CORE_NOT_RUNNING', 'text': '代理核心当前未运行，恢复阻止后无法联网'})
    if not tun_up:
        issues.append({'code': 'TUN_NOT_UP', 'text': 'TUN 虚拟网卡未启用，恢复阻止后普通软件无法联网'})
    if not core_rule_ok:
        if core_rule_partial:
            issues.append({
                'code': 'CORE_OUTBOUND_RULE_PROFILE_MISMATCH',
                'text': '代理核心（%s）的出站放行规则未覆盖当前网络类型，恢复阻止后可能断网' % preferred_core,
            })
        else:
            issues.append({
                'code': 'CORE_OUTBOUND_RULE_MISSING',
                'text': '未检测到代理核心（%s）的出站放行规则，代理核心将无法连接服务器' % preferred_core,
            })
    if not tun_rule_ok:
        if tun_rule_partial:
            issues.append({
                'code': 'TUN_OUTBOUND_RULE_PROFILE_MISMATCH',
                'text': 'TUN 网卡（%s）的出站放行规则未覆盖当前网络类型，普通软件可能断网' % tun_label,
            })
        else:
            issues.append({
                'code': 'TUN_OUTBOUND_RULE_MISSING',
                'text': '未检测到 TUN 网卡（%s）的出站放行规则或接口排除，普通软件经 TUN 仍会被拦截' % tun_label,
            })

    commands = []
    if not core_rule_ok:
        core_exe = preferred_raw if preferred_raw.lower().endswith('.exe') else preferred_raw + '.exe'
        core_slug = _rule_slug(preferred_core, 'proxy')
        commands.append(
            "New-NetFirewallRule -DisplayName 'guardian-%s-core' -Direction Outbound -Action Allow -Profile Any -Program '<%s 完整路径>'"
            % (core_slug, core_exe)
        )
    if not tun_rule_ok:
        tun_slug = _rule_slug(tun_name, 'iface')
        tun_arg = _ps_quote(tun_name) if tun_name else '<TUN网卡名>'
        commands.append(
            "New-NetFirewallRule -DisplayName 'guardian-tun-%s' -Direction Outbound -Action Allow -Profile Any -InterfaceAlias '%s'"
            % (tun_slug, tun_arg)
        )

    ready = bool(proxy_core_running and tun_up and core_rule_ok and tun_rule_ok)
    return {
        'ok': True,
        'ready': ready,
        'proxy_core_running': bool(proxy_core_running),
        'tun_up': bool(tun_up),
        'tun_name': tun_name,
        'core_name': preferred_core,
        'core_rule_ok': core_rule_ok,
        'tun_rule_ok': tun_rule_ok,
        'claude_bypass_rule': claude_bypass_rule,
        'issues': issues,
        'commands': commands,
    }


def evaluate_macos_block_readiness(anchor_text, pf_conf_text, core_names=(), tun_name='',
                                   tun_up=True, proxy_core_running=True, running_cores=()):
    """Check whether macOS PF anchor `ccguard` is configured safely before enabling outbound block."""
    anchor_text = str(anchor_text or '')
    pf_conf_text = str(pf_conf_text or '')
    anchor_mounted = bool(re.search(r'(?m)^\s*(?:anchor|load\s+anchor)\s+"?%s"?' % PF_ANCHOR, pf_conf_text))
    has_block_out = bool(re.search(r'(?m)^\s*block\b.*\bout\b', anchor_text))
    tun_re = re.escape(tun_name) if tun_name else r'utun\w*'
    tun_rule_ok = bool(re.search(r'(?m)^\s*pass\b.*\bout\b.*\bon\s+%s\b' % tun_re, anchor_text))
    core_rule_ok = bool(
        anchor_mounted and has_block_out
        and re.search(r'(?m)^\s*pass\b.*\bout\b.*\b(?:user\s+\S+|on\s+en\w*)\b', anchor_text)
    )

    core_choices = [str(n).strip() for n in (running_cores or ()) if str(n).strip()] or [
        str(n).strip() for n in (core_names or ()) if str(n).strip()
    ]
    preferred_core = core_choices[0] if core_choices else '代理核心'
    tun_label = tun_name or 'utun*'

    issues = []
    if not proxy_core_running:
        issues.append({'code': 'PROXY_CORE_NOT_RUNNING', 'text': '代理核心当前未运行，恢复阻止后无法联网'})
    if not tun_up:
        issues.append({'code': 'TUN_NOT_UP', 'text': 'TUN 虚拟网卡未启用，恢复阻止后普通软件无法联网'})
    if not anchor_mounted:
        issues.append({'code': 'PF_ANCHOR_NOT_MOUNTED',
                       'text': '/etc/pf.conf 未挂载 anchor "ccguard"，恢复阻止不会生效'})
    if not core_rule_ok:
        issues.append({'code': 'CORE_OUTBOUND_RULE_MISSING',
                       'text': '未在 /etc/pf.anchors/ccguard 中检测到代理核心出站放行规则与 block out 默认阻断'})
    if not tun_rule_ok:
        issues.append({'code': 'TUN_OUTBOUND_RULE_MISSING',
                       'text': '未在 /etc/pf.anchors/ccguard 中检测到 TUN 网卡（%s）的 pass out 放行规则' % tun_label})

    commands = []
    if not anchor_mounted or not core_rule_ok or not tun_rule_ok:
        iface = tun_name or 'utun6'
        commands.append(
            "sudo tee /etc/pf.anchors/ccguard >/dev/null <<'EOF'\n"
            "pass out quick on lo0 all label \"guardian-lo0\"\n"
            "pass out quick on %s all label \"guardian-tun\"\n"
            "pass out quick proto { tcp, udp } user $USER label \"guardian-core\"\n"
            "block drop out all\n"
            "EOF" % iface
        )
    if not anchor_mounted:
        commands.append(
            "echo -e '\\nanchor \"ccguard\"\\nload anchor \"ccguard\" from \"/etc/pf.anchors/ccguard\"' | sudo tee -a /etc/pf.conf"
        )

    ready = bool(proxy_core_running and tun_up and anchor_mounted and core_rule_ok and tun_rule_ok)
    return {
        'ok': True,
        'platform': 'macos',
        'ready': ready,
        'proxy_core_running': bool(proxy_core_running),
        'tun_up': bool(tun_up),
        'tun_name': tun_name,
        'core_name': preferred_core,
        'core_rule_ok': core_rule_ok,
        'tun_rule_ok': tun_rule_ok,
        'claude_bypass_rule': False,
        'issues': issues,
        'commands': commands,
    }


def _inspect_macos_block_readiness(profile, find_tun, known_cores=(),
                                   pf_conf_path=PF_CONF_FILE, anchor_path=PF_ANCHOR_FILE, probes=None):
    if probes is None:
        import macos_probes
        probes = macos_probes.MacProbes(try_sudo_n=False)
    raw = probes.collect()
    if not isinstance(raw, dict):
        return {'ok': False, 'platform': 'macos', 'ready': False, 'issues': [], 'commands': [],
                'error': '读取本机网络状态失败，请稍后重试。'}
    processes = [str(p) for p in _as_list(raw.get('processes')) if str(p).strip()]
    running = {p.casefold() for p in processes}
    wanted_ordered = list((profile or {}).get('process_names') or known_cores or ())
    running_cores = [n for n in wanted_ordered if str(n).casefold() in running]
    proxy_core_running = bool(running_cores)

    adapters = [a for a in _as_list(raw.get('adapters')) if isinstance(a, dict)]
    tuns = find_tun(profile or {}, adapters)
    up_tuns = [a for a in tuns if str(a.get('Status') or a.get('status') or '').lower() == 'up']
    tun = up_tuns[0] if up_tuns else (tuns[0] if tuns else None)
    configured_tun = str((profile or {}).get('tun_adapter') or '').strip()
    if tun is not None:
        tun_name = str(tun.get('Name') or tun.get('name') or '').strip()
    elif configured_tun and configured_tun.lower() != 'auto':
        tun_name = configured_tun
    else:
        tun_name = ''
    tun_up = bool(up_tuns)

    try:
        pf_conf_text = Path(pf_conf_path).read_text(encoding='utf-8', errors='replace')
    except OSError:
        pf_conf_text = ''
    try:
        anchor_text = Path(anchor_path).read_text(encoding='utf-8', errors='replace')
    except OSError:
        anchor_text = ''

    return evaluate_macos_block_readiness(
        anchor_text, pf_conf_text, core_names=wanted_ordered, tun_name=tun_name,
        tun_up=tun_up, proxy_core_running=proxy_core_running, running_cores=running_cores)


def inspect_block_readiness(profile, find_tun, known_cores=(), run=subprocess.run, system=None,
                            pf_conf_path=PF_CONF_FILE, anchor_path=PF_ANCHOR_FILE, probes=None):
    """Run readiness probe and evaluate whether switching default outbound to Block is safe."""
    sys_name = system or platform.system()
    if sys_name == 'Darwin':
        return _inspect_macos_block_readiness(
            profile, find_tun, known_cores=known_cores,
            pf_conf_path=pf_conf_path, anchor_path=anchor_path, probes=probes)
    if sys_name != 'Windows':
        return {'ok': False, 'ready': False, 'issues': [], 'commands': [],
                'error': '只支持在 Windows 和 macOS 上检测防火墙放行规则。'}
    argv = readiness_probe_command()
    try:
        proc = run(argv, stdin=subprocess.DEVNULL, capture_output=True, text=True, encoding='utf-8',
                   errors='replace', timeout=20, creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
    except (OSError, subprocess.TimeoutExpired):
        return {'ok': False, 'ready': False, 'issues': [], 'commands': [],
                'error': '读取本机出站放行规则失败，请稍后重试。'}
    if proc.returncode != 0 or not (proc.stdout or '').strip():
        return {'ok': False, 'ready': False, 'issues': [], 'commands': [],
                'error': '读取本机出站放行规则失败，请稍后重试。'}
    try:
        probe = json.loads(proc.stdout)
    except ValueError:
        return {'ok': False, 'ready': False, 'issues': [], 'commands': [],
                'error': '读取本机出站放行规则失败，请稍后重试。'}
    if not isinstance(probe, dict):
        return {'ok': False, 'ready': False, 'issues': [], 'commands': [],
                'error': '读取本机出站放行规则失败，请稍后重试。'}

    processes = [str(p) for p in _as_list(probe.get('processes')) if str(p).strip()]
    running = {p.casefold().removesuffix('.exe') for p in processes}
    wanted_ordered = list((profile or {}).get('process_names') or known_cores or ())
    running_cores = [n for n in wanted_ordered if str(n).casefold().removesuffix('.exe') in running]
    proxy_core_running = bool(running_cores)

    adapters = [a for a in _as_list(probe.get('adapters')) if isinstance(a, dict)]
    tuns = find_tun(profile or {}, adapters)
    up_tuns = [a for a in tuns if str(a.get('Status') or a.get('status') or '').lower() == 'up']
    tun = up_tuns[0] if up_tuns else (tuns[0] if tuns else None)
    configured_tun = str((profile or {}).get('tun_adapter') or '').strip()
    if tun is not None:
        tun_name = str(tun.get('Name') or tun.get('name') or '').strip()
    elif configured_tun and configured_tun.lower() != 'auto':
        tun_name = configured_tun
    else:
        tun_name = ''
    tun_up = bool(up_tuns)

    return evaluate_block_readiness(
        probe, wanted_ordered, tun_name=tun_name, tun_up=tun_up,
        proxy_core_running=proxy_core_running, running_cores=running_cores)
