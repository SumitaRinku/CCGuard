"""Optional user-initiated toggle for Windows Firewall default outbound action (Allow/Block).

Monitoring itself (monitor.py) stays strictly read-only without elevation. Only when the user
clicks the status-page toggle and confirms the native Windows UAC prompt does this module
invoke an elevated PowerShell command to switch DefaultOutboundAction across Domain, Private
and Public profiles. Only the two whitelisted actions ('Allow', 'Block') are ever accepted.
"""
import platform
import subprocess

ACTIONS = ('Allow', 'Block')


class FirewallError(Exception):
    pass


class FirewallCancelledError(FirewallError):
    pass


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
    """Switch all three Windows Firewall profiles' default outbound action to Allow or Block."""
    if (system or platform.system()) != 'Windows':
        raise FirewallError('只支持在 Windows 上修改防火墙。')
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
