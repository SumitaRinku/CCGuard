"""Pure alert decision logic for the tray/menu-bar helper (shared across platforms).

Rules mirror assets/monitor/tray-alerts.ps1:
  - fail: always notified immediately, cooldown or not;
  - other states in notify_states (degraded by default): at most once per check per cooldown;
  - back to ok from a notified state (fail, degraded): recovery notice; unknown -> ok is silent;
  - every check unknown for 30 s: one blind warning, and a recovery notice once readable again.
"""
from dataclasses import dataclass, field

BLIND_AFTER_MS = 30_000

DEFAULT_LABELS = {
    'proxy_core': '代理核心',
    'tun_adapter': 'TUN 网卡',
    'default_route': '默认路由',
    'firewall_block': '防火墙默认阻止',
    'guardian_rules': '放行规则',
    'core_ipv6': '核心 IPv6',
    'strict_route': '严格路由',
    'dns_hijack': 'DNS 接管',
    'dns_servers': '网卡 DNS',
    'os_ipv6': '系统 IPv6',
}
DEFAULT_STATE_TEXT = {'ok': '正常', 'degraded': '降级', 'fail': '失效', 'unknown': '未知'}


@dataclass
class AlertMemory:
    previous: dict = field(default_factory=dict)
    last_sent: dict = field(default_factory=dict)
    blind_since: int | None = None
    blind_notified: bool = False


def evaluate_alerts(memory, state, now_ms, cooldown, notify_states,
                    labels=DEFAULT_LABELS, state_text=DEFAULT_STATE_TEXT):
    """Return [{'title', 'body', 'kind'}] for state transitions in `state`."""
    alerts = []
    checks = list((state or {}).get('checks') or [])
    notify_set = set(notify_states or ())
    cooldown_ms = max(0, int(cooldown)) * 1000
    now_ms = int(now_ms)

    for check in checks:
        if not isinstance(check, dict):
            continue
        check_id = str(check.get('id') or '')
        after = str(check.get('state') or '')
        if not check_id or not after:
            continue
        before = memory.previous.get(check_id)
        if before == after:
            continue
        label = labels.get(check_id) or check_id
        if after in notify_set:
            last = memory.last_sent.get(check_id)
            due = last is None or (now_ms - int(last)) >= cooldown_ms
            if after == 'fail' or due:
                if after == 'fail':
                    alerts.append({'title': '防护告警', 'body': label + '：失效', 'kind': 'error'})
                else:
                    alerts.append({'title': '防护告警',
                                   'body': label + '：' + state_text.get(after, after),
                                   'kind': 'warning'})
                memory.last_sent[check_id] = now_ms
        elif after == 'ok' and before in notify_set:
            alerts.append({'title': '已恢复', 'body': label + ' 回到正常', 'kind': 'info'})
        memory.previous[check_id] = after

    blind = bool(checks) and all(str(c.get('state') or '') == 'unknown' for c in checks if isinstance(c, dict))
    if blind:
        if memory.blind_since is None:
            memory.blind_since = now_ms
        elif not memory.blind_notified and (now_ms - int(memory.blind_since)) >= BLIND_AFTER_MS:
            alerts.append({
                'title': '无法判断防护状态',
                'body': '连续 30 秒读不到本机状态，防护失效可能无法及时提醒。',
                'kind': 'warning',
            })
            memory.blind_notified = True
    else:
        if memory.blind_notified:
            alerts.append({'title': '已恢复', 'body': '重新读到本机状态', 'kind': 'info'})
        memory.blind_since = None
        memory.blind_notified = False
    return alerts


def is_stale(checked_at, now_s, interval_seconds):
    """True only after at least three missed rounds and at least 60 seconds."""
    if not checked_at:
        return False
    interval = max(2, int(interval_seconds or 5))
    age = int(now_s) - int(checked_at)
    return age > max(interval * 3, 60)
