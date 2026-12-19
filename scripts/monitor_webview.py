"""WebView desktop panel for the read-only monitor (pywebview + Edge WebView2).

The page talks to Python only through the pywebview JS bridge (no HTTP server, no port).
When pywebview or WebView2 is unavailable the caller falls back to the tkinter panel.
"""
import base64
import os
from pathlib import Path
import platform
import shutil
import subprocess
import tempfile
import threading
import time

import monitor as engine
import monitor_gui as shared
import app_update
import claude_app
import claude_code_guide
import firewall_control
import ip_score
import monitor_guide
import monitor_history

PAGE = engine.ICON_DIR / 'panel.html'
# Supplied Latin fonts the page may load (wordmark and check codes). Body text stays on the
# CSS CJK stack, so a Latin-only face never ends up under Chinese labels.
PAGE_FONT_PREFIXES = ('Anthropic Serif', 'Anthropic Mono')
PAGE_FONT_LIMIT = 4 * 1024 * 1024
INSTALL_HINT = 'python -m pip install pywebview'
DAY = 86400
HISTORY_WINDOWS = (3600, DAY, 7 * DAY)


def set_native_icon(window, state_name):
    """Title-bar/taskbar icon on Windows or Dock icon on macOS."""
    sys_name = platform.system()
    if sys_name == 'Darwin':
        try:
            import AppKit
            path = str(engine.ICON_DIR / ('logo-' + state_name + '.png'))
            img = AppKit.NSImage.alloc().initWithContentsOfFile_(path)
            if img is not None:
                AppKit.NSApplication.sharedApplication().setApplicationIconImage_(img)
                return True
        except Exception:
            return False
        return False
    if sys_name != 'Windows':
        return False
    try:
        import ctypes
        hwnd = int(window.native.Handle.ToInt64())
        path = str(engine.ICON_DIR / ('icon-' + state_name + '.ico'))
        user32 = ctypes.windll.user32
        user32.LoadImageW.restype = ctypes.c_void_p
        user32.SendMessageW.argtypes = (ctypes.c_void_p, ctypes.c_uint, ctypes.c_void_p, ctypes.c_void_p)
        for kind, size in ((0, 16), (1, 32)):  # ICON_SMALL, ICON_BIG
            handle = user32.LoadImageW(None, path, 1, size, size, 0x10)
            if handle:
                user32.SendMessageW(ctypes.c_void_p(hwnd), 0x0080, ctypes.c_void_p(kind), ctypes.c_void_p(handle))
        return True
    except Exception:
        return False


ASK_CLOSE_JS = '!!(window.CCGuard && (window.CCGuard.askClose(), true))'


def closing_handler(window, flags, start=None):
    """Handler for pywebview's `closing` event.

    pywebview runs it synchronously on the window's UI thread, while `evaluate_js` waits for that
    same thread: calling it here deadlocked the window when the user clicked close. So the handler
    only cancels the close and asks the page from another thread; the page answers through
    `PanelApi.close`. If the page cannot ask (not loaded, bridge gone), the window closes.
    """
    start = start or (lambda job: threading.Thread(target=job, daemon=True).start())

    def ask():
        try:
            asked = window.evaluate_js(ASK_CLOSE_JS)
        except Exception:
            asked = False
        if not asked:
            flags['exit'] = True
            try:
                window.destroy()
            except Exception:
                pass

    def on_closing():
        if flags['exit']:
            return True
        start(ask)
        return False

    return on_closing


def bring_to_front_macos(window):
    """Activate the macOS app and raise the Cocoa window."""
    try:
        import AppKit
        AppKit.NSApplication.sharedApplication().activateIgnoringOtherApps_(True)
        native = getattr(window, 'native', None)
        if native is not None and hasattr(native, 'makeKeyAndOrderFront_'):
            native.makeKeyAndOrderFront_(None)
        return True
    except Exception:
        return False


def bring_to_front(hwnd, user32=None):
    """Restore the window and put it above other windows, then give it focus.

    Windows only lets a process take the foreground when it was allowed to: the tray calls
    AllowSetForegroundWindow before asking the panel to show itself. Toggling TOPMOST lifts the
    window even where SetForegroundWindow is still refused.
    """
    if not hwnd:
        return False
    try:
        if user32 is None:
            import ctypes
            user32 = ctypes.windll.user32
        user32.ShowWindow(hwnd, 9)                                  # SW_RESTORE
        user32.SetWindowPos(hwnd, -1, 0, 0, 0, 0, 0x0001 | 0x0002 | 0x0040)   # HWND_TOPMOST
        user32.SetWindowPos(hwnd, -2, 0, 0, 0, 0, 0x0001 | 0x0002 | 0x0040)   # HWND_NOTOPMOST
        user32.BringWindowToTop(hwnd)
        user32.SetForegroundWindow(hwnd)
        return True
    except Exception:
        return False


def _default_open_file():
    if hasattr(os, 'startfile'):
        return os.startfile
    if platform.system() == 'Darwin':
        return lambda path: subprocess.Popen(['open', str(path)])
    return None


def window_handle(window):
    try:
        return int(window.native.Handle.ToInt64())
    except Exception:
        return 0


class Unavailable(Exception):
    """pywebview or the Edge WebView2 runtime cannot show the panel."""


def page_fonts(files):
    """[{family, data}] for supplied wordmark/code fonts, base64 for the page's FontFace API."""
    fonts, seen = [], set()
    for path in files:
        family = shared.font_family(path)
        if not family or family in seen or not family.startswith(PAGE_FONT_PREFIXES):
            continue
        try:
            data = Path(path).read_bytes()
        except OSError:
            continue
        if len(data) > PAGE_FONT_LIMIT:
            continue
        seen.add(family)
        fonts.append({'family': family, 'data': base64.b64encode(data).decode('ascii')})
    return fonts


def row_view(row):
    return dict(row, state_text=shared.STATE_TEXT.get(row['state'], row['state']))


def fit_size(window_size, inner_size, needed_size, screen_size, margin=0.94):
    """Outer window size that gives the page exactly needed_size, kept on screen."""
    width = window_size[0] + needed_size[0] - inner_size[0]
    height = window_size[1] + needed_size[1] - inner_size[1]
    if screen_size:
        width = min(width, int(screen_size[0] * margin))
        height = min(height, int(screen_size[1] * margin))
    return int(width), int(height)


class PanelApi:
    """Methods the page calls. Everything else is private so pywebview does not expose it."""

    def __init__(self, cfg, config_path, store, tray_alive=lambda: False, autostart=None,
                 open_file=None, clock=time.time, history=None, screen=None,
                 score_check=None, open_url=None, update_check=None, claude=None, prefs_path=None,
                 frozen=None, download=None, start_install=None, firewall=None):
        self._cfg = cfg
        self._claude = claude or claude_app
        self._claude_state = None
        self._firewall = firewall or firewall_control
        self._fw_lock = threading.Lock()
        self._prefs_path = Path(prefs_path) if prefs_path else app_update.prefs_path(config_path)
        self._frozen = engine.FROZEN if frozen is None else frozen
        self._download = download or app_update.download_installer
        self._start_install = start_install or app_update.start_install
        self._update = None
        self._update_check = update_check or app_update.check
        self._update_lock = threading.Lock()
        self._score_check = score_check or ip_score.ExitSession().check
        self._open_url = open_url
        self._ip = None
        self._ip_lock = threading.Lock()
        self._history = history
        self._screen = screen
        self._config_path = Path(config_path)
        self._store = store
        self._tray_alive = tray_alive
        self._autostart = autostart or {
            'status': engine.autostart_status,
            'enable': lambda: engine.enable_autostart(self._config_path),
            'disable': engine.disable_autostart,
        }
        self._open_file = open_file or _default_open_file()
        self._clock = clock
        self._log = shared.LogBuffer()
        self._states = {}
        self._lock = threading.Lock()
        self._window = None
        self._on_close = None
        self._notice = None

    # ---- called from Python ----
    def _bind(self, window, on_close):
        self._window, self._on_close = window, on_close

    def _observe(self):
        """Turn state changes into log rows; returns the events for the caller to surface."""
        current = engine.states_of(self._store.read())
        with self._lock:
            events = engine.transitions(self._states, current)
            for event in events:
                self._log.add('状态', shared.event_text(event), event['to'])
            self._states = current
        return events

    def _note(self, kind, text, level='info'):
        with self._lock:
            self._log.add(kind, text, level)

    def _record(self):
        state = self._store.read()
        if self._history is not None and state.get('checked_at'):
            self._history.record(engine.states_of(state))

    def _records(self):
        if self._history is None:
            return []
        # Clip segments only after replaying the session start and earlier transitions.
        return self._history.snapshot()

    # ---- called from the page ----
    def snapshot(self, since=0):
        self._observe()
        state = self._store.read()
        rows = [row_view(row) for row in shared.build_rows(state)]
        stamp = state.get('checked_at') or 0
        overall = state.get('overall', 'unknown') if stamp else 'unknown'
        headline, detail = shared.banner_text(overall, stamp, rows)
        flagged = shared.problems(rows)
        with self._lock:
            total = self._log.total
            rows_log = self._log.snapshot()
        fresh = total - int(since or 0)
        rebuild = fresh > len(rows_log) or fresh < 0
        tail = rows_log if rebuild else (rows_log[len(rows_log) - fresh:] if fresh > 0 else [])
        notice, self._notice = self._notice, None
        claude = self._claude_state or {}
        return {
            'claude': {'running': bool(claude.get('running')), 'background': bool(claude.get('background'))},
            'update_available': bool(self._update and self._update.get('update')),
            'overall': overall,
            'checked_at': stamp,
            'rows': rows,
            'headline': headline,
            'detail': detail,
            'problems': len(flagged),
            'worst': flagged[0]['state'] if flagged else 'ok',
            'log': {'total': total, 'rebuild': rebuild,
                    'rows': [{'time': t, 'kind': k, 'text': x, 'level': lv} for t, k, x, lv in tail]},
            'notice': notice,
        }

    def detail(self, check_id):
        """Card detail: what is checked, what to do now, and the last 24 hours of this check."""
        if check_id not in engine.CHECK_IDS:
            return None
        state = self._store.read()
        row = next((item for item in shared.build_rows(state) if item['id'] == check_id),
                   {'id': check_id, 'label': shared.LABELS[check_id], 'state': 'unknown', 'code': '—'})
        raw = next((item for item in state.get('checks', []) if item.get('id') == check_id), {})
        records = self._records()
        now = self._clock()
        return dict(row_view(row), **monitor_guide.guide(check_id, row['state'], row['code']),
                    source=raw.get('source', ''), evidence=list(raw.get('evidence') or []),
                    now=now, window=DAY,
                    segments=monitor_history.timeline(records, now, DAY, [check_id])[check_id],
                    changed_at=monitor_history.last_change(records, check_id))

    def timeline(self, span=DAY):
        # Parameter names become JS parameter names in pywebview's generated stub; one named
        # `window` would shadow the global and break the call.
        span = int(span) if int(span or 0) in HISTORY_WINDOWS else DAY
        now = self._clock()
        segments = monitor_history.timeline(self._records(), now, span, engine.CHECK_IDS)
        return {'now': now, 'window': span, 'summary': monitor_history.incident_summary(segments),
                'rows': [{'id': check_id, 'label': shared.LABELS[check_id], 'segments': segments[check_id]}
                         for check_id in engine.CHECK_IDS]}

    def fit(self, needed_width, needed_height, inner_width, inner_height):
        """Resize the window so the page content fits exactly (sizes in CSS pixels)."""
        window = self._window
        if window is None:
            return {'ok': False}
        try:
            width, height = fit_size((window.width, window.height), (inner_width, inner_height),
                                     (needed_width, needed_height), self._screen)
            window.resize(width, height)
        except Exception:
            return {'ok': False}
        return {'ok': True, 'width': width, 'height': height}

    def check_ip(self):
        """Exit IP trust score, only on the user's click (two requests, neither to Claude)."""
        if not self._ip_lock.acquire(blocking=False):
            return {'busy': True}
        try:
            result = self._score_check()
            self._ip = result
        finally:
            self._ip_lock.release()
        if result.get('ok'):
            self._note('出口', '信任分 %s（%s）' % (result['score'], result['label']), result['level'])
        else:
            self._note('出口', '出口评分检测失败：' + str(result.get('error')), 'unknown')
        return result

    def ip_result(self):
        return self._ip

    def about(self):
        sys_name = platform.system()
        return {
            'version': app_update.__version__,
            'author': app_update.AUTHOR,
            'license': app_update.LICENSE,
            'platform': 'macos' if sys_name == 'Darwin' else ('windows' if sys_name == 'Windows' else 'other'),
            'repo_url': app_update.REPO_URL,
            'issues_url': app_update.ISSUES_URL,
            'releases_url': app_update.RELEASES_PAGE,
            'notes': app_update.release_notes(),
        }

    def open_repo_link(self, kind='repo'):
        """Open this repository's home, issues, or releases page in the browser."""
        links = {
            'repo': (app_update.REPO_URL, '已在浏览器打开 GitHub 仓库'),
            'issues': (app_update.ISSUES_URL, '已在浏览器打开问题反馈页'),
            'releases': (app_update.RELEASES_PAGE, '已在浏览器打开发布页'),
        }
        entry = links.get(kind)
        if not entry or not app_update.allowed_repo_url(entry[0]):
            return {'ok': False, 'message': '未知的仓库链接'}
        return self._open(entry[0], entry[1])

    def _refresh_claude(self):
        self._claude_state = self._claude.status()
        return self._claude_state

    def claude_status(self):
        state = self._refresh_claude()
        return {key: value for key, value in state.items() if not key.startswith('_')}

    def close_claude(self):
        """End the Claude desktop app and the Claude Code sessions it started (user confirmed in the page)."""
        try:
            result = self._claude.close()
        except Exception as error:
            return {'ok': False, 'message': '没能关闭 Claude：' + str(error), 'status': self.claude_status()}
        time.sleep(0.5)
        parts = ['%d 个主进程' % result.get('closed', 0)]
        if result.get('helpers'):
            parts.append('%d 个附属进程' % result['helpers'])
        if result.get('services'):
            parts.append('%d 个后台服务' % result['services'])
        did = result.get('closed') or result.get('helpers') or result.get('services')
        self._note('Claude', '已关闭 Claude（%s）' % '、'.join(parts))
        return {'ok': True, 'message': '已关闭 Claude' if did else 'Claude 没有在运行',
                'status': self.claude_status()}

    def claude_autostart(self):
        try:
            return {'ok': True, 'entries': self._claude.autostart()}
        except Exception as error:
            return {'ok': False, 'entries': [], 'message': '读取启动项失败：' + str(error)}

    def disable_claude_autostart(self, entry_id):
        try:
            self._claude.disable_autostart(entry_id)
        except Exception as error:
            return {'ok': False, 'message': '没能关闭开机自启：' + str(error)}
        self._note('Claude', '已关闭 Claude 开机自启：' + str(entry_id).split(':')[-1])
        return {'ok': True, 'message': '已关闭 Claude 开机自启', 'entries': self._claude.autostart()}

    def open_startup_settings(self):
        target = ('x-apple.systempreferences:com.apple.LoginItems-Settings.extension'
                  if platform.system() == 'Darwin' else 'ms-settings:startupapps')
        try:
            if self._open_file is None:
                raise OSError
            self._open_file(target)
        except OSError:
            return {'ok': False, 'message': '无法打开系统的启动应用设置'}
        return {'ok': True, 'message': '已打开系统的启动应用设置'}

    def claude_code_checklist(self):
        profile = engine.proxy_profile(self._cfg)
        routing = claude_code_guide.read_routing(profile['runtime_config'], profile['config_format'])
        items = claude_code_guide.evaluate(self._store.read().get('checks'), self._ip, routing)
        return {'items': items, 'source': claude_code_guide.SOURCE_URL}

    def open_claude_code_guide(self):
        return self._open(claude_code_guide.SOURCE_URL, '已在浏览器打开 Claude Code 稳定使用指南')

    def update_prefs(self):
        prefs = app_update.load_prefs(self._prefs_path)
        return {'auto_update_check': prefs['auto_update_check'], 'can_install': bool(self._frozen),
                'last_update_check': prefs['last_update_check'], 'result': self._update}

    def set_auto_update(self, enabled):
        prefs = app_update.load_prefs(self._prefs_path)
        prefs['auto_update_check'] = bool(enabled)
        try:
            app_update.save_prefs(self._prefs_path, prefs)
        except OSError as error:
            return {'ok': False, 'message': '设置没有保存：' + str(error)}
        self._note('更新', '已开启自动检查更新' if enabled else '已关闭自动检查更新')
        return {'ok': True, 'message': '已开启自动检查更新（每天一次）' if enabled else '已关闭自动检查更新'}

    def _auto_check(self):
        """Run by the watcher: at most once a day, only when the user turned it on."""
        prefs = app_update.load_prefs(self._prefs_path)
        if not app_update.auto_check_due(prefs, self._clock()):
            return None
        prefs['last_update_check'] = int(self._clock())
        try:
            app_update.save_prefs(self._prefs_path, prefs)
        except OSError:
            pass
        result = self.check_update()
        if result.get('update'):
            self._notice = '有新版本 %s，可在“关于”页安装' % result['latest']
        return result

    def install_update(self):
        """Download, verify and run the newest installer, then exit so it can replace CCGuard."""
        result = self._update
        if not (result and result.get('update') and result.get('releases')):
            return {'ok': False, 'message': '先检查更新'}
        release = result['releases'][0]
        if not self._frozen:
            return self.open_release(release.get('page_url'))
        try:
            target = self._download(release, app_update.prefs_path(self._config_path).parent / 'updates')
            self._start_install(target)
        except Exception as error:
            return {'ok': False, 'message': '更新没有安装：' + str(error)}
        if Path(target).suffix.lower() == '.dmg':
            self._note('更新', '已校验并打开 %s 安装镜像，请将 CCGuard 拖入“应用程序”' % release['version'])
            return {'ok': True, 'message': '已打开 %s 安装包，请将 CCGuard 拖入“应用程序”后重新打开' % release['version']}
        self._note('更新', '开始安装 %s，CCGuard 将退出并在安装后重新打开' % release['version'])
        if self._on_close is not None:
            threading.Timer(0.8, self._on_close, args=('exit',)).start()
        return {'ok': True, 'message': '正在安装 %s，CCGuard 会自动重新打开' % release['version']}

    def check_update(self):
        """Newer releases from GitHub, only on the user's click; nothing is downloaded."""
        if not self._update_lock.acquire(blocking=False):
            return {'busy': True}
        try:
            result = self._update_check()
        finally:
            self._update_lock.release()
        self._update = result
        if result.get('ok'):
            self._note('更新', '发现新版本 %s' % result['latest'] if result['update'] else '已是最新版本')
        else:
            self._note('更新', '检查更新失败：' + str(result.get('error')), 'unknown')
        return result

    def open_release(self, url=None):
        """Open this repository's release page (or an installer link from it) in the browser."""
        url = url or app_update.RELEASES_PAGE
        if not app_update.allowed_url(url):
            return {'ok': False, 'message': '只能打开 CCGuard 的发布页'}
        return self._open(url, '已在浏览器打开发布页')

    def _open(self, url, message):
        opener = self._open_url
        if opener is None:
            import webbrowser
            opener = webbrowser.open
        try:
            opened = opener(url)
        except Exception:
            opened = False
        if opened is False:
            return {'ok': False, 'message': '无法打开浏览器：' + url}
        return {'ok': True, 'message': message}

    def open_ip_detail(self):
        """Open the full check in the user's own browser; the panel never loads that page."""
        return self._open(ip_score.DETAIL_URL, '已在浏览器打开详情')

    def settings(self):
        alerts = self._cfg['alerts']
        proxy = self._cfg.get('proxy') or {}
        return {
            'interval': alerts['interval_seconds'],
            'cooldown': alerts['cooldown_seconds'],
            'notify': {name: name in alerts['notify_states'] for name in ('fail', 'degraded', 'unknown')},
            'paused': bool(alerts.get('paused')),
            'client': proxy.get('client') or 'custom',
            'clients': ([{'id': 'custom', 'label': '自动／自定义'}]
                        + [{'id': key, 'label': preset['label']} for key, preset in engine.CLIENT_PRESETS.items()]),
            'config_format': proxy.get('config_format') or 'auto',
            'runtime_config': proxy.get('runtime_config') or '',
        }

    def apply(self, form, save=False):
        form = form or {}
        try:
            shared.apply_settings(
                self._cfg, form.get('interval'), form.get('cooldown'),
                dict(form.get('notify') or {}), bool(form.get('paused')),
                client=form.get('client'), config_format=form.get('config_format'),
                runtime_config=form.get('runtime_config'))
        except engine.MonitorError as error:
            return {'ok': False, 'message': '设置未生效：' + str(error)}
        alerts = self._cfg['alerts']
        self._note('设置', '间隔 %ss，冷却 %ss%s' % (alerts['interval_seconds'], alerts['cooldown_seconds'],
                                                 '，提醒已暂停' if alerts['paused'] else ''))
        if save:
            try:
                shared.save_config(self._config_path, self._cfg)
            except (OSError, engine.MonitorError) as error:
                return {'ok': False, 'message': '保存失败，原配置未改动：' + str(error)}
        self._store.refresh_async()
        return {'ok': True, 'message': '已写入配置文件' if save else '设置已生效（本次运行）'}

    def detect_runtime_config(self, client=None):
        """Find a documented client runtime config path for the settings input; never logs paths."""
        target = self._cfg.get('proxy', {}).get('client', '') if client is None else str(client or '')
        hit = engine.find_runtime_config('' if target == 'custom' else target)
        if not hit:
            return {'ok': False, 'path': '', 'message': '未在默认位置找到运行配置，可手动填入或浏览选择'}
        label, path = hit
        return {'ok': True, 'path': str(path), 'label': label, 'message': '已找到 %s 的运行配置' % label}

    def browse_runtime_config(self):
        """Open a local file picker for the runtime config; returns '' when cancelled."""
        if self._window is None:
            return {'ok': False, 'path': ''}
        try:
            import webview
            dialog_kind = getattr(getattr(webview, 'FileDialog', None), 'OPEN', None) or getattr(webview, 'OPEN_DIALOG', 10)
            result = self._window.create_file_dialog(
                dialog_kind, file_types=('配置文件 (*.yaml;*.yml;*.json)', '所有文件 (*.*)'))
        except Exception:
            return {'ok': False, 'path': ''}
        chosen = result[0] if isinstance(result, (list, tuple)) and result else (result if isinstance(result, str) else '')
        return {'ok': bool(chosen), 'path': chosen}

    def diagnostic_summary(self):
        """Sanitised multi-line summary for troubleshooting: no IP addresses, paths, or node names."""
        state = self._store.read()
        profile = engine.proxy_profile(self._cfg)
        configured = bool((self._cfg.get('proxy') or {}).get('runtime_config'))
        runtime_state = '已配置' if configured else ('自动识别' if profile['runtime_config'] else '未配置')
        claude = self._claude_state or {}
        claude_text = '后台运行' if claude.get('background') else ('运行中' if claude.get('running') else '未运行')
        lines = [
            'CCGuard v%s (%s)' % (app_update.__version__, state.get('overall', 'unknown')),
            '客户端预设: %s / 配置格式: %s / 运行配置: %s' % (profile['client'], profile['config_format'], runtime_state),
            'Claude 状态: %s' % claude_text,
            '本机检查:',
        ]
        checks = state.get('checks') or []
        if checks:
            for item in checks:
                lines.append('  - %s: %s (%s)' % (item.get('id'), item.get('state', 'unknown'), item.get('code') or '—'))
        else:
            lines.append('  - 无记录')
        lines.append('稳定使用检查:')
        for item in self.claude_code_checklist()['items']:
            lines.append('  - %s: %s' % (item['id'], item['status']))
        if self._ip and self._ip.get('ok'):
            facts = self._ip.get('facts') or {}
            flags = facts.get('flags') or []
            flag_text = '，标记：%s' % '、'.join(flags) if flags else ''
            lines.append('出口评分: 信任分 %s（%s，%s%s）' % (
                self._ip.get('score'), self._ip.get('label'), facts.get('kind', '未知'), flag_text))
        elif self._ip:
            lines.append('出口评分: 检测失败')
        else:
            lines.append('出口评分: 未检测')
        return '\n'.join(lines)

    def refresh(self):
        started = self._store.refresh_async()
        return {'ok': started, 'message': '已触发一次采集' if started else '上一次采集尚未完成'}

    def _set_firewall_outbound(self, action, log_text, log_level, ok_message):
        try:
            self._firewall.set_default_outbound(action)
        except firewall_control.FirewallCancelledError as error:
            return {'ok': False, 'cancelled': True, 'message': str(error)}
        except firewall_control.FirewallError as error:
            return {'ok': False, 'message': str(error)}
        self._note('防火墙', log_text, log_level)
        self._store.refresh_async()
        return {'ok': True, 'action': action.lower(), 'message': ok_message}

    def allow_firewall_outbound(self):
        """Close Claude first, re-verify it stopped, then temporarily set default outbound to Allow."""
        if not self._fw_lock.acquire(blocking=False):
            return {'ok': False, 'busy': True, 'message': '防火墙操作正在进行中'}
        try:
            claude = self._refresh_claude()
            if claude.get('running'):
                try:
                    self._claude.close()
                except Exception as error:
                    return {'ok': False, 'message': '没能关闭 Claude，已取消放行防火墙：' + str(error)}
                time.sleep(0.5)
                claude = self._refresh_claude()
            if claude.get('running'):
                return {'ok': False, 'message': 'Claude 仍在运行，已取消放行防火墙出站，避免直连漏出'}
            return self._set_firewall_outbound(
                'Allow', '已暂时放行出站（已确认 Claude 关闭）', 'degraded',
                '已暂时放行防火墙出站，用完后请点“恢复出站阻止”')
        finally:
            self._fw_lock.release()

    def block_firewall_outbound(self):
        """Restore Windows Firewall default outbound to Block."""
        if not self._fw_lock.acquire(blocking=False):
            return {'ok': False, 'busy': True, 'message': '防火墙操作正在进行中'}
        try:
            return self._set_firewall_outbound(
                'Block', '已恢复防火墙默认出站阻止', 'ok', '已恢复防火墙默认出站阻止')
        finally:
            self._fw_lock.release()

    def firewall_block_readiness(self):
        """Read-only check whether proxy core and TUN outbound allow rules are ready for Block."""
        profile = engine.proxy_profile(self._cfg)
        return self._firewall.inspect_block_readiness(
            profile, engine.find_tun_adapters, known_cores=engine.KNOWN_CORES)

    def autostart_status(self):
        try:
            return {'enabled': bool(self._autostart['status']().get('enabled'))}
        except Exception:
            return {'enabled': False}

    def set_autostart(self, enabled):
        try:
            self._autostart['enable' if enabled else 'disable']()
        except engine.MonitorError as error:
            return {'ok': False, 'enabled': not enabled, 'message': '开机自启未变更：' + str(error)}
        self._note('启动', '已开启开机自启' if enabled else '已关闭开机自启')
        return {'ok': True, 'enabled': bool(enabled),
                'message': '已开启开机自启' if enabled else '已关闭开机自启'}

    def open_config(self):
        try:
            if self._open_file is None:
                raise OSError
            self._open_file(str(self._config_path))
        except OSError:
            return {'ok': False, 'message': '无法打开配置文件：' + str(self._config_path)}
        return {'ok': True, 'message': '已打开配置文件'}

    def clear_log(self):
        with self._lock:
            self._log.clear()
            return {'ok': True, 'total': self._log.total, 'message': '日志已清空'}

    def log_text(self):
        with self._lock:
            return '\n'.join('%s  [%s]  %s' % row[:3] for row in self._log.snapshot())

    def fonts(self):
        return page_fonts(shared.font_files())

    def close_choices(self):
        return list(shared.close_choices(self._tray_alive()))

    def close(self, choice):
        if choice not in self.close_choices() or choice is None:
            return {'ok': False}
        if choice == 'hide':
            self._note('面板', '已隐藏到托盘，监测继续')
        if self._on_close is not None:
            self._on_close(choice)
        return {'ok': True}


def webview_module():
    try:
        import webview
    except ImportError:
        raise Unavailable('未安装 pywebview（' + INSTALL_HINT + '）') from None
    return webview


def run(cfg, config_path, tray=False, start_hidden=False, webview=None):
    """Show the WebView panel; raises Unavailable before any window exists if it cannot."""
    webview = webview or webview_module()
    if not PAGE.is_file():
        raise Unavailable('缺少面板页面 ' + str(PAGE))
    if not shared.acquire_single_instance():
        shared.already_running()
        return
    shared.set_app_id()

    state_dir = Path(tempfile.mkdtemp(prefix='guardian-monitor-web-'))
    state_path = state_dir / 'state.json'
    show_path = state_dir / 'show.request'
    quit_path = state_dir / 'quit.request'
    store = engine.Store(cfg, state_path)
    box = {'child': engine.spawn_tray(state_path, '', cfg, show_file=show_path, quit_file=quit_path)
           if tray and platform.system() in ('Windows', 'Darwin') else None}

    def tray_alive():
        return box['child'] is not None and box['child'].poll() is None

    history = monitor_history.History(monitor_history.history_path(config_path)).open()
    try:
        screen = (webview.screens[0].width, webview.screens[0].height)
    except Exception:
        screen = None
    api = PanelApi(cfg, config_path, store, tray_alive=tray_alive, history=history, screen=screen)
    hidden = bool(start_hidden and tray_alive())
    window = webview.create_window(
        engine.APP_NAME, url=PAGE.as_uri(), js_api=api, width=1020, height=800,
        min_size=(720, 460), background_color='#f7f4ef', hidden=hidden, text_select=True)
    flags = {'exit': False, 'visible': not hidden, 'shown': False}

    def on_shown():
        flags['shown'] = True
        flags['icon'] = None

    window.events.shown += on_shown

    def stop_everything():
        store.stop.set()
        history.close()
        if box['child'] is not None:
            box['child'].terminate()
            box['child'] = None
        shutil.rmtree(state_dir, ignore_errors=True)

    def on_close(choice):
        if choice == 'hide':
            flags['visible'] = False
            window.hide()
        elif choice == 'exit':
            flags['exit'] = True
            window.destroy()

    api._bind(window, on_close)

    window.events.closing += closing_handler(window, flags)

    def watcher():
        api._note('启动', '监测已启动')
        if hidden:
            api._note('面板', '已隐藏到托盘，监测继续')
        threading.Thread(target=store.loop, daemon=True).start()
        ticks = 0
        while not store.stop.is_set():
            if quit_path.exists():
                # The user confirmed "退出" in the tray menu: leave completely, do not reappear.
                flags['exit'] = True
                window.destroy()
                return
            if ticks % 5 == 0:
                try:
                    api._refresh_claude()
                except Exception:
                    pass
            if ticks % 60 == 15:
                threading.Thread(target=api._auto_check, daemon=True).start()
            ticks += 1
            api._observe()
            api._record()
            overall = store.read().get('overall', 'unknown')
            if flags['shown'] and flags.get('icon') != overall:
                if set_native_icon(window, overall if overall in engine.STATES else 'unknown'):
                    flags['icon'] = overall
            if show_path.exists():
                try:
                    show_path.unlink()
                except OSError:
                    pass
                flags['visible'] = True
                window.show()
                window.restore()
                if platform.system() == 'Darwin':
                    bring_to_front_macos(window)
                else:
                    bring_to_front(window_handle(window))
            if box['child'] is not None and box['child'].poll() is not None:
                box['child'] = None
                if quit_path.exists():
                    continue
                if not flags['visible']:
                    flags['visible'] = True
                    window.show()
                    api._notice = '托盘已退出，面板已恢复显示'
            store.stop.wait(1.0)

    try:
        gui_backend = ('edgechromium' if platform.system() == 'Windows'
                       else ('cocoa' if platform.system() == 'Darwin' else None))
        webview.start(watcher, gui=gui_backend, private_mode=True)
    except Exception as error:
        stop_everything()
        shared.release_single_instance()
        if not flags['shown']:
            raise Unavailable('WebView 无法启动：' + str(error)) from None
        raise
    stop_everything()


def launch(cfg, config_path, tray=False, start_hidden=False, ui='auto', web=run, tk=None):
    """Prefer the WebView panel; fall back to tkinter when it is unavailable (ui='auto')."""
    tk = tk or shared.run
    if ui == 'tk':
        return tk(cfg, config_path, tray=tray, start_hidden=start_hidden)
    try:
        return web(cfg, config_path, tray=tray, start_hidden=start_hidden)
    except Unavailable as error:
        if ui == 'web':
            raise engine.MonitorError(str(error)) from None
        return tk(cfg, config_path, tray=tray, start_hidden=start_hidden)
