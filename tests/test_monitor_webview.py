"""WebView panel bridge: pure logic with fakes; never opens a window or imports pywebview."""
import importlib
import json
from pathlib import Path
import sys
import tempfile
import threading
import types
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / 'scripts'
ASSETS = ROOT / 'assets/monitor'
sys.path.insert(0, str(SCRIPTS))

web = importlib.import_module('monitor_webview')
gui = sys.modules['monitor_gui']
engine = sys.modules['monitor']


def config(tmp):
    return {
        'version': 1,
        'target': engine.platform.node(),
        'proxy': {'process_names': ['FlClashCore'], 'tun_adapter': 'FlClash',
                  'runtime_config': str(tmp / 'config.yaml')},
        'firewall': {'expect_default_block': True, 'allow_rule_prefix': 'guardian-', 'min_allow_rules': 1},
        'network': {'expect_dns_servers': ['198.18.0.2'], 'expect_ipv6_disabled': True},
        'alerts': {'cooldown_seconds': 120, 'notify_states': ['fail', 'degraded'], 'interval_seconds': 5},
    }


class FakeStore:
    def __init__(self, state=None):
        self.state = state or {'overall': 'unknown', 'checked_at': 0, 'checks': [], 'target_ref': 'demo-pc'}
        self.refreshes = 0
        self.busy = False
        self.stop = threading.Event()

    def read(self):
        return dict(self.state)

    def refresh_async(self):
        if self.busy:
            return False
        self.refreshes += 1
        return True


def failing_state(stamp=1000):
    return {'overall': 'fail', 'checked_at': stamp, 'target_ref': 'demo-pc', 'checks': [
        {'id': 'proxy_core', 'state': 'ok', 'code': 'PROXY_CORE_RUNNING'},
        {'id': 'firewall_block', 'state': 'fail', 'code': 'FIREWALL_ALLOW_OUTBOUND'},
        {'id': 'core_ipv6', 'state': 'degraded', 'code': 'CORE_IPV6_ON'}]}


PAGE_URL = 'https://github.com/SumitaRinku/CCGuard/releases'


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.cfg = config(self.dir)
        self.path = self.dir / 'monitor.json'
        self.path.write_text(json.dumps(self.cfg), encoding='utf-8')
        self.store = FakeStore()
        self.calls = []
        self.tray = False
        autostart = {'status': lambda: {'enabled': True},
                     'enable': lambda: self.calls.append('enable'),
                     'disable': lambda: self.calls.append('disable')}
        self.api = web.PanelApi(self.cfg, self.path, self.store, tray_alive=lambda: self.tray,
                                autostart=autostart, open_file=self.calls.append,
                                clock=lambda: 1042,
                                firewall=types.SimpleNamespace(set_default_outbound=lambda action: {'ok': True, 'action': action}))

    def tearDown(self):
        self.tmp.cleanup()


class Snapshot(Base):
    def test_before_first_collection(self):
        snap = self.api.snapshot(0)
        self.assertEqual(snap['overall'], 'unknown')
        self.assertEqual(snap['rows'], [])
        self.assertEqual((snap['headline'], snap['detail']), ('正在读取…', ''))

    def test_rows_banner_and_badge(self):
        self.store.state = failing_state()
        snap = self.api.snapshot(0)
        self.assertEqual(snap['headline'], '防护已失效')
        self.assertEqual(snap['detail'], '防火墙默认阻止 失效、核心 IPv6 降级')
        self.assertEqual(snap['problems'], 2)
        self.assertEqual(snap['worst'], 'fail')
        row = snap['rows'][1]
        self.assertEqual((row['label'], row['state_text']), ('防火墙默认阻止', '失效'))
        self.assertFalse({'ago', 'counts', 'target'} & set(snap))
        json.dumps(snap, ensure_ascii=False)

    def test_state_changes_become_log_rows_and_delta_is_incremental(self):
        self.store.state = failing_state()
        first = self.api.snapshot(0)
        total = first['log']['total']
        self.store.state = dict(failing_state(), checks=[
            {'id': 'proxy_core', 'state': 'ok', 'code': 'A'},
            {'id': 'firewall_block', 'state': 'ok', 'code': 'B'},
            {'id': 'core_ipv6', 'state': 'degraded', 'code': 'C'}])
        snap = self.api.snapshot(total)
        self.assertFalse(snap['log']['rebuild'])
        self.assertEqual([row['text'] for row in snap['log']['rows']], ['防火墙默认阻止 恢复正常'])
        self.assertEqual(snap['log']['rows'][0]['level'], 'ok')
        self.assertEqual(self.api.snapshot(snap['log']['total'])['log']['rows'], [])

    def test_stale_or_future_cursor_rebuilds(self):
        for _ in range(3):
            self.api._note('x', 'y')
        snap = self.api.snapshot(99)
        self.assertTrue(snap['log']['rebuild'])
        self.assertEqual(len(snap['log']['rows']), 3)

    def test_notice_is_delivered_once(self):
        self.api._notice = '托盘已退出'
        self.assertEqual(self.api.snapshot(0)['notice'], '托盘已退出')
        self.assertIsNone(self.api.snapshot(0)['notice'])


class Settings(Base):
    FORM = {'interval': '15', 'cooldown': '60', 'notify': {'fail': True, 'unknown': True}, 'paused': True}

    def test_settings_reflect_config(self):
        view = self.api.settings()
        self.assertEqual(view['interval'], 5)
        self.assertEqual(view['notify'], {'fail': True, 'degraded': True, 'unknown': False})
        self.assertEqual(view['client'], 'custom')
        self.assertEqual(view['config_format'], 'auto')
        self.assertEqual(view['runtime_config'], str(self.dir / 'config.yaml'))
        self.assertTrue(any(item['id'] == 'flclash' for item in view['clients']))

    def test_apply_updates_proxy_fields_and_detects_or_browses_runtime_config(self):
        runtime = self.dir / 'runtime.yaml'
        runtime.write_text('mode: rule\n', encoding='utf-8')
        form = dict(self.FORM, client='flclash', config_format='clash', runtime_config=str(runtime))
        self.assertTrue(self.api.apply(form, True)['ok'])
        loaded = engine.load_config(self.path)
        self.assertEqual(loaded['proxy']['client'], 'flclash')
        self.assertEqual(loaded['proxy']['config_format'], 'clash')
        self.assertEqual(loaded['proxy']['runtime_config'], str(runtime))

        bad = dict(form, runtime_config=str(self.dir / 'absent.yaml'))
        self.assertFalse(self.api.apply(bad, True)['ok'])
        self.assertEqual(engine.load_config(self.path)['proxy']['runtime_config'], str(runtime))

        with patch.object(engine, 'find_runtime_config', return_value=('FlClash', runtime)):
            found = self.api.detect_runtime_config('flclash')
            self.assertTrue(found['ok'])
            self.assertEqual(found['path'], str(runtime))
        with patch.object(engine, 'find_runtime_config', return_value=None):
            self.assertFalse(self.api.detect_runtime_config('flclash')['ok'])

        self.assertEqual(self.api.browse_runtime_config(), {'ok': False, 'path': ''})
        fake_win = types.SimpleNamespace(create_file_dialog=lambda *args, **kw: (str(runtime),))
        self.api._bind(fake_win, None)
        with patch.dict(sys.modules, {'webview': types.SimpleNamespace(FileDialog=types.SimpleNamespace(OPEN=10))}):
            self.assertEqual(self.api.browse_runtime_config(), {'ok': True, 'path': str(runtime)})

    def test_apply_changes_runtime_only(self):
        before = self.path.read_bytes()
        result = self.api.apply(self.FORM, False)
        self.assertTrue(result['ok'])
        self.assertEqual(self.cfg['alerts']['interval_seconds'], 15)
        self.assertTrue(self.cfg['alerts']['paused'])
        self.assertEqual(self.path.read_bytes(), before)
        self.assertEqual(self.store.refreshes, 1)

    def test_save_writes_a_loadable_config(self):
        self.assertTrue(self.api.apply(self.FORM, True)['ok'])
        loaded = engine.load_config(self.path)
        self.assertEqual(loaded['alerts']['notify_states'], ['fail', 'unknown'])
        self.assertIs(loaded['alerts']['paused'], True)

    def test_invalid_form_changes_nothing(self):
        before = self.path.read_bytes()
        for form in ({'interval': '1', 'cooldown': '0'}, {'interval': 'x', 'cooldown': '0'},
                     {'interval': '5', 'cooldown': '0', 'notify': {'ok': True}}, None):
            result = self.api.apply(form, True)
            self.assertFalse(result['ok'])
            self.assertIn('设置未生效', result['message'])
        self.assertEqual(self.cfg['alerts']['interval_seconds'], 5)
        self.assertEqual(self.path.read_bytes(), before)
        self.assertEqual(self.store.refreshes, 0)

    def test_refresh_reports_busy_collector(self):
        self.assertTrue(self.api.refresh()['ok'])
        self.store.busy = True
        self.assertEqual(self.api.refresh()['message'], '上一次采集尚未完成')


class Actions(Base):
    def test_autostart_toggle_and_failure(self):
        self.assertEqual(self.api.autostart_status(), {'enabled': True})
        self.assertTrue(self.api.set_autostart(True)['enabled'])
        self.assertFalse(self.api.set_autostart(False)['enabled'])
        self.assertEqual(self.calls, ['enable', 'disable'])

        def boom():
            raise engine.MonitorError('no startup dir')
        self.api._autostart['enable'] = boom
        result = self.api.set_autostart(True)
        self.assertFalse(result['ok'])
        self.assertFalse(result['enabled'])
        self.assertIn('no startup dir', result['message'])

    def test_autostart_status_failure_reads_as_off(self):
        self.api._autostart['status'] = lambda: 1 / 0
        self.assertEqual(self.api.autostart_status(), {'enabled': False})

    def test_open_config(self):
        self.assertTrue(self.api.open_config()['ok'])
        self.assertEqual(self.calls, [str(self.path)])
        self.api._open_file = None
        self.assertFalse(self.api.open_config()['ok'])

    def test_clear_and_copy_log(self):
        self.api._note('启动', '监测已启动')
        self.assertIn('[启动]  监测已启动', self.api.log_text())
        result = self.api.clear_log()
        self.assertEqual(result['total'], 1)
        self.assertEqual(self.api.log_text(), '')

    def test_close_offers_hide_only_with_live_tray(self):
        picked = []
        self.api._bind(object(), picked.append)
        self.assertEqual(self.api.close_choices(), ['exit', None])
        self.assertFalse(self.api.close('hide')['ok'])
        self.assertFalse(self.api.close(None)['ok'])
        self.assertTrue(self.api.close('exit')['ok'])
        self.tray = True
        self.assertTrue(self.api.close('hide')['ok'])
        self.assertEqual(picked, ['exit', 'hide'])
        self.assertIn('已隐藏到托盘', self.api.log_text())

    def test_only_page_methods_are_public(self):
        public = {name for name in vars(self.api) if not name.startswith('_')}
        self.assertEqual(public, set(), 'pywebview would expose these attributes to the page')


class HistoryAndDetail(Base):
    def setUp(self):
        super().setUp()
        import monitor_history
        self.now = [1000.0]
        self.history = monitor_history.History(self.dir / 'history.jsonl', clock=lambda: self.now[0]).open()
        self.api._history = self.history
        self.api._clock = lambda: self.now[0]

    def test_record_only_after_first_collection(self):
        self.api._record()
        self.assertEqual([r for r in self.history.snapshot() if 'id' in r], [])
        self.store.state = failing_state()
        self.api._record()
        self.assertEqual(len([r for r in self.history.snapshot() if 'id' in r]), 3)

    def test_detail_has_guidance_and_own_timeline(self):
        self.store.state = failing_state()
        self.api._record()
        self.now[0] = 1600
        detail = self.api.detail('firewall_block')
        self.assertEqual((detail['label'], detail['state'], detail['state_text']), ('防火墙默认阻止', 'fail', '失效'))
        self.assertTrue(detail['checks'])
        self.assertEqual(detail['segments'], [{'s': 1000, 'e': 1600, 'state': 'fail'}])
        self.assertEqual(detail['window'], 86400)
        self.assertIsNone(self.api.detail('not_a_check'))
        json.dumps(detail, ensure_ascii=False)

    def test_long_session_is_clipped_after_replaying_earlier_states(self):
        self.store.state = failing_state()
        self.api._record()
        self.now[0] += 90000
        for span in (3600, 86400):
            data = self.api.timeline(span)
            self.assertEqual(data['window'], span)
            self.assertEqual(data['summary']['fail'], span)
            self.assertEqual(data['summary']['degraded'], 0)
        self.assertEqual(self.api.detail('firewall_block')['segments'],
                         [dict(s=self.now[0] - 86400, e=self.now[0], state='fail')])

    def test_timeline_covers_every_check_and_only_known_spans(self):
        self.store.state = failing_state()
        self.api._record()
        data = self.api.timeline(604800)
        self.assertEqual(data['window'], 604800)
        self.assertEqual([row['id'] for row in data['rows']], list(engine.CHECK_IDS))
        self.assertEqual(self.api.timeline(12345)['window'], 86400)

    def test_fit_resizes_by_the_missing_content_size(self):
        window = types.SimpleNamespace(width=1000, height=700, sizes=[])
        window.resize = lambda w, h: window.sizes.append((w, h))
        self.api._bind(window, None)
        self.api._screen = (1920, 1080)
        result = self.api.fit(900, 480, 986, 663)
        self.assertEqual(window.sizes, [(914, 517)])
        self.assertTrue(result['ok'])
        self.api._screen = (800, 500)
        self.api.fit(900, 480, 986, 663)
        self.assertEqual(window.sizes[-1], (752, 470))

    def test_fit_without_window_is_a_no_op(self):
        self.assertEqual(self.api.fit(900, 480, 986, 663), {'ok': False})

    def test_bridge_parameters_do_not_shadow_js_globals(self):
        # Regression: pywebview turns parameter names into JS parameter names; one named `window`
        # made window.pywebview undefined inside the stub and the history page stayed empty.
        import inspect
        reserved = {'window', 'document', 'self', 'globalThis', 'location', 'history', 'name', 'top'}
        for name, method in inspect.getmembers(web.PanelApi, inspect.isfunction):
            if name.startswith('_'):
                continue
            params = set(inspect.signature(method).parameters) - {'self'}
            self.assertFalse(params & reserved, name)


class ExitScore(Base):
    OK = {'ok': True, 'score': 88, 'label': '纯净', 'level': 'ok', 'ip': '203.0.*.*', 'log': []}

    def test_check_records_result_and_log_row(self):
        self.api._score_check = lambda: dict(self.OK)
        self.assertIsNone(self.api.ip_result())
        self.assertEqual(self.api.check_ip()['score'], 88)
        self.assertEqual(self.api.ip_result()['score'], 88)
        self.assertIn('信任分 88（纯净）', self.api.log_text())

    def test_failure_is_logged(self):
        self.api._score_check = lambda: {'ok': False, 'error': 'offline', 'log': []}
        self.assertFalse(self.api.check_ip()['ok'])
        self.assertIn('出口评分检测失败：offline', self.api.log_text())

    def test_concurrent_click_is_busy_not_a_second_request(self):
        started, release, calls = threading.Event(), threading.Event(), []

        def slow():
            calls.append(1)
            started.set()
            release.wait(2)
            return dict(self.OK)
        self.api._score_check = slow
        worker = threading.Thread(target=self.api.check_ip)
        worker.start()
        started.wait(2)
        self.assertEqual(self.api.check_ip(), {'busy': True})
        release.set()
        worker.join(2)
        self.assertEqual(len(calls), 1)

    def test_detail_page_opens_in_the_users_browser(self):
        opened = []
        self.api._open_url = lambda url: opened.append(url) or True
        self.assertTrue(self.api.open_ip_detail()['ok'])
        self.assertEqual(opened, ['https://ip.net.coffee/claude/'])
        self.api._open_url = lambda url: False
        self.assertFalse(self.api.open_ip_detail()['ok'])

        def boom(url):
            raise OSError('no browser')
        self.api._open_url = boom
        self.assertFalse(self.api.open_ip_detail()['ok'])

    def test_drawer_detail_carries_source_and_evidence(self):
        state = failing_state()
        state['checks'][1] = dict(state['checks'][1], source='Get-NetFirewallProfile',
                                  evidence=['Public：已启用，默认出站 允许'])
        self.store.state = state
        detail = self.api.detail('firewall_block')
        self.assertEqual(detail['source'], 'Get-NetFirewallProfile')
        self.assertEqual(detail['evidence'], ['Public：已启用，默认出站 允许'])
        self.assertEqual(self.api.detail('proxy_core')['evidence'], [])


class AboutAndUpdate(Base):
    def test_about_has_version_and_update_log(self):
        about = self.api.about()
        import version
        self.assertEqual(about['version'], version.__version__)
        self.assertEqual(about['notes'][0]['version'], version.__version__)
        self.assertEqual(about['author'], 'SumitaRinku')
        self.assertEqual(about['license'], 'GPL-3.0-only')
        self.assertEqual(about['repo_url'], 'https://github.com/SumitaRinku/CCGuard')
        self.assertEqual(about['issues_url'], 'https://github.com/SumitaRinku/CCGuard/issues')

    def test_open_repo_link_allows_only_this_repo(self):
        opened = []
        self.api._open_url = lambda url: opened.append(url) or True
        self.assertTrue(self.api.open_repo_link('repo')['ok'])
        self.assertTrue(self.api.open_repo_link('issues')['ok'])
        self.assertTrue(self.api.open_repo_link('releases')['ok'])
        self.assertFalse(self.api.open_repo_link('evil')['ok'])
        self.assertEqual(opened, [
            'https://github.com/SumitaRinku/CCGuard',
            'https://github.com/SumitaRinku/CCGuard/issues',
            'https://github.com/SumitaRinku/CCGuard/releases',
        ])

    def test_check_update_logs_the_outcome(self):
        self.api._update_check = lambda: {'ok': True, 'update': True, 'latest': '9.9.9', 'releases': []}
        self.assertEqual(self.api.check_update()['latest'], '9.9.9')
        self.assertIn('发现新版本 9.9.9', self.api.log_text())
        self.api._update_check = lambda: {'ok': False, 'error': 'offline'}
        self.api.check_update()
        self.assertIn('检查更新失败：offline', self.api.log_text())

    def test_concurrent_update_check_is_busy(self):
        started, release, calls = threading.Event(), threading.Event(), []

        def slow():
            calls.append(1)
            started.set()
            release.wait(2)
            return {'ok': True, 'update': False}
        self.api._update_check = slow
        worker = threading.Thread(target=self.api.check_update)
        worker.start()
        started.wait(2)
        self.assertEqual(self.api.check_update(), {'busy': True})
        release.set()
        worker.join(2)
        self.assertEqual(len(calls), 1)

    def test_only_this_repositorys_release_pages_open(self):
        opened = []
        self.api._open_url = lambda url: opened.append(url) or True
        page = 'https://github.com/SumitaRinku/CCGuard/releases'
        self.assertTrue(self.api.open_release()['ok'])
        self.assertTrue(self.api.open_release(page + '/download/v1.0.0/CCGuard-Setup-1.0.0.exe')['ok'])
        self.assertFalse(self.api.open_release('https://evil.example/setup.exe')['ok'])
        self.assertEqual(opened, [page, page + '/download/v1.0.0/CCGuard-Setup-1.0.0.exe'])


class ClaudeAndUpdates(Base):
    def setUp(self):
        super().setUp()
        self.claude_calls = []
        state = {'running': True, 'window': False, 'background': True, 'processes': 3, 'code_sessions': 1,
                 'kind': 'msix', 'supported': True, '_roots': [7]}
        self.api._claude = types.SimpleNamespace(
            status=lambda: dict(state),
            close=lambda: self.claude_calls.append('close') or {'closed': 1, 'helpers': 1, 'services': 1},
            autostart=lambda: [{'id': 'task:Claude_x:ClaudeStartup', 'enabled': False}],
            disable_autostart=lambda entry_id: self.claude_calls.append(entry_id) or {'ok': True})
        self.api._prefs_path = self.dir / 'prefs.json'

    def test_claude_status_hides_internal_fields_and_feeds_the_snapshot(self):
        status = self.api.claude_status()
        self.assertNotIn('_roots', status)
        self.assertTrue(status['background'])
        self.assertEqual(self.api.snapshot(0)['claude'], {'running': True, 'background': True})

    def test_close_and_disable_are_logged(self):
        with patch.object(web.time, 'sleep'):
            self.assertTrue(self.api.close_claude()['ok'])
        self.assertTrue(self.api.disable_claude_autostart('task:Claude_x:ClaudeStartup')['ok'])
        self.assertEqual(self.claude_calls, ['close', 'task:Claude_x:ClaudeStartup'])
        self.assertIn('已关闭 Claude（1 个主进程、1 个附属进程、1 个后台服务）', self.api.log_text())
        self.assertIn('已关闭 Claude 开机自启', self.api.log_text())

    def test_close_failure_is_reported(self):
        def boom():
            raise RuntimeError('access denied')
        self.api._claude.close = boom
        result = self.api.close_claude()
        self.assertFalse(result['ok'])
        self.assertIn('access denied', result['message'])

    def test_startup_settings_and_guide_open(self):
        opened = []
        self.api._open_file = opened.append
        self.api._open_url = lambda url: opened.append(url) or True
        with patch.object(web.platform, 'system', return_value='Windows'):
            self.assertTrue(self.api.open_startup_settings()['ok'])
        with patch.object(web.platform, 'system', return_value='Darwin'):
            self.assertTrue(self.api.open_startup_settings()['ok'])
        self.assertTrue(self.api.open_claude_code_guide()['ok'])
        self.assertEqual(opened, ['ms-settings:startupapps',
                                  'x-apple.systempreferences:com.apple.LoginItems-Settings.extension',
                                  'https://ip.net.coffee/claude/claudecode.html'])

    def test_checklist_uses_monitor_checks_and_exit_score(self):
        self.store.state = dict(failing_state(), checks=[{'id': 'dns_hijack', 'state': 'ok'}, {'id': 'dns_servers', 'state': 'ok'}])
        self.api._ip = {'ok': True, 'score': 99, 'facts': {'kind': '住宅', 'flags': [], 'country_code': 'JP', 'location': 'JP'}}
        items = {item['id']: item['status'] for item in self.api.claude_code_checklist()['items']}
        self.assertEqual((items['dns_proxy'], items['exit_ip'], items['network_path']), ('ok', 'ok', 'ok'))

    def test_diagnostic_summary_omits_ips_paths_and_secrets(self):
        secret_cfg = self.dir / 'secret-node.yaml'
        secret_cfg.write_text('mode: rule\nproxies:\n  - {name: TokyoSecretNode}\n', encoding='utf-8')
        self.cfg['proxy']['runtime_config'] = str(secret_cfg)
        self.store.state = {
            'overall': 'fail',
            'checked_at': 1000,
            'checks': [{'id': 'proxy_core', 'state': 'fail', 'code': 'PROXY_CORE_MISSING',
                        'evidence': ['198.51.100.2 ' + str(secret_cfg)]}],
        }
        self.api._claude_state = {'running': True, 'background': True}
        self.api._ip = {'ok': True, 'score': 88, 'label': '纯净', 'ip': '203.0.*.*',
                        'facts': {'kind': '住宅', 'flags': ['VPN'], 'country_code': 'JP', 'location': 'Tokyo'}}
        summary = self.api.diagnostic_summary()
        self.assertIn('CCGuard v', summary)
        self.assertIn('Claude 状态: 后台运行', summary)
        self.assertIn('proxy_core: fail (PROXY_CORE_MISSING)', summary)
        self.assertIn('exit_ip: warn', summary)
        self.assertIn('出口评分: 信任分 88（纯净，住宅，标记：VPN）', summary)
        for leak in ('203.0', '198.51', 'TokyoSecretNode', 'secret-node', str(self.dir)):
            self.assertNotIn(leak, summary)

    def test_auto_update_toggle_and_daily_check(self):
        self.assertTrue(self.api.update_prefs()['auto_update_check'])
        self.assertTrue(self.api.set_auto_update(False)['ok'])
        self.assertFalse(self.api.update_prefs()['auto_update_check'])
        self.assertIsNone(self.api._auto_check())                       # off: never checks
        self.assertTrue(self.api.set_auto_update(True)['ok'])
        self.api._clock = lambda: 10 ** 9
        calls = []
        self.api._update_check = lambda: calls.append(1) or {'ok': True, 'update': True, 'latest': '9.9.9', 'releases': []}
        self.api._auto_check()
        self.api._auto_check()                                          # second call within the day: skipped
        self.assertEqual(len(calls), 1)
        self.assertIn('9.9.9', self.api.snapshot(0)['notice'])
        self.assertTrue(self.api.snapshot(0)['update_available'])

    def test_install_needs_a_checked_update(self):
        self.assertFalse(self.api.install_update()['ok'])

    def test_source_run_opens_the_release_page_instead(self):
        opened = []
        self.api._frozen = False
        self.api._open_url = lambda url: opened.append(url) or True
        self.api._update = {'ok': True, 'update': True, 'latest': '9.9.9',
                            'releases': [{'version': '9.9.9', 'page_url': PAGE_URL + '/tag/v9.9.9'}]}
        self.assertTrue(self.api.install_update()['ok'])
        self.assertEqual(opened, [PAGE_URL + '/tag/v9.9.9'])

    def test_installed_app_downloads_starts_installer_then_exits(self):
        steps = []
        self.api._frozen = True
        self.api._download = lambda release, folder: steps.append(('download', release['version'])) or Path('setup.exe')
        self.api._start_install = lambda path: steps.append(('install', path))
        closed = []
        self.api._bind(object(), closed.append)
        self.api._update = {'ok': True, 'update': True, 'latest': '9.9.9', 'releases': [{'version': '9.9.9'}]}
        with patch.object(web.threading, 'Timer', lambda delay, fn, args=(): types.SimpleNamespace(start=lambda: fn(*args))):
            self.assertTrue(self.api.install_update()['ok'])
        self.assertEqual(steps, [('download', '9.9.9'), ('install', Path('setup.exe'))])
        self.assertEqual(closed, ['exit'])

    def test_installed_macos_app_opens_dmg_without_exiting(self):
        steps = []
        self.api._frozen = True
        self.api._download = lambda release, folder: steps.append(('download', release['version'])) or Path('CCGuard.dmg')
        self.api._start_install = lambda path: steps.append(('open', path))
        closed = []
        self.api._bind(object(), closed.append)
        self.api._update = {'ok': True, 'update': True, 'latest': '9.9.9', 'releases': [{'version': '9.9.9'}]}
        res = self.api.install_update()
        self.assertTrue(res['ok'])
        self.assertIn('应用程序', res['message'])
        self.assertEqual(steps, [('download', '9.9.9'), ('open', Path('CCGuard.dmg'))])
        self.assertEqual(closed, [])


class FirewallToggle(Base):
    def setUp(self):
        super().setUp()
        self.fw_calls = []
        self.claude_states = [{'running': False}]
        self.close_calls = []
        self.api._claude = types.SimpleNamespace(
            status=lambda: dict(self.claude_states.pop(0) if len(self.claude_states) > 1 else self.claude_states[0]),
            close=lambda: self.close_calls.append('close') or {'closed': 1, 'helpers': 0, 'services': 1},
            autostart=lambda: [],
            disable_autostart=lambda _id: {'ok': True},
        )
        self.readiness_calls = []
        self.readiness_result = {'ok': True, 'ready': True, 'issues': [], 'commands': []}
        self.api._firewall = types.SimpleNamespace(
            set_default_outbound=lambda action: self.fw_calls.append(action) or {'ok': True, 'action': action},
            inspect_block_readiness=lambda profile, find_tun, known_cores=(): (
                self.readiness_calls.append((profile, find_tun, known_cores)) or self.readiness_result
            ),
        )

    def test_allow_closes_claude_first_and_verifies_it_stopped(self):
        self.claude_states = [{'running': True, 'background': True}, {'running': False}]
        with patch.object(web.time, 'sleep'):
            result = self.api.allow_firewall_outbound()
        self.assertTrue(result['ok'])
        self.assertEqual(self.close_calls, ['close'])
        self.assertEqual(self.fw_calls, ['Allow'])
        self.assertEqual(self.store.refreshes, 1)
        self.assertIn('已暂时放行出站', self.api.log_text())

    def test_allow_succeeds_directly_when_claude_is_not_running(self):
        result = self.api.allow_firewall_outbound()
        self.assertTrue(result['ok'])
        self.assertEqual(self.close_calls, [])
        self.assertEqual(self.fw_calls, ['Allow'])

    def test_allow_aborts_if_claude_close_fails_or_stays_running(self):
        self.claude_states = [{'running': True}, {'running': True}]
        with patch.object(web.time, 'sleep'):
            still_running = self.api.allow_firewall_outbound()
        self.assertFalse(still_running['ok'])
        self.assertIn('Claude 仍在运行', still_running['message'])
        self.assertEqual(self.fw_calls, [])

        def boom():
            raise RuntimeError('denied')
        self.api._claude.close = boom
        failed = self.api.allow_firewall_outbound()
        self.assertFalse(failed['ok'])
        self.assertIn('denied', failed['message'])
        self.assertEqual(self.fw_calls, [])

    def test_block_and_uac_cancel_and_busy_lock(self):
        self.assertTrue(self.api.block_firewall_outbound()['ok'])
        self.assertEqual(self.fw_calls, ['Block'])

        def cancel(_action):
            raise sys.modules['firewall_control'].FirewallCancelledError('已取消管理员授权，防火墙未修改')
        self.api._firewall.set_default_outbound = cancel
        cancelled = self.api.allow_firewall_outbound()
        self.assertFalse(cancelled['ok'])
        self.assertTrue(cancelled['cancelled'])

        started, release = threading.Event(), threading.Event()
        def slow(_action):
            started.set()
            release.wait(2)
            return {'ok': True, 'action': 'Block'}
        self.api._firewall.set_default_outbound = slow
        worker = threading.Thread(target=self.api.block_firewall_outbound)
        worker.start()
        started.wait(2)
        busy = self.api.allow_firewall_outbound()
        self.assertFalse(busy['ok'])
        self.assertTrue(busy['busy'])
        release.set()
        worker.join(2)

    def test_firewall_block_readiness_delegates_with_profile_and_tun_matcher(self):
        self.readiness_result = {'ok': True, 'ready': False, 'issues': [{'code': 'TUN_OUTBOUND_RULE_MISSING', 'text': 'missing'}], 'commands': ['cmd']}
        res = self.api.firewall_block_readiness()
        self.assertEqual(res, self.readiness_result)
        self.assertEqual(len(self.readiness_calls), 1)
        profile, find_tun, known_cores = self.readiness_calls[0]
        self.assertEqual(profile, web.engine.proxy_profile(self.cfg))
        self.assertIs(find_tun, web.engine.find_tun_adapters)
        self.assertEqual(known_cores, web.engine.KNOWN_CORES)

    def test_failed_download_keeps_ccguard_running(self):
        closed = []
        self.api._frozen = True
        self.api._bind(object(), closed.append)

        def bad(release, folder):
            raise RuntimeError('hash mismatch')
        self.api._download = bad
        self.api._update = {'ok': True, 'update': True, 'latest': '9.9.9', 'releases': [{'version': '9.9.9'}]}
        result = self.api.install_update()
        self.assertFalse(result['ok'])
        self.assertIn('hash mismatch', result['message'])
        self.assertEqual(closed, [])


class Front(unittest.TestCase):
    def test_bring_to_front_restores_raises_and_focuses(self):
        calls = []
        user32 = types.SimpleNamespace(**{name: (lambda name: lambda *a: calls.append((name,) + a) or 1)(name)
                                          for name in ('ShowWindow', 'SetWindowPos', 'BringWindowToTop', 'SetForegroundWindow')})
        self.assertTrue(web.bring_to_front(42, user32))
        self.assertEqual([c[0] for c in calls], ['ShowWindow', 'SetWindowPos', 'SetWindowPos', 'BringWindowToTop',
                                                  'SetForegroundWindow'])
        self.assertEqual(calls[0], ('ShowWindow', 42, 9))
        self.assertEqual((calls[1][2], calls[2][2]), (-1, -2))
        self.assertFalse(web.bring_to_front(0, user32))

    def test_quit_request_wins_over_reappearing(self):
        source = (SCRIPTS / 'monitor_webview.py').read_text(encoding='utf-8')
        watcher = source.split('def watcher():', 1)[1]
        self.assertLess(watcher.index("if quit_path.exists():"), watcher.index("if show_path.exists():"))
        tray_died = watcher.split("box['child'] = None", 1)[1]
        self.assertLess(tray_died.index('if quit_path.exists():'), tray_died.index('window.show()'))
        self.assertIn('quit_file=quit_path', source)


class Closing(unittest.TestCase):
    """Regression: clicking the window's close button froze the panel.

    pywebview calls the `closing` handler on the UI thread and evaluate_js waits for that same
    thread, so the handler must never call evaluate_js itself.
    """

    def window(self, answer=True, fail=False):
        calls = {'js': [], 'destroyed': 0}

        def evaluate_js(script):
            calls['js'].append((script, threading.get_ident()))
            if fail:
                raise RuntimeError('bridge gone')
            return answer

        def destroy():
            calls['destroyed'] += 1

        return types.SimpleNamespace(evaluate_js=evaluate_js, destroy=destroy), calls

    def test_handler_returns_without_touching_the_page(self):
        window, calls = self.window()
        jobs = []
        flags = {'exit': False}
        handler = web.closing_handler(window, flags, start=jobs.append)
        self.assertFalse(handler())
        self.assertEqual(calls['js'], [])
        jobs[0]()
        self.assertEqual(len(calls['js']), 1)
        self.assertEqual(calls['destroyed'], 0)
        self.assertFalse(flags['exit'])

    def test_page_is_asked_on_another_thread(self):
        window, calls = self.window()
        handler = web.closing_handler(window, {'exit': False})
        before = set(threading.enumerate())
        self.assertFalse(handler())
        for thread in set(threading.enumerate()) - before:
            thread.join(2)
        self.assertEqual(len(calls['js']), 1)
        self.assertNotEqual(calls['js'][0][1], threading.get_ident())

    def test_window_closes_when_the_page_cannot_ask(self):
        for answer, fail in ((None, False), (False, False), (True, True)):
            window, calls = self.window(answer=answer, fail=fail)
            flags = {'exit': False}
            jobs = []
            web.closing_handler(window, flags, start=jobs.append)()
            jobs[0]()
            self.assertTrue(flags['exit'])
            self.assertEqual(calls['destroyed'], 1)

    def test_confirmed_exit_closes_immediately(self):
        window, calls = self.window()
        jobs = []
        self.assertTrue(web.closing_handler(window, {'exit': True}, start=jobs.append)())
        self.assertEqual(jobs, [])

    def test_run_does_not_call_evaluate_js_in_the_closing_handler(self):
        source = (SCRIPTS / 'monitor_webview.py').read_text(encoding='utf-8')
        self.assertIn('window.events.closing += closing_handler(window, flags)', source)
        self.assertNotIn('def on_closing():\n        if flags', source.split('def closing_handler', 1)[0])


class TrayOwner(unittest.TestCase):
    def test_tray_is_told_which_process_owns_it(self):
        cfg = {'alerts': {'interval_seconds': 5, 'cooldown_seconds': 120}}
        argv = engine.tray_argv('s.json', '', cfg, 'show.req', system='Windows')
        self.assertEqual(argv[argv.index('-OwnerPid') + 1], str(engine.os.getpid()))
        self.assertEqual(argv[argv.index('-ShowFile') + 1], 'show.req')
        argv = engine.tray_argv('s.json', '', cfg, owner_pid=42, system='Windows')
        self.assertEqual(argv[argv.index('-OwnerPid') + 1], '42')
        self.assertNotIn('-ShowFile', argv)
        mac_argv = engine.tray_argv('s.json', '', cfg, 'show.req', owner_pid=42, system='Darwin')
        self.assertEqual(mac_argv[mac_argv.index('--owner-pid') + 1], '42')
        self.assertEqual(mac_argv[mac_argv.index('--show-file') + 1], 'show.req')

    def test_tray_exits_when_its_owner_is_gone(self):
        tray = (ASSETS / 'tray.ps1').read_text(encoding='utf-8-sig')
        self.assertIn('[int]$OwnerPid = 0', tray)
        tick = tray.split('$timer.add_Tick({', 1)[1]
        self.assertLess(tick.index('Get-Process -Id $OwnerPid'), tick.index('Read-State'))
        self.assertIn('[System.Windows.Forms.Application]::Exit()', tick.split('Read-State', 1)[0])


class Fonts(unittest.TestCase):
    def test_page_fonts_only_ship_wordmark_and_code_faces(self):
        sys.path.insert(0, str(ROOT / 'tests'))
        from test_monitor_gui import fake_font
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            files = [fake_font(tmp / 'a.ttf', 'Anthropic Serif Web Text'),
                     fake_font(tmp / 'b.ttf', 'Anthropic Sans Text'),
                     fake_font(tmp / 'c.ttf', 'Anthropic Mono Variable'),
                     fake_font(tmp / 'd.ttf', 'Anthropic Serif Web Text'),
                     tmp / 'missing.ttf']
            fonts = web.page_fonts(files)
        self.assertEqual([font['family'] for font in fonts],
                         ['Anthropic Serif Web Text', 'Anthropic Mono Variable'])
        self.assertTrue(all(font['data'] for font in fonts))


class Launch(unittest.TestCase):
    def setUp(self):
        self.calls = []

    def web_ok(self, cfg, path, tray=False, start_hidden=False):
        self.calls.append(('web', tray, start_hidden))

    def web_missing(self, cfg, path, tray=False, start_hidden=False):
        self.calls.append(('web', tray, start_hidden))
        raise web.Unavailable('未安装 pywebview')

    def tk(self, cfg, path, tray=False, start_hidden=False):
        self.calls.append(('tk', tray, start_hidden))

    def test_auto_prefers_webview(self):
        web.launch({}, 'c', tray=True, start_hidden=True, web=self.web_ok, tk=self.tk)
        self.assertEqual(self.calls, [('web', True, True)])

    def test_auto_falls_back_to_tk_with_same_options(self):
        web.launch({}, 'c', tray=True, start_hidden=True, web=self.web_missing, tk=self.tk)
        self.assertEqual(self.calls, [('web', True, True), ('tk', True, True)])

    def test_forced_modes(self):
        web.launch({}, 'c', ui='tk', web=self.web_ok, tk=self.tk)
        self.assertEqual(self.calls, [('tk', False, False)])
        with self.assertRaises(engine.MonitorError):
            web.launch({}, 'c', ui='web', web=self.web_missing, tk=self.tk)

    def test_missing_pywebview_is_unavailable_before_any_side_effect(self):
        real = sys.modules.get('webview')
        sys.modules['webview'] = None  # makes "import webview" raise ImportError
        try:
            with self.assertRaises(web.Unavailable):
                web.run({}, 'c')
        finally:
            if real is None:
                sys.modules.pop('webview', None)
            else:
                sys.modules['webview'] = real

    def test_native_icon_tolerates_missing_handle(self):
        self.assertFalse(web.set_native_icon(types.SimpleNamespace(), 'ok'))

    def test_entry_points_use_launch(self):
        monitor_src = (SCRIPTS / 'monitor.py').read_text(encoding='utf-8')
        self.assertNotIn('from monitor_gui import run', monitor_src)
        self.assertEqual(monitor_src.count('from monitor_webview import launch'), 2)
        self.assertIn("choices=['auto', 'web', 'tk']", monitor_src)
        self.assertIn('from monitor_webview import launch', (ROOT / 'CCGuard.pyw').read_text(encoding='utf-8'))

    def test_release_single_instance_is_idempotent(self):
        gui._INSTANCE_MUTEX = None
        gui.release_single_instance()
        self.assertIsNone(gui._INSTANCE_MUTEX)


class Page(unittest.TestCase):
    def test_page_assets_exist_and_reference_each_other(self):
        html = (ASSETS / 'panel.html').read_text(encoding='utf-8')
        self.assertIn('panel.css', html)
        self.assertIn('panel.js', html)
        for state in engine.STATES:
            self.assertTrue((ASSETS / ('logo-' + state + '.png')).is_file())

    def test_page_makes_no_network_requests(self):
        for name in ('panel.html', 'panel.js', 'panel.css'):
            text = (ASSETS / name).read_text(encoding='utf-8')
            for marker in ('http://', 'https://', 'fetch(', 'XMLHttpRequest', 'WebSocket', '@import'):
                self.assertNotIn(marker, text, name)

    def test_page_text_avoids_middle_dots(self):
        for name in ('panel.html', 'panel.js'):
            self.assertNotIn('·', (ASSETS / name).read_text(encoding='utf-8'), name)

    def test_css_body_font_is_cjk_first(self):
        css = (ASSETS / 'panel.css').read_text(encoding='utf-8')
        stack = css.split('--font-ui:', 1)[1].split(';', 1)[0]
        self.assertLess(stack.index('MiSans'), stack.index('Microsoft YaHei UI'))
        self.assertNotIn('Anthropic Sans', stack)

    def test_page_calls_only_existing_api_methods(self):
        import re
        js = (ASSETS / 'panel.js').read_text(encoding='utf-8')
        called = set(re.findall(r'api\(\)\.(\w+)\(', js))
        exposed = {name for name in dir(web.PanelApi) if not name.startswith('_')}
        self.assertTrue(called)
        self.assertLessEqual(called, exposed)


if __name__ == '__main__':
    unittest.main()
