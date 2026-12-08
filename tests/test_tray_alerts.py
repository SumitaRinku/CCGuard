"""Pure alert state machine and macOS tray helper tests."""
import importlib
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
ta = importlib.import_module('tray_alerts')
tm = importlib.import_module('tray_mac')


def _state(pairs, checked_at=1000):
    return {
        'checked_at': checked_at,
        'checks': [{'id': k, 'state': v} for k, v in pairs],
    }


class Alerts(unittest.TestCase):
    def test_fail_always_notifies_even_within_cooldown(self):
        mem = ta.AlertMemory()
        notify = ['fail', 'degraded']
        a1 = ta.evaluate_alerts(mem, _state([('proxy_core', 'fail')]), 0, 120, notify)
        self.assertEqual([(a['kind'], a['body']) for a in a1], [('error', '代理核心：失效')])
        a2 = ta.evaluate_alerts(mem, _state([('proxy_core', 'ok')]), 10_000, 120, notify)
        self.assertEqual([(a['kind'], a['title']) for a in a2], [('info', '已恢复')])
        a3 = ta.evaluate_alerts(mem, _state([('proxy_core', 'fail')]), 20_000, 120, notify)
        self.assertEqual([(a['kind'], a['body']) for a in a3], [('error', '代理核心：失效')])

    def test_degraded_respects_cooldown_but_escalation_to_fail_fires_at_once(self):
        mem = ta.AlertMemory()
        notify = ['fail', 'degraded']
        a1 = ta.evaluate_alerts(mem, _state([('dns_hijack', 'degraded')]), 0, 120, notify)
        self.assertEqual(len(a1), 1)
        ta.evaluate_alerts(mem, _state([('dns_hijack', 'ok')]), 10_000, 120, notify)
        a2 = ta.evaluate_alerts(mem, _state([('dns_hijack', 'degraded')]), 20_000, 120, notify)
        self.assertEqual(a2, [])
        a3 = ta.evaluate_alerts(mem, _state([('dns_hijack', 'fail')]), 30_000, 120, notify)
        self.assertEqual([(a['kind'], a['body']) for a in a3], [('error', 'DNS 接管：失效')])

    def test_unknown_to_ok_is_silent(self):
        mem = ta.AlertMemory()
        ta.evaluate_alerts(mem, _state([('proxy_core', 'unknown')]), 0, 120, ['fail', 'degraded'])
        rec = ta.evaluate_alerts(mem, _state([('proxy_core', 'ok')]), 5_000, 120, ['fail', 'degraded'])
        self.assertEqual(rec, [])

    def test_blind_for_30_seconds_warns_once_then_recovers(self):
        mem = ta.AlertMemory()
        notify = ['fail', 'degraded']
        self.assertEqual(ta.evaluate_alerts(mem, _state([('proxy_core', 'unknown')]), 0, 120, notify), [])
        self.assertEqual(ta.evaluate_alerts(mem, _state([('proxy_core', 'unknown')]), 29_000, 120, notify), [])
        warn = ta.evaluate_alerts(mem, _state([('proxy_core', 'unknown')]), 30_000, 120, notify)
        self.assertEqual([a['title'] for a in warn], ['无法判断防护状态'])
        self.assertEqual(ta.evaluate_alerts(mem, _state([('proxy_core', 'unknown')]), 60_000, 120, notify), [])
        rec = ta.evaluate_alerts(mem, _state([('proxy_core', 'ok')]), 65_000, 120, notify)
        self.assertEqual([a['title'] for a in rec], ['已恢复'])

    def test_is_stale_requires_three_rounds_and_at_least_60_seconds(self):
        self.assertFalse(ta.is_stale(1000, 1059, 5))
        self.assertTrue(ta.is_stale(1000, 1061, 5))
        self.assertFalse(ta.is_stale(1000, 1089, 30))
        self.assertTrue(ta.is_stale(1000, 1091, 30))


class TrayMacHelpers(unittest.TestCase):
    def test_applescript_notice_escapes_quotes_and_newlines(self):
        argv = tm.applescript_notice('CC"Guard', 'line1\n"line2"')
        self.assertEqual(argv[:2], ['osascript', '-e'])
        self.assertNotIn('\n', argv[2])
        self.assertIn('\\"line2\\"', argv[2])

    def test_notice_log_captures_notice_without_running_osascript(self):
        with tempfile.TemporaryDirectory() as folder:
            log = Path(folder) / 'notices.log'
            ok = tm.send_notice('告警', '测试内容', 'error', notice_log=str(log),
                                run=lambda *a, **k: self.fail('must not invoke osascript'))
            self.assertTrue(ok)
            self.assertIn('|error|告警|测试内容', log.read_text(encoding='utf-8'))

    def test_state_icon_falls_back_to_unknown(self):
        assets = ROOT / 'assets' / 'monitor'
        self.assertEqual(tm.state_icon_path(assets, 'ok').name, 'logo-ok.png')
        self.assertEqual(tm.state_icon_path(assets, 'bogus').name, 'logo-unknown.png')


if __name__ == '__main__':
    unittest.main()
