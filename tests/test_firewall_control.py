"""Windows Firewall default outbound toggle: pure command/error/readiness logic with fakes."""
import importlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
fw = importlib.import_module('firewall_control')


class Command(unittest.TestCase):
    def test_command_accepts_only_allow_and_block(self):
        for action in ('Allow', 'Block'):
            argv = fw.command(action)
            self.assertEqual(argv[0], 'powershell.exe')
            self.assertIn('-Verb RunAs', argv[-1])
            self.assertIn('Set-NetFirewallProfile -Profile Domain,Private,Public -DefaultOutboundAction ' + action, argv[-1])
        for bad in ('allow', 'block', 'Allow; calc', '', None):
            with self.assertRaises(fw.FirewallError, msg=bad):
                fw.command(bad)

    def test_readiness_probe_command_is_read_only_and_strips_paths(self):
        argv = fw.readiness_probe_command()
        self.assertEqual(argv[0], 'powershell.exe')
        script = argv[-1]
        self.assertIn('HNetCfg.FwPolicy2', script)
        self.assertIn('GetFileName', script)
        self.assertNotIn('Set-NetFirewall', script)
        self.assertNotIn('-Verb RunAs', script)


class SetDefaultOutbound(unittest.TestCase):
    def test_succeeds_on_windows_zero_exit(self):
        calls = []

        def fake_run(argv, **kwargs):
            calls.append((argv, kwargs))
            return subprocess.CompletedProcess(argv, 0)

        self.assertEqual(fw.set_default_outbound('Allow', run=fake_run, system='Windows'), {'ok': True, 'action': 'Allow'})
        self.assertEqual(fw.set_default_outbound('Block', run=fake_run, system='Windows'), {'ok': True, 'action': 'Block'})
        self.assertEqual(len(calls), 2)

    def test_refuses_non_windows(self):
        with self.assertRaises(fw.FirewallError):
            fw.set_default_outbound('Allow', run=lambda *a, **k: self.fail('must not run'), system='Linux')

    def test_cancelled_uac_raises_cancelled_error(self):
        with self.assertRaises(fw.FirewallCancelledError):
            fw.set_default_outbound('Allow', run=lambda argv, **k: subprocess.CompletedProcess(argv, 1223), system='Windows')

    def test_failure_and_timeout_raise_firewall_error(self):
        with self.assertRaises(fw.FirewallError):
            fw.set_default_outbound('Block', run=lambda argv, **k: subprocess.CompletedProcess(argv, 1), system='Windows')

        def slow(*args, **kwargs):
            raise subprocess.TimeoutExpired(args[0], 120)

        with self.assertRaises(fw.FirewallError):
            fw.set_default_outbound('Allow', run=slow, system='Windows')


class BlockReadiness(unittest.TestCase):
    @staticmethod
    def _find_tun(profile, adapters):
        return [a for a in adapters if 'flclash' in str(a.get('Name', '')).lower()]

    def test_ready_via_core_and_tun_interface_rule(self):
        probe = {
            'active_profiles': 4,
            'excluded': {'1': [], '2': [], '4': []},
            'rules': [
                {'profiles': 4, 'app': 'FlClashCore.exe', 'interfaces': [], 'remote': '*'},
                {'profiles': 7, 'app': '', 'interfaces': ['FlClash'], 'remote': '*'},
            ],
        }
        res = fw.evaluate_block_readiness(probe, ['FlClashCore'], tun_name='FlClash', running_cores=['FlClashCore'])
        self.assertTrue(res['ok'])
        self.assertTrue(res['ready'])
        self.assertTrue(res['core_rule_ok'])
        self.assertTrue(res['tun_rule_ok'])
        self.assertFalse(res['claude_bypass_rule'])
        self.assertEqual(res['issues'], [])
        self.assertEqual(res['commands'], [])

    def test_ready_via_excluded_interfaces_and_flags_claude_bypass(self):
        probe = {
            'active_profiles': 6,  # Private (2) + Public (4)
            'excluded': {'1': [], '2': ['FlClash'], '4': ['FlClash']},
            'rules': [
                {'profiles': 2147483647, 'app': 'FlClashCore.exe', 'interfaces': [], 'remote': '*'},
                {'profiles': 2147483647, 'app': 'claude.exe', 'interfaces': [], 'remote': '*'},
            ],
        }
        res = fw.evaluate_block_readiness(probe, ['FlClashCore'], tun_name='FlClash', running_cores=['FlClashCore'])
        self.assertTrue(res['ready'])
        self.assertTrue(res['tun_rule_ok'])
        self.assertTrue(res['claude_bypass_rule'])

    def test_missing_core_and_tun_rules_produce_issues_and_commands(self):
        probe = {'active_profiles': 4, 'excluded': {'1': [], '2': [], '4': []}, 'rules': []}
        res = fw.evaluate_block_readiness(probe, ['FlClashCore', 'FlClash'], tun_name='FlClash', running_cores=['FlClashCore'])
        self.assertFalse(res['ready'])
        self.assertFalse(res['core_rule_ok'])
        self.assertFalse(res['tun_rule_ok'])
        self.assertEqual([i['code'] for i in res['issues']], ['CORE_OUTBOUND_RULE_MISSING', 'TUN_OUTBOUND_RULE_MISSING'])
        self.assertEqual(len(res['commands']), 2)
        self.assertIn('<FlClashCore.exe 完整路径>', res['commands'][0])
        self.assertIn("-InterfaceAlias 'FlClash'", res['commands'][1])

    def test_profile_mismatch_and_narrow_tun_filters_are_rejected(self):
        probe = {
            'active_profiles': 4,  # Public active
            'excluded': {'1': [], '2': ['FlClash'], '4': []},
            'rules': [
                {'profiles': 2, 'app': 'FlClashCore.exe', 'interfaces': [], 'remote': '*'},   # Private only
                {'profiles': 7, 'app': 'other.exe', 'interfaces': ['FlClash'], 'remote': '*'}, # Restricted to app
                {'profiles': 7, 'app': '', 'interfaces': ['FlClash'], 'remote': '1.2.3.4'},    # Restricted remote IP
            ],
        }
        res = fw.evaluate_block_readiness(probe, ['FlClashCore'], tun_name='FlClash', running_cores=['FlClashCore'])
        self.assertFalse(res['ready'])
        self.assertEqual([i['code'] for i in res['issues']],
                         ['CORE_OUTBOUND_RULE_PROFILE_MISMATCH', 'TUN_OUTBOUND_RULE_MISSING'])

        probe_partial_tun = {
            'active_profiles': 4,
            'excluded': {},
            'rules': [{'profiles': 2, 'app': '', 'interfaces': ['FlClash'], 'remote': '*'}],
        }
        res2 = fw.evaluate_block_readiness(probe_partial_tun, ['FlClashCore'], tun_name='FlClash')
        self.assertIn('TUN_OUTBOUND_RULE_PROFILE_MISMATCH', [i['code'] for i in res2['issues']])

    def test_missing_runtime_core_and_down_tun(self):
        probe = {
            'active_profiles': 4,
            'excluded': {},
            'rules': [
                {'profiles': 7, 'app': 'FlClashCore.exe', 'interfaces': [], 'remote': '*'},
                {'profiles': 7, 'app': '', 'interfaces': ['FlClash'], 'remote': '*'},
            ],
        }
        res = fw.evaluate_block_readiness(probe, ['FlClashCore'], tun_name='FlClash', tun_up=False, proxy_core_running=False)
        self.assertFalse(res['ready'])
        self.assertEqual([i['code'] for i in res['issues']], ['PROXY_CORE_NOT_RUNNING', 'TUN_NOT_UP'])
        self.assertEqual(res['commands'], [])

    def test_inspect_block_readiness_handles_errors_and_single_element_shapes(self):
        bad_non_win = fw.inspect_block_readiness({}, self._find_tun, system='Linux')
        self.assertFalse(bad_non_win['ok'])
        bad_rc = fw.inspect_block_readiness({}, self._find_tun, run=lambda a, **k: subprocess.CompletedProcess(a, 1, ''), system='Windows')
        self.assertFalse(bad_rc['ok'])
        bad_json = fw.inspect_block_readiness({}, self._find_tun, run=lambda a, **k: subprocess.CompletedProcess(a, 0, '{'), system='Windows')
        self.assertFalse(bad_json['ok'])
        def boom(*_a, **_k):
            raise subprocess.TimeoutExpired(['powershell.exe'], 20)
        bad_timeout = fw.inspect_block_readiness({}, self._find_tun, run=boom, system='Windows')
        self.assertFalse(bad_timeout['ok'])

        payload = {
            'active_profiles': 4,
            'excluded': {'4': 'FlClash'},
            'rules': {'profiles': 7, 'app': 'FlClashCore.exe', 'interfaces': None, 'remote': '*'},
            'processes': 'FlClashCore',
            'adapters': {'Name': 'FlClash', 'InterfaceDescription': 'Meta Tunnel', 'Status': 'Up'},
        }
        ok = fw.inspect_block_readiness(
            {'process_names': ['FlClashCore'], 'tun_adapter': 'auto'},
            self._find_tun,
            run=lambda a, **k: subprocess.CompletedProcess(a, 0, json.dumps(payload)),
            system='Windows',
        )
        self.assertTrue(ok['ok'])
        self.assertTrue(ok['ready'])
        self.assertEqual(ok['tun_name'], 'FlClash')


class MacOSPfControl(unittest.TestCase):
    @staticmethod
    def _find_tun(profile, adapters):
        return [a for a in adapters if a.get('is_tun')]

    def test_macos_command_and_set_default_outbound(self):
        allow_argv = fw.macos_command('Allow')
        self.assertEqual(allow_argv[0], 'osascript')
        self.assertIn('/sbin/pfctl -a ccguard -F rules', allow_argv[-1])
        block_argv = fw.macos_command('Block')
        self.assertIn('/sbin/pfctl -a ccguard -f /etc/pf.anchors/ccguard', block_argv[-1])

        self.assertEqual(
            fw.set_default_outbound('Allow', run=lambda a, **k: subprocess.CompletedProcess(a, 0), system='Darwin'),
            {'ok': True, 'action': 'Allow'},
        )
        with self.assertRaises(fw.FirewallCancelledError):
            fw.set_default_outbound(
                'Block',
                run=lambda a, **k: subprocess.CompletedProcess(a, 1, '', 'execution error: User canceled. (-128)'),
                system='Darwin',
            )

    def test_evaluate_macos_block_readiness_ready_and_missing(self):
        pf_conf = 'anchor "ccguard"\nload anchor "ccguard" from "/etc/pf.anchors/ccguard"\n'
        anchor = (
            'pass out quick on lo0 all label "guardian-lo0"\n'
            'pass out quick on utun6 all label "guardian-tun"\n'
            'pass out quick proto { tcp, udp } user alice label "guardian-core"\n'
            'block drop out all\n'
        )
        ready = fw.evaluate_macos_block_readiness(anchor, pf_conf, ['FlClashCore'], tun_name='utun6', running_cores=['FlClashCore'])
        self.assertTrue(ready['ready'])
        self.assertEqual(ready['platform'], 'macos')
        self.assertEqual(ready['issues'], [])

        missing = fw.evaluate_macos_block_readiness('', '', ['FlClashCore'], tun_name='utun6', running_cores=['FlClashCore'])
        self.assertFalse(missing['ready'])
        codes = [i['code'] for i in missing['issues']]
        self.assertIn('PF_ANCHOR_NOT_MOUNTED', codes)
        self.assertIn('CORE_OUTBOUND_RULE_MISSING', codes)
        self.assertIn('TUN_OUTBOUND_RULE_MISSING', codes)
        self.assertEqual(len(missing['commands']), 2)

    def test_inspect_block_readiness_on_darwin(self):
        import tempfile
        with tempfile.TemporaryDirectory() as folder:
            d = Path(folder)
            pf_conf = d / 'pf.conf'
            anchor = d / 'ccguard'
            pf_conf.write_text('anchor "ccguard"\nload anchor "ccguard" from "%s"\n' % anchor, encoding='utf-8')
            anchor.write_text('pass out quick on utun6 all\npass out quick proto tcp user u\nblock out all\n', encoding='utf-8')

            class FakeMacProbes:
                def collect(self):
                    return {
                        'processes': ['FlClashCore'],
                        'adapters': [{'Name': 'utun6', 'Status': 'Up', 'is_tun': True}],
                    }

            res = fw.inspect_block_readiness(
                {'process_names': ['FlClashCore'], 'tun_adapter': 'auto'},
                self._find_tun,
                system='Darwin',
                pf_conf_path=pf_conf,
                anchor_path=anchor,
                probes=FakeMacProbes(),
            )
            self.assertTrue(res['ok'])
            self.assertTrue(res['ready'])
            self.assertEqual(res['tun_name'], 'utun6')


if __name__ == '__main__':
    unittest.main()
