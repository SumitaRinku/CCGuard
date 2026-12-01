"""Windows Firewall default outbound toggle: pure command/error logic with fakes."""
import importlib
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


if __name__ == '__main__':
    unittest.main()
