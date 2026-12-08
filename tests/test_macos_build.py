"""macOS .app / .dmg build: consistency checks without requiring PyInstaller."""
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / 'scripts'
sys.path.insert(0, str(SCRIPTS))


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


build = load('build_macos', ROOT / 'tools/build_macos.py')
app = load('ccguard_app', ROOT / 'packaging/ccguard_app.py')
SPEC = (ROOT / 'packaging/ccguard_macos.spec').read_text(encoding='utf-8')
WORKFLOW = (ROOT / '.github/workflows/macos-installer.yml').read_text(encoding='utf-8')


class Version(unittest.TestCase):
    def test_parse_version_and_release_tag_match(self):
        import version
        self.assertEqual(build.parse_version('v0.9.1'), '0.9.1')
        self.assertEqual(build.resolve_version('v' + version.__version__), version.__version__)
        with self.assertRaises(build.BuildError):
            build.resolve_version('v99.0.0')
        with self.assertRaises(build.BuildError):
            build.parse_version('0.9.1-rc1')


class BundleSpec(unittest.TestCase):
    def test_apple_silicon_bundle_and_no_bundled_noto_font(self):
        self.assertIn("target_arch='arm64'", SPEC)
        self.assertIn("name='CCGuard.app'", SPEC)
        self.assertIn("io.github.sumitarinku.ccguard", SPEC)
        self.assertIn("'.ps1'", SPEC)
        self.assertNotIn('NotoSansSC', SPEC)

    def test_every_macos_module_is_named(self):
        for name in ('macos_probes', 'tray_alerts', 'tray_mac', 'webview.platforms.cocoa',
                     'claude_app', 'claude_code_guide', 'firewall_control'):
            self.assertIn("'%s'" % name, SPEC)

    def test_self_test_checks_macos_items_without_windows_assets(self):
        with tempfile.TemporaryDirectory() as folder:
            report = Path(folder) / 'r.json'
            app.self_test(report, system='Darwin')
            data = json.loads(report.read_text(encoding='utf-8'))
        self.assertEqual(data['platform'], 'Darwin')
        self.assertIs(data['checks']['import macos_probes'], True)
        self.assertIs(data['checks']['import tray_mac'], True)
        self.assertIs(data['checks']['asset logo-ok.png'], True)
        self.assertIs(data['checks']['release notes match version'], True)
        self.assertIs(data['checks']['tls ca bundle'], True)
        self.assertNotIn('asset tray.ps1', data['checks'])
        self.assertNotIn('asset fonts/NotoSansSC-VF.ttf', data['checks'])


class WorkflowAndDeps(unittest.TestCase):
    def test_builds_on_macos_verifies_dmg_and_attaches_to_releases(self):
        self.assertIn('runs-on: macos-latest', WORKFLOW)
        self.assertIn('--dmg --verify-dmg', WORKFLOW)
        self.assertIn("github.event_name == 'release'", WORKFLOW)
        self.assertIn('gh release upload', WORKFLOW)
        self.assertIn('requirements-build-macos.txt', WORKFLOW)

    def test_macos_build_tools_are_pinned(self):
        lines = [line for line in (ROOT / 'requirements-build-macos.txt').read_text(encoding='utf-8').splitlines()
                 if line and not line.startswith('#')]
        self.assertTrue(lines)
        self.assertTrue(all('==' in line for line in lines), lines)

    def test_tests_workflow_includes_macos(self):
        tests_yml = (ROOT / '.github/workflows/tests.yml').read_text(encoding='utf-8')
        self.assertIn('macos-latest', tests_yml)


if __name__ == '__main__':
    unittest.main()
