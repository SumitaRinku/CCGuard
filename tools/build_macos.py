#!/usr/bin/env python3
"""Build CCGuard.app (PyInstaller, arm64) and, optionally, the macOS DMG image.

  python tools/build_macos.py                                   CCGuard.app + self-test
  python tools/build_macos.py --dmg                             + dist/CCGuard-<version>-macOS-arm64.dmg
  python tools/build_macos.py --version v0.9.1 --dmg --verify-dmg
        (--version is the release tag; it must equal scripts/version.py, or the build stops)
        + mount DMG read-only, self-test the app inside, unmount

Outputs go to build/ and dist/ (both ignored by git). macOS Apple Silicon only.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shlex
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
BUILD = ROOT / 'build'
DIST = ROOT / 'dist'
SPEC = ROOT / 'packaging' / 'ccguard_macos.spec'
APP_BUNDLE = DIST / 'CCGuard.app'
LOGO_PNG = ROOT / 'assets' / 'monitor' / 'logo-ok.png'
ICNS_PATH = BUILD / 'CCGuard.icns'


class BuildError(Exception):
    pass


def parse_version(text):
    """'0.9.1' or 'v0.9.1' -> '0.9.1'; anything else is refused."""
    match = re.fullmatch(r'v?(\d+)\.(\d+)\.(\d+)', str(text or '').strip())
    if not match:
        raise BuildError('版本号必须是 X.Y.Z：%r' % text)
    return '.'.join(str(int(part)) for part in match.groups())


def source_version():
    """__version__ from scripts/version.py, read without importing."""
    text = (ROOT / 'scripts' / 'version.py').read_text(encoding='utf-8')
    match = re.search(r"^__version__ = '([^']+)'$", text, re.M)
    if not match:
        raise BuildError('version.py 里没有 __version__')
    return match.group(1)


def resolve_version(requested=None):
    version = parse_version(source_version())
    if requested is not None and parse_version(requested) != version:
        raise BuildError('发布标签 %s 与 version.py 的 %s 不一致，先改 version.py 和更新日志' % (requested, version))
    return version


def run(argv, **kwargs):
    print('$ ' + ' '.join(shlex.quote(str(item)) for item in argv), flush=True)
    return subprocess.run([str(item) for item in argv], check=True, **kwargs)


def build_icns(logo=LOGO_PNG, out_icns=ICNS_PATH):
    """Generate CCGuard.icns from logo-ok.png using built-in macOS `sips` and `iconutil`."""
    if not logo.is_file():
        raise BuildError('找不到图标源文件：' + str(logo))
    out_icns.parent.mkdir(parents=True, exist_ok=True)
    iconset = BUILD / 'CCGuard.iconset'
    if iconset.exists():
        shutil.rmtree(iconset)
    iconset.mkdir(parents=True)
    try:
        for size in (16, 32, 128, 256, 512):
            run(['sips', '-z', str(size), str(size), logo, '--out', iconset / ('icon_%dx%d.png' % (size, size))],
                stdout=subprocess.DEVNULL)
            retina = size * 2
            run(['sips', '-z', str(retina), str(retina), logo, '--out', iconset / ('icon_%dx%d@2x.png' % (size, size))],
                stdout=subprocess.DEVNULL)
        run(['iconutil', '-c', 'icns', iconset, '-o', out_icns])
    finally:
        shutil.rmtree(iconset, ignore_errors=True)
    if not out_icns.is_file():
        raise BuildError('iconutil 没有生成 ' + str(out_icns))
    return out_icns


def self_test(app_bundle, report):
    exe = Path(app_bundle) / 'Contents' / 'MacOS' / 'CCGuard'
    if not exe.is_file():
        raise BuildError('找不到可执行文件：' + str(exe))
    if report.exists():
        report.unlink()
    subprocess.run([str(exe), '--self-test', str(report)], timeout=180)
    if not report.is_file():
        raise BuildError('自检没有写出报告：' + str(exe))
    result = json.loads(report.read_text(encoding='utf-8'))
    failed = {key: value for key, value in result.get('checks', {}).items() if value is not True}
    if not result.get('ok') or not result.get('frozen') or failed:
        raise BuildError('自检未通过：%s' % (failed or result))
    print('self-test ok: %d checks' % len(result['checks']), flush=True)
    return result


def build_app():
    BUILD.mkdir(exist_ok=True)
    build_icns()
    run([sys.executable, '-m', 'PyInstaller', SPEC, '--noconfirm', '--clean',
         '--distpath', DIST, '--workpath', BUILD / 'pyinstaller'], cwd=ROOT)
    if not APP_BUNDLE.is_dir():
        raise BuildError('PyInstaller 没有生成 ' + str(APP_BUNDLE))
    run(['codesign', '--force', '--deep', '--sign', '-', APP_BUNDLE])
    self_test(APP_BUNDLE, BUILD / 'self-test-macos.json')
    return APP_BUNDLE


def dmg_filename(version):
    return 'CCGuard-%s-macOS-arm64.dmg' % version


def sums_filename(version):
    return 'SHA256SUMS-macos-arm64-%s.txt' % version


def build_dmg(version):
    dmg = DIST / dmg_filename(version)
    if dmg.exists():
        dmg.unlink()
    with tempfile.TemporaryDirectory(prefix='ccguard-dmg-') as stage:
        stage_dir = Path(stage)
        shutil.copytree(APP_BUNDLE, stage_dir / 'CCGuard.app', symlinks=True)
        os.symlink('/Applications', stage_dir / 'Applications')
        run(['hdiutil', 'create', '-volname', 'CCGuard', '-srcfolder', stage_dir,
             '-ov', '-format', 'UDZO', dmg])
    if not dmg.is_file():
        raise BuildError('hdiutil 没有生成 ' + str(dmg))
    return dmg


def verify_dmg(dmg):
    mount_point = Path(tempfile.mkdtemp(prefix='ccguard-mount-'))
    try:
        run(['hdiutil', 'attach', dmg, '-mountpoint', mount_point, '-nobrowse', '-readonly'])
        mounted_app = mount_point / 'CCGuard.app'
        if not mounted_app.is_dir():
            raise BuildError('DMG 内缺少 CCGuard.app')
        self_test(mounted_app, BUILD / 'dmg-self-test.json')
    finally:
        subprocess.run(['hdiutil', 'detach', str(mount_point), '-force'],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        shutil.rmtree(mount_point, ignore_errors=True)
    print('dmg verified: mount, self-test, detach', flush=True)


def write_sums(files, version):
    lines = ['%s  %s' % (hashlib.sha256(path.read_bytes()).hexdigest(), path.name) for path in files]
    sums = DIST / sums_filename(version)
    sums.write_text('\n'.join(lines) + '\n', encoding='utf-8')
    print(sums.read_text(encoding='utf-8'), flush=True)
    return sums


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--version', help='release tag (X.Y.Z or vX.Y.Z); must equal scripts/version.py')
    parser.add_argument('--dmg', action='store_true', help='also build the macOS DMG')
    parser.add_argument('--verify-dmg', action='store_true', help='mount DMG, self-test app inside, and detach')
    args = parser.parse_args(argv)
    try:
        if sys.platform != 'darwin':
            raise BuildError('只能在 macOS 上构建')
        if platform.machine() != 'arm64':
            raise BuildError('macOS 版当前仅支持 Apple Silicon (arm64)')
        version = resolve_version(args.version)
        build_app()
        if args.dmg:
            dmg = build_dmg(version)
            if args.verify_dmg:
                verify_dmg(dmg)
            write_sums([dmg], version)
    except (BuildError, subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError, ValueError) as error:
        sys.stderr.write('构建失败：%s\n' % error)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
