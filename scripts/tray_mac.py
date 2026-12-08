"""macOS menu bar helper process (NSStatusBar, accessory activation policy — no extra Dock icon).

Polls state.json written by the monitoring process, updates the menu bar shield icon, and sends
system notifications on state transitions, 30 s unreadable blind spots, stale updates, or
unexpected exit of the monitoring owner process.
"""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import time

import tray_alerts

APP_NAME = 'CCGuard'


def owner_alive(pid):
    """True when `pid` is <= 0 (not tracked) or still exists on this host."""
    if not pid or pid <= 0:
        return True
    try:
        os.kill(int(pid), 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


def _as_escape(text):
    return str(text or '').replace('\\', '\\\\').replace('"', '\\"').replace('\n', ' ')


def applescript_notice(title, body):
    """osascript argv to display a macOS banner notification safely."""
    script = 'display notification "%s" with title "%s"' % (_as_escape(body), _as_escape(title))
    return ['osascript', '-e', script]


def read_state(state_path):
    path = Path(state_path)
    for _ in range(3):
        try:
            raw = path.read_text(encoding='utf-8')
            if raw:
                return json.loads(raw)
        except (OSError, ValueError):
            time.sleep(0.12)
    return None


def state_icon_path(icon_dir, state):
    folder = Path(icon_dir)
    candidate = folder / ('logo-%s.png' % state)
    if candidate.is_file():
        return candidate
    return folder / 'logo-unknown.png'


def send_notice(title, body, kind='info', notice_log='', run=subprocess.run):
    if notice_log:
        line = '%d|%s|%s|%s\n' % (int(time.time() * 1000), kind, title, body)
        with Path(notice_log).open('a', encoding='utf-8') as handle:
            handle.write(line)
        return True
    if _try_un_notification(title, body):
        return True
    try:
        run(applescript_notice(title, body), stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
        return True
    except (OSError, subprocess.TimeoutExpired):
        return False


def _try_un_notification(title, body):
    """Use UNUserNotificationCenter when running inside a proper .app bundle."""
    try:
        import Foundation
        if not Foundation.NSBundle.mainBundle().bundleIdentifier():
            return False
        import UserNotifications
        center = UserNotifications.UNUserNotificationCenter.currentNotificationCenter()
        content = UserNotifications.UNMutableNotificationContent.alloc().init()
        content.setTitle_(str(title))
        content.setBody_(str(body))
        req = UserNotifications.UNNotificationRequest.requestWithIdentifier_content_trigger_(
            'ccguard-%d' % int(time.time() * 1000), content, None)
        center.addNotificationRequest_withCompletionHandler_(req, None)
        return True
    except Exception:
        return False


def run_menubar(args):
    import AppKit
    import Foundation
    import objc

    app = AppKit.NSApplication.sharedApplication()
    app.setActivationPolicy_(AppKit.NSApplicationActivationPolicyAccessory)

    status_item = AppKit.NSStatusBar.systemStatusBar().statusItemWithLength_(AppKit.NSVariableStatusItemLength)
    button = status_item.button()

    # Pre-request notification permission inside a bundled .app (no-op in CLI runs).
    try:
        if Foundation.NSBundle.mainBundle().bundleIdentifier():
            import UserNotifications
            UserNotifications.UNUserNotificationCenter.currentNotificationCenter().requestAuthorizationWithOptions_completionHandler_(
                UserNotifications.UNAuthorizationOptionAlert | UserNotifications.UNAuthorizationOptionSound, None)
    except Exception:
        pass

    runtime = {
        'current_state': '',
        'paused': False,
        'stale_notified': False,
        'owner_gone_at': None,
        'memory': tray_alerts.AlertMemory(),
        'images': {},
    }

    def set_state(state):
        if runtime['current_state'] == state:
            return
        icon_path = state_icon_path(args.icon_dir, state)
        if icon_path.is_file():
            img = runtime['images'].get(state)
            if img is None:
                img = AppKit.NSImage.alloc().initWithContentsOfFile_(str(icon_path))
                if img is not None:
                    img.setSize_(Foundation.NSMakeSize(18.0, 18.0))
                    runtime['images'][state] = img
            if img is not None and button is not None:
                button.setImage_(img)
        label = tray_alerts.DEFAULT_STATE_TEXT.get(state, '未知')
        if button is not None:
            button.setToolTip_('%s · %s' % (APP_NAME, label))
        runtime['current_state'] = state

    menu = AppKit.NSMenu.alloc().init()

    class Delegate(Foundation.NSObject):
        @objc.IBAction
        def openPanel_(self, _sender):
            if args.url:
                subprocess.Popen(['open', args.url])
            elif args.show_file:
                Path(args.show_file).touch()

        @objc.IBAction
        def togglePause_(self, sender):
            runtime['paused'] = not runtime['paused']
            sender.setState_(AppKit.NSControlStateValueOn if runtime['paused'] else AppKit.NSControlStateValueOff)

        @objc.IBAction
        def quitApp_(self, _sender):
            alert = AppKit.NSAlert.alloc().init()
            alert.setMessageText_('退出 %s？' % APP_NAME)
            alert.setInformativeText_('退出后监测和提醒都会停止。')
            alert.addButtonWithTitle_('退出')
            alert.addButtonWithTitle_('取消')
            if alert.runModal() == AppKit.NSAlertFirstButtonReturn:
                if args.quit_file:
                    try:
                        Path(args.quit_file).touch()
                    except OSError:
                        pass
                app.terminate_(None)

        def onTick_(self, _timer):
            if args.owner_pid > 0 and not owner_alive(args.owner_pid):
                if runtime['owner_gone_at'] is None:
                    runtime['owner_gone_at'] = time.monotonic()
                    set_state('unknown')
                    if not runtime['paused']:
                        send_notice('CCGuard 已停止',
                                    '监测进程意外退出，之后防护失效不会再提醒，请重新打开 CCGuard。',
                                    'error', args.notice_log)
                    return
                if time.monotonic() - runtime['owner_gone_at'] < 10.0:
                    return
                app.terminate_(None)
                return

            state = read_state(args.state_path)
            if not isinstance(state, dict):
                return
            interval = int(state.get('interval_seconds') or args.interval_seconds or 5)
            cooldown = int(state.get('cooldown_seconds') if state.get('cooldown_seconds') is not None
                           else args.cooldown_seconds)
            if tray_alerts.is_stale(state.get('checked_at'), time.time(), interval):
                set_state('unknown')
                if not runtime['stale_notified']:
                    if not runtime['paused']:
                        send_notice(APP_NAME, '监测已停止更新，请检查监测进程。', 'warning', args.notice_log)
                    runtime['stale_notified'] = True
                return
            runtime['stale_notified'] = False

            overall = str(state.get('overall') or 'unknown')
            set_state(overall)

            notify_states = state.get('notify_states') or ['fail', 'degraded']
            paused = runtime['paused'] or bool(state.get('paused'))
            now_ms = int(time.time() * 1000)
            for alert in tray_alerts.evaluate_alerts(runtime['memory'], state, now_ms, cooldown, notify_states):
                if not paused:
                    send_notice(alert['title'], alert['body'], alert['kind'], args.notice_log)

    delegate = Delegate.alloc().init()

    open_item = AppKit.NSMenuItem.alloc().initWithTitle_action_keyEquivalent_(
        '打开面板' if (args.url or args.show_file) else '打开面板（不可用）',
        'openPanel:' if (args.url or args.show_file) else None, '')
    open_item.setTarget_(delegate)
    open_item.setEnabled_(bool(args.url or args.show_file))
    menu.addItem_(open_item)

    pause_item = AppKit.NSMenuItem.alloc().initWithTitle_action_keyEquivalent_('暂停提醒', 'togglePause:', '')
    pause_item.setTarget_(delegate)
    menu.addItem_(pause_item)

    menu.addItem_(AppKit.NSMenuItem.separatorItem())

    quit_item = AppKit.NSMenuItem.alloc().initWithTitle_action_keyEquivalent_('退出', 'quitApp:', '')
    quit_item.setTarget_(delegate)
    menu.addItem_(quit_item)

    status_item.setMenu_(menu)
    set_state('unknown')

    Foundation.NSTimer.scheduledTimerWithTimeInterval_target_selector_userInfo_repeats_(
        2.0, delegate, 'onTick:', None, True)
    app.run()


def main(argv=None):
    parser = argparse.ArgumentParser(description='CCGuard macOS 菜单栏常驻助手')
    parser.add_argument('--state-path', required=True)
    parser.add_argument('--icon-dir', required=True)
    parser.add_argument('--url', default='')
    parser.add_argument('--show-file', default='')
    parser.add_argument('--quit-file', default='')
    parser.add_argument('--interval-seconds', type=int, default=5)
    parser.add_argument('--cooldown-seconds', type=int, default=120)
    parser.add_argument('--owner-pid', type=int, default=0)
    parser.add_argument('--notice-log', default='')
    args = parser.parse_args(argv)
    try:
        run_menubar(args)
    except ImportError:
        sys.stderr.write('缺少 PyObjC (AppKit)，无法启动菜单栏。\n')
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
