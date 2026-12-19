'use strict';
// Pure logic checks for the WebView desktop panel; no browser and no DOM.
const assert = require('node:assert/strict');
const panel = require('../assets/monitor/panel.js');

assert.equal(panel.stateClass('fail'), 'fail');
assert.equal(panel.stateClass('weird'), 'unknown');
assert.equal(panel.stateClass(undefined), 'unknown');

assert.equal(panel.subtitleText({checked_at: 0}), '正在读取…');
assert.match(panel.subtitleText({checked_at: 1700000000}), /^上次采集 \d\d:\d\d:\d\d$/);

const blocks = panel.barBlocks([{s: 0, e: 50, state: 'ok'}, {s: 50, e: 60, state: 'fail'},
  {s: 80, e: 80, state: 'ok'}, {s: -50, e: 10, state: 'weird'}], 100, 100);
assert.deepEqual(blocks.map(b => [b.left, b.width, b.state]), [[0, 50, 'ok'], [50, 10, 'fail'], [0, 10, 'unknown']]);
assert.match(blocks[1].title, /失效$/);
assert.match(panel.barBlocks([{s: 0, e: 3600, state: 'ok'}], 604800, 604800)[0].title, /^\d+\/\d+ /);

assert.deepEqual(panel.codeParts('改配置里的 `a.b`。'), [
  {code: false, text: '改配置里的 '}, {code: true, text: 'a.b'}, {code: false, text: '。'}]);
assert.deepEqual(panel.codeParts('no code'), [{code: false, text: 'no code'}]);

const rows = [{text: 'a'}, {text: 'b'}];
assert.deepEqual(panel.mergeLog(rows, {rebuild: false, rows: [{text: 'c'}]}, 10).map(r => r.text), ['a', 'b', 'c']);
assert.deepEqual(panel.mergeLog(rows, {rebuild: true, rows: [{text: 'z'}]}, 10).map(r => r.text), ['z']);
assert.deepEqual(panel.mergeLog(rows, {rebuild: false, rows: [{text: 'c'}]}, 2).map(r => r.text), ['b', 'c']);
assert.equal(rows.length, 2, 'mergeLog must not mutate its input');

assert.deepEqual(panel.scoreView(null), {cls: 'unknown', value: '—', label: '未检测', ip: '', facts: null});
assert.equal(panel.scoreView({ok: false}).label, '检测失败');
const sv = panel.scoreView({ok: true, score: 88, label: '纯净', level: 'ok', ip: '203.0.*.*', ipv6: true,
  facts: {location: 'Japan', network: 'AS1 X', kind: '住宅', timezone: 'Asia/Tokyo', flags: ['VPN', 'Tor']}});
assert.equal(sv.value, '88');
assert.equal(sv.ip, '出口 203.0.*.*（IPv6）');
assert.equal(sv.facts.flags, 'VPN、Tor');
assert.equal(panel.scoreView({ok: true, score: 1, label: 'x', level: 'weird', ip: '', facts: {flags: []}}).facts.flags, '无');
// Time zones: fixed instant in January (no daylight saving in either zone).
const jan = new Date(Date.UTC(2026, 0, 15, 3, 0));
assert.equal(panel.zoneOffset('Asia/Tokyo', jan), 540);
assert.equal(panel.zoneOffset('Asia/Kolkata', jan), 330);
assert.equal(panel.zoneOffset('Not/AZone', jan), null);
assert.deepEqual(panel.tzView('Asia/Tokyo', 'Asia/Tokyo', jan),
  {exit: 'Asia/Tokyo（UTC+9）', local: 'Asia/Tokyo（UTC+9），与出口一致'});
assert.deepEqual(panel.tzView('Asia/Tokyo', 'Asia/Shanghai', jan),
  {exit: 'Asia/Tokyo（UTC+9）', local: 'Asia/Shanghai（UTC+8），与出口不一致，网页能读到本机时区'});
assert.equal(panel.tzView('America/St_Johns', 'Asia/Kolkata', jan).exit, 'America/St_Johns（UTC-3:30）');
assert.deepEqual(panel.tzView('未知', 'Asia/Tokyo', jan), {exit: '未知', local: 'Asia/Tokyo（UTC+9）'});
const detailed = panel.scoreView({ok: true, score: 99, label: '极度纯净', level: 'ok', ip: '203.0.*.*',
  facts: {timezone: 'Asia/Tokyo', flags: [], flags_detail: 'VPN、代理、Tor、滥用记录、爬虫 均未标记'}}, 'Asia/Shanghai', jan);
assert.equal(detailed.facts.flags, 'VPN、代理、Tor、滥用记录、爬虫 均未标记');
assert.equal(detailed.facts.local_tz, 'Asia/Shanghai（UTC+8），与出口不一致，网页能读到本机时区');

assert.equal(panel.updateView(null).download, null);
assert.match(panel.updateView({ok: false, error: 'offline'}).text, /检查失败：offline/);
assert.deepEqual(panel.updateView({ok: true, update: false}), {text: '已是最新版本', download: null});
const uv = panel.updateView({ok: true, update: true, releases: [{version: '0.7.0', date: '2026-12-01',
  installer_url: 'https://github.com/SumitaRinku/CCGuard/releases/download/v0.7.0/CCGuard-Setup-0.7.0.exe',
  page_url: 'https://github.com/SumitaRinku/CCGuard/releases/tag/v0.7.0'}]});
assert.equal(uv.text, '有新版本 0.7.0（2026-12-01 发布）');
assert.match(uv.download, /CCGuard-Setup-0\.7\.0\.exe$/);
assert.match(panel.updateView({ok: true, update: true, releases: [{version: '0.7.0', date: '', installer_url: null,
  page_url: 'https://github.com/SumitaRinku/CCGuard/releases/tag/v0.7.0'}]}).download, /tag\/v0\.7\.0$/);

assert.deepEqual(panel.claudeView(null), {cls: 'off', text: '未运行', pill: null, detail: '', canClose: false});
const bg = panel.claudeView({running: true, background: true, processes: 12, code_sessions: 2});
assert.equal(bg.cls, 'background');
assert.equal(bg.pill, 'Claude 后台运行');
assert.equal(bg.detail, '12 个进程，2 个 Claude Code 会话');
assert.equal(bg.canClose, true);
assert.equal(panel.claudeView({running: true, background: false, processes: 3, code_sessions: 0}).detail, '3 个进程');
const svc = panel.claudeView({running: true, background: true, processes: 0, code_sessions: 0, services: 1});
assert.equal(svc.detail, '后台服务运行中');
assert.equal(svc.canClose, true);
assert.equal(panel.checkClass('warn'), 'degraded');
assert.equal(panel.checkClass('manual'), 'manual');
assert.equal(panel.checkClass('weird'), 'unknown');

assert.equal(panel.pageTitle('status'), '本机防护');
assert.equal(panel.pageTitle('claude'), '防漏与检查清单');
assert.equal(panel.pageTitle('about'), '关于');
assert.equal(panel.pageTitle('unknown'), '本机防护');

const sumNeed = panel.checklistSummary([
  { id: 'exit_ip', status: 'unknown' },
  { id: 'tls_fingerprint', status: 'warn' },
  { id: 'dns_proxy', status: 'ok' },
  { id: 'device_env', status: 'manual' },
]);
assert.equal(sumNeed.text, '1 项正常、1 项需调整、1 项未知、1 项自查');
assert.equal(sumNeed.needScore, true);
assert.equal(sumNeed.hasWarn, true);

const sumOk = panel.checklistSummary([{ id: 'exit_ip', status: 'ok' }, { id: 'dns_proxy', status: 'ok' }]);
assert.equal(sumOk.text, '2 项正常');
assert.equal(sumOk.needScore, false);
assert.equal(sumOk.hasWarn, false);

assert.equal(panel.leakRiskView('ok', { running: true, background: true }).show, false);
assert.equal(panel.leakRiskView('fail', { running: false, background: false }).show, false);
assert.equal(panel.leakRiskView('fail', { running: true, background: true }).text,
  '防护已失效，Claude 仍在后台运行，存在直连漏出风险');
assert.equal(panel.leakRiskView('fail', { running: true, background: false }).text,
  '防护已失效，Claude 正在运行，存在直连漏出风险');

assert.deepEqual(panel.firewallActionView([]), { action: null, text: '', primary: false });
assert.deepEqual(
  panel.firewallActionView([{ id: 'firewall_block', state: 'ok', code: 'DEFAULT_OUTBOUND_BLOCKED' }]),
  { action: 'allow', text: '暂时放行出站', primary: false });
assert.deepEqual(
  panel.firewallActionView([{ id: 'firewall_block', state: 'ok', code: 'DEFAULT_OUTBOUND_NOT_REQUIRED' }]),
  { action: null, text: '', primary: false });
assert.deepEqual(
  panel.firewallActionView([{ id: 'firewall_block', state: 'fail', code: 'DEFAULT_OUTBOUND_ALLOW' }]),
  { action: 'block', text: '恢复出站阻止', primary: true });
assert.deepEqual(
  panel.firewallActionView([{ id: 'firewall_block', state: 'unknown', code: 'FIREWALL_QUERY_UNAVAILABLE' }]),
  { action: null, text: '', primary: false });

const readyPrompt = panel.firewallBlockPrompt({ ok: true, ready: true, claude_bypass_rule: false });
assert.equal(readyPrompt.danger, false);
assert.equal(readyPrompt.okText, '恢复阻止');
assert.deepEqual(readyPrompt.items, []);
assert.equal(readyPrompt.commands, '');

const bypassPrompt = panel.firewallBlockPrompt({ ok: true, ready: true, claude_bypass_rule: true });
assert.equal(bypassPrompt.danger, false);
assert.equal(bypassPrompt.items.length, 1);
assert.match(bypassPrompt.items[0], /Claude/);

const missingRulePrompt = panel.firewallBlockPrompt({
  ok: true, ready: false, core_rule_ok: false, tun_rule_ok: false, claude_bypass_rule: true,
  issues: [{ code: 'CORE_OUTBOUND_RULE_MISSING', text: '缺少核心规则' }],
  commands: ['cmd1', 'cmd2'],
});
assert.equal(missingRulePrompt.danger, true);
assert.match(missingRulePrompt.title, /缺少放行规则/);
assert.equal(missingRulePrompt.okText, '仍要恢复阻止');
assert.equal(missingRulePrompt.items.length, 2);
assert.equal(missingRulePrompt.commands, 'cmd1\n\ncmd2');

const downPrompt = panel.firewallBlockPrompt({
  ok: true, ready: false, core_rule_ok: true, tun_rule_ok: true, claude_bypass_rule: false,
  issues: [{ code: 'PROXY_CORE_NOT_RUNNING', text: '核心未运行' }],
  commands: [],
});
assert.equal(downPrompt.danger, true);
assert.match(downPrompt.title, /代理或 TUN 未就绪/);
assert.equal(downPrompt.commands, '');

const errPrompt = panel.firewallBlockPrompt({ ok: false, error: '读取失败' });
assert.equal(errPrompt.danger, true);
assert.deepEqual(errPrompt.items, ['读取失败']);
assert.equal(errPrompt.okText, '仍要恢复阻止');

assert.equal(panel.logLine({time: '12:00:00', kind: '状态', text: 'x'}), '12:00:00  [状态]  x');
assert.deepEqual(Array.from(panel.base64ToBytes(Buffer.from([0, 1, 254, 255]).toString('base64'))), [0, 1, 254, 255]);
assert.equal(panel.LOG_LIMIT, 300);

assert.equal(panel.duration(0), '0 秒');
assert.equal(panel.duration(0.2), '不足 1 秒');
assert.equal(panel.duration(75), '1 分 15 秒');
assert.equal(panel.duration(90000), '25 小时');
assert.equal(panel.exitChange({ok: false}), '—');
assert.match(panel.exitChange({ok: true, comparison: {changed: null}}), /首次检测/);
for (const changed of [true, false]) {
  assert.match(panel.exitChange({ok: true, comparison: {changed, previous_at: 100}}),
    changed ? /地址已变化/ : /地址相同/);
}

console.log('monitor-panel: ok');
