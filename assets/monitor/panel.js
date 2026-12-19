'use strict';
// Desktop panel (pywebview). All data comes from window.pywebview.api; no network requests.

const LOG_LIMIT = 300;
const STATES = ['ok', 'degraded', 'fail', 'unknown'];
const STATE_TEXT = { ok: '正常', degraded: '降级', fail: '失效', unknown: '未知' };
const PAGES = ['status', 'exit', 'claude', 'history', 'log', 'settings', 'about'];
const PAGE_TITLES = {
  status: '本机防护',
  exit: '出口评分',
  claude: '防漏与检查清单',
  history: '状态历史',
  log: '运行日志',
  settings: '设置',
  about: '关于',
};
const CHECK_TEXT = { ok: '正常', warn: '需调整', unknown: '未知', manual: '自查' };
// The status page sets the height; other pages (Claude, history, log) need more room, so the
// window never starts smaller than this. Both are capped to the screen by the bridge.
const DESIGN_WIDTH = 1000;
const MIN_HEIGHT = 760;

function pageTitle(page) {
  return PAGE_TITLES[page] || '本机防护';
}

function stateClass(value) {
  return STATES.includes(value) ? value : 'unknown';
}

function pad(value) {
  return String(value).padStart(2, '0');
}

function clock(epoch, withDate) {
  const d = new Date(epoch * 1000);
  const time = pad(d.getHours()) + ':' + pad(d.getMinutes());
  return withDate ? (d.getMonth() + 1) + '/' + d.getDate() + ' ' + time : time;
}

function subtitleText(snap) {
  if (!snap.checked_at) return '正在读取…';
  const d = new Date(snap.checked_at * 1000);
  return '上次采集 ' + pad(d.getHours()) + ':' + pad(d.getMinutes()) + ':' + pad(d.getSeconds());
}

// Segments [{s, e, state}] -> positioned blocks in percent of the window ending at `now`.
function barBlocks(segments, now, window) {
  const begin = now - window;
  const multiDay = window > 86400;
  return (segments || []).map(seg => {
    const s = Math.max(seg.s, begin);
    const e = Math.min(seg.e, now);
    return {
      left: (s - begin) / window * 100,
      width: Math.max(0, e - s) / window * 100,
      state: stateClass(seg.state),
      title: clock(s, multiDay) + '–' + clock(e, multiDay) + ' ' + (STATE_TEXT[seg.state] || seg.state)
    };
  }).filter(block => block.width > 0);
}

// Text with `code` spans -> [{code: bool, text}].
function codeParts(text) {
  return String(text).split('`').map((part, index) => ({ code: index % 2 === 1, text: part })).filter(p => p.text);
}

// Exit score result -> what the exit page shows.
// Minutes east of UTC for an IANA zone at `now`; null when the zone is unknown to Intl.
function zoneOffset(zone, now) {
  try {
    const parts = new Intl.DateTimeFormat('en-US', { timeZone: zone, hourCycle: 'h23', year: 'numeric',
      month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit' }).formatToParts(now);
    const get = type => Number(parts.find(part => part.type === type).value);
    const wall = Date.UTC(get('year'), get('month') - 1, get('day'), get('hour'), get('minute'));
    return Math.round((wall - Math.floor(now.getTime() / 60000) * 60000) / 60000);
  } catch (_) {
    return null;
  }
}

function utcText(minutes) {
  const sign = minutes < 0 ? '-' : '+';
  const abs = Math.abs(minutes);
  return 'UTC' + sign + Math.floor(abs / 60) + (abs % 60 ? ':' + String(abs % 60).padStart(2, '0') : '');
}

// Exit IP time zone vs this PC's: websites read the browser's zone, so a mismatch stands out.
function tzView(ipZone, localZone, now) {
  const ip = ipZone && ipZone !== '未知' ? zoneOffset(ipZone, now) : null;
  const local = localZone ? zoneOffset(localZone, now) : null;
  const exit = ip === null ? (ipZone || '未知') : ipZone + '（' + utcText(ip) + '）';
  if (local === null) return { exit, local: '未知' };
  const mine = localZone + '（' + utcText(local) + '）';
  if (ip === null) return { exit, local: mine };
  return { exit, local: ip === local ? mine + '，与出口一致' : mine + '，与出口不一致，网页能读到本机时区' };
}

function scoreView(result, localZone, now) {
  if (!result) return { cls: 'unknown', value: '—', label: '未检测', ip: '', facts: null };
  if (!result.ok) return { cls: 'unknown', value: '—', label: '检测失败', ip: '', facts: null };
  if (localZone === undefined) {
    try { localZone = Intl.DateTimeFormat().resolvedOptions().timeZone; } catch (_) { localZone = ''; }
  }
  const zones = tzView(result.facts.timezone, localZone, now || new Date());
  const facts = Object.assign({}, result.facts, {
    flags: result.facts.flags_detail || (result.facts.flags || []).join('、') || '无',
    timezone: zones.exit, local_tz: zones.local,
  });
  return { cls: stateClass(result.level), value: String(result.score), label: result.label,
           ip: '出口 ' + result.ip + (result.ipv6 ? '（IPv6）' : ''), facts };
}

// Update check result -> status line and whether a download button is offered.
function updateView(result) {
  if (!result) return { text: '点“检查更新”向 GitHub 查询是否有新版本', download: null };
  if (!result.ok) return { text: '检查失败：' + result.error, download: null };
  if (!result.update) return { text: '已是最新版本', download: null };
  const top = result.releases[0];
  return { text: '有新版本 ' + top.version + (top.date ? '（' + top.date + ' 发布）' : ''),
           download: top.installer_url || top.page_url };
}

// Claude desktop status -> header pill, page state line and whether "close" is offered.
function claudeView(status) {
  if (!status || !status.running) return { cls: 'off', text: '未运行', pill: null, detail: '', canClose: false };
  const parts = [];
  if (status.processes) parts.push(status.processes + ' 个进程');
  if (status.code_sessions) parts.push(status.code_sessions + ' 个 Claude Code 会话');
  if (status.services) parts.push('后台服务运行中');
  const detail = parts.join('，');
  if (status.background) {
    return { cls: 'background', text: '窗口已关闭，仍在后台运行', pill: 'Claude 后台运行', detail, canClose: true };
  }
  return { cls: 'running', text: '运行中', pill: 'Claude 运行中', detail, canClose: true };
}

function checkClass(status) {
  return { ok: 'ok', warn: 'degraded', unknown: 'unknown', manual: 'manual' }[status] || 'unknown';
}

function checklistSummary(items) {
  const counts = { ok: 0, warn: 0, unknown: 0, manual: 0 };
  let needScore = false;
  for (const entry of items || []) {
    if (Object.prototype.hasOwnProperty.call(counts, entry.status)) counts[entry.status] += 1;
    else counts.unknown += 1;
    if (entry.id === 'exit_ip' && entry.status === 'unknown') needScore = true;
  }
  const parts = [];
  if (counts.ok) parts.push(counts.ok + ' 项正常');
  if (counts.warn) parts.push(counts.warn + ' 项需调整');
  if (counts.unknown) parts.push(counts.unknown + ' 项未知');
  if (counts.manual) parts.push(counts.manual + ' 项自查');
  return { counts, text: parts.join('、'), needScore, hasWarn: counts.warn > 0 };
}

function leakRiskView(overall, claude) {
  if (overall !== 'fail' || !claude || !claude.running) return { show: false, text: '' };
  return {
    show: true,
    text: claude.background
      ? '防护已失效，Claude 仍在后台运行，存在直连漏出风险'
      : '防护已失效，Claude 正在运行，存在直连漏出风险',
  };
}

function firewallActionView(rows) {
  const fw = (rows || []).find(row => row.id === 'firewall_block');
  if (!fw) return { action: null, text: '', primary: false };
  if (fw.code === 'DEFAULT_OUTBOUND_BLOCKED' || (fw.state === 'ok' && fw.code !== 'DEFAULT_OUTBOUND_NOT_REQUIRED')) {
    return { action: 'allow', text: '暂时放行出站', primary: false };
  }
  if (fw.code === 'DEFAULT_OUTBOUND_ALLOW') {
    return { action: 'block', text: '恢复出站阻止', primary: true };
  }
  return { action: null, text: '', primary: false };
}

function firewallBlockPrompt(readiness) {
  const isMac = Boolean(readiness && readiness.platform === 'macos');
  const bypassTip = '提示：检测到不限网卡的 Claude 出站放行规则，建议在 Windows 防火墙出站规则中禁用，避免断开代理后 Claude 直连。';
  if (!readiness || !readiness.ok) {
    return {
      title: '无法确认放行规则，仍要恢复出站阻止？',
      text: '未能读取本机出站放行规则。若未为代理核心与 TUN 网卡配置出站放行规则，恢复默认阻止后本机将断网。',
      okText: '仍要恢复阻止',
      items: readiness && readiness.error ? [readiness.error] : [],
      commands: '',
      danger: true,
    };
  }
  if (readiness.ready) {
    return {
      title: isMac ? '启用 macOS PF 出站阻止？' : '恢复防火墙默认出站阻止？',
      text: isMac
        ? '已确认代理核心、TUN 网卡与 ccguard PF 锚点规则就绪。将弹出管理员授权启用 PF 出站阻止。'
        : '已确认代理核心、TUN 网卡及配套出站放行规则就绪。将弹出管理员授权把默认出站改回阻止。',
      okText: '恢复阻止',
      items: readiness.claude_bypass_rule ? [bypassTip] : [],
      commands: '',
      danger: false,
    };
  }
  const missingRules = !readiness.core_rule_ok || !readiness.tun_rule_ok;
  const items = (readiness.issues || []).map(item => item.text);
  if (readiness.claude_bypass_rule) items.push(bypassTip);
  return {
    title: missingRules ? '缺少放行规则，恢复阻止后将断网' : '代理或 TUN 未就绪，恢复阻止后将断网',
    text: missingRules
      ? (isMac
        ? 'macOS PF 锚点 ccguard 采用白名单放行机制，当前缺少以下条件，直接开启阻止即使开着代理也会断网：'
        : 'Windows 防火墙默认阻止出站采用白名单机制，当前缺少以下条件，直接恢复阻止即使开着代理也会断网：')
      : '当前缺少以下条件，直接恢复默认出站阻止将导致本机断网：',
    okText: '仍要恢复阻止',
    items,
    commands: (readiness.commands || []).join('\n\n'),
    danger: true,
  };
}

function mergeLog(rows, delta, limit) {
  const merged = delta.rebuild ? delta.rows.slice() : rows.concat(delta.rows);
  return merged.length > limit ? merged.slice(merged.length - limit) : merged;
}

function logLine(row) {
  return row.time + '  [' + row.kind + ']  ' + row.text;
}

function base64ToBytes(text) {
  const raw = atob(text);
  const bytes = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i += 1) bytes[i] = raw.charCodeAt(i);
  return bytes;
}

function duration(seconds) {
  const n = Math.floor(seconds);
  if (seconds > 0 && n === 0) return '不足 1 秒';
  if (n < 60) return n + ' 秒';
  const hours = Math.floor(n / 3600);
  const minutes = Math.floor(n / 60) % 60;
  if (hours) return hours + ' 小时' + (minutes ? ' ' + minutes + ' 分' : '');
  return minutes + ' 分' + (n % 60 ? ' ' + n % 60 + ' 秒' : '');
}

function exitChange(result) {
  if (!result || !result.ok || !result.comparison) return '—';
  const { changed, previous_at } = result.comparison;
  if (changed == null) return '首次检测，再测可对比';
  return (changed ? '地址已变化' : '地址相同') + '（对比 ' + clock(previous_at, true) + '）';
}

function bind() {
  const $ = id => document.getElementById(id);
  const api = () => window.pywebview.api;
  const cards = {};
  let logRows = [];
  let logTotal = 0;
  let active = 'status';
  let toastTimer = 0;
  let lastOverall = '';
  let lastSnapOverall = 'unknown';
  let lastClaudeState = null;
  let fwBusy = false;
  let fwAction = null;
  let historyWindow = 86400;
  let historyTimer = 0;
  let openCheck = null;
  let openKey = '';
  let fitted = false;
  let warnExpanded = false;
  let hostPlatform = '';

  Promise.resolve(api().about()).then(about => {
    $('brand-version').textContent = 'v' + about.version;
    hostPlatform = about.platform || '';
    if (hostPlatform === 'macos') {
      $('startup-settings').textContent = '打开系统登录项设置';
      const cmdHead = document.querySelector('#confirm-cmd-box .confirm-cmd-head span');
      if (cmdHead) cmdHead.textContent = '管理员终端 PF 放行命令';
    }
  }, () => {});

  function toast(text) {
    const node = $('toast');
    node.textContent = text;
    node.hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { node.hidden = true; }, 3500);
  }

  function copyToClipboard(text, message) {
    const area = document.createElement('textarea');
    area.value = text;
    document.body.append(area);
    area.select();
    const done = document.execCommand('copy');
    area.remove();
    toast(done ? message : '复制失败');
  }

  function select(page) {
    if (!PAGES.includes(page)) return;
    active = page;
    $('page-title').textContent = pageTitle(page);
    for (const button of document.querySelectorAll('.nav')) button.classList.toggle('active', button.dataset.page === page);
    for (const section of document.querySelectorAll('.page')) section.classList.toggle('active', section.id === 'page-' + page);
    if (page !== 'status') closeDrawer();
    clearInterval(historyTimer);
    if (page === 'history') {
      loadHistory();
      historyTimer = setInterval(loadHistory, 30000);
    }
    if (page === 'settings') loadSettings();
    if (page === 'exit') api().ip_result().then(renderScore);
    if (page === 'about') loadAbout();
    if (page === 'claude') loadClaude();
    if (page === 'log') scrollLog();
  }

  function fillBar(node, segments, now, window) {
    node.textContent = '';
    for (const block of barBlocks(segments, now, window)) {
      const piece = document.createElement('i');
      piece.className = block.state;
      piece.style.left = block.left + '%';
      piece.style.width = block.width + '%';
      piece.title = block.title;
      node.append(piece);
    }
  }

  function fillCode(node, text) {
    for (const part of codeParts(text)) {
      if (part.code) {
        const code = document.createElement('code');
        code.textContent = part.text;
        node.append(code);
      } else {
        node.append(part.text);
      }
    }
  }

  function card(row) {
    let node = cards[row.id];
    if (!node) {
      node = document.createElement('button');
      node.type = 'button';
      node.innerHTML = '<h3></h3><span class="chip"></span>';
      node.querySelector('h3').textContent = row.label;
      node.onclick = () => (openCheck === row.id ? closeDrawer() : openDrawer(row.id));
      $('cards').append(node);
      cards[row.id] = node;
    }
    const cls = stateClass(row.state);
    node.className = 'card ' + cls + (openCheck === row.id ? ' selected' : '');
    const chip = node.querySelector('.chip');
    chip.className = 'chip ' + cls;
    chip.textContent = row.state_text;
  }

  async function openDrawer(checkId) {
    const detail = await api().detail(checkId);
    if (!detail) return;
    openCheck = checkId;
    openKey = detail.state + detail.code;
    $('drawer-title').textContent = detail.label;
    $('drawer-chip').className = 'chip ' + stateClass(detail.state);
    $('drawer-chip').textContent = detail.state_text;
    $('drawer-checks').textContent = detail.checks;
    const steps = $('drawer-steps');
    steps.textContent = '';
    for (const step of detail.steps) {
      const item = document.createElement('li');
      fillCode(item, step);
      steps.append(item);
    }
    steps.hidden = !detail.steps.length;
    fillBar($('drawer-bar'), detail.segments, detail.now, detail.window);
    $('drawer-source').textContent = detail.source ? '数据来源：' + detail.source : '';
    const evidence = $('drawer-evidence');
    evidence.textContent = '';
    for (const line of detail.evidence || []) {
      const item = document.createElement('li');
      item.textContent = line;
      evidence.append(item);
    }
    $('drawer-changed').textContent = detail.changed_at ? '最近变化 ' + clock(detail.changed_at, true) : '';
    $('drawer-code').textContent = detail.code;
    $('drawer').hidden = false;
    for (const [id, node] of Object.entries(cards)) node.classList.toggle('selected', id === checkId);
  }

  function closeDrawer() {
    openCheck = null;
    $('drawer').hidden = true;
    for (const node of Object.values(cards)) node.classList.remove('selected');
  }

  function renderScore(result) {
    const view = scoreView(result);
    $('score-card').className = 'panel score-card ' + view.cls;
    $('score-value').textContent = view.value;
    $('score-label').className = 'chip ' + view.cls;
    $('score-label').textContent = view.label;
    $('score-ip').textContent = view.ip;
    $('score-change').textContent = exitChange(result);
    $('score-change').classList.toggle('changed', !!result?.comparison?.changed);
    $('score-time').textContent = result ? '检测于 ' + clock(result.checked_at, true) : '';
    for (const node of document.querySelectorAll('[data-fact]')) {
      node.textContent = view.facts ? (view.facts[node.dataset.fact] || '—') : '—';
    }
    if (!result) return;
    const log = $('score-log');
    log.textContent = '';
    for (const line of result.log) {
      const item = document.createElement('li');
      if (line.ok === true) item.className = 'good';
      if (line.ok === false) item.className = 'bad';
      const time = document.createElement('time');
      time.textContent = line.time;
      item.append(time, line.text);
      log.append(item);
    }
  }

  async function runScore() {
    const button = $('score-run');
    button.disabled = true;
    button.textContent = '检测中…';
    $('score-card').classList.add('busy');
    try {
      const result = await api().check_ip();
      if (!result.busy) renderScore(result);
    } finally {
      button.disabled = false;
      button.textContent = '检测';
      $('score-card').classList.remove('busy');
    }
  }

  function noteList(lines) {
    const list = document.createElement('ul');
    for (const line of lines) {
      const item = document.createElement('li');
      item.textContent = line;
      list.append(item);
    }
    return list;
  }

  async function loadAbout() {
    const about = await api().about();
    $('about-version').textContent = about.version;
    $('about-author').textContent = about.author || 'SumitaRinku';
    $('about-license').textContent = about.license || 'GPL-3.0-only';
    loadUpdatePrefs();
    const box = $('changelog');
    box.textContent = '';
    for (const entry of about.notes) {
      const section = document.createElement('section');
      const title = document.createElement('h4');
      title.textContent = entry.version;
      const date = document.createElement('span');
      date.textContent = entry.date || '';
      title.append(date);
      section.append(title, noteList(entry.items));
      box.append(section);
    }
  }

  let downloadUrl = null;
  let canInstall = false;

  function renderUpdate(result) {
    const view = updateView(result);
    $('update-status').textContent = view.text;
    downloadUrl = view.download;
    $('update-download').hidden = !downloadUrl;
    $('update-download').textContent = canInstall ? '下载并安装' : '去下载';
    $('update-badge').hidden = !(result && result.update);
    const box = $('update-releases');
    box.textContent = '';
    box.hidden = !(result && result.update);
    for (const release of (result && result.releases) || []) {
      const card = document.createElement('div');
      card.className = 'panel release';
      const title = document.createElement('h4');
      title.textContent = release.name;
      const date = document.createElement('span');
      date.textContent = release.date;
      title.append(date);
      card.append(title, noteList(release.notes));
      box.append(card);
    }
  }

  async function runUpdate() {
    const button = $('update-run');
    button.disabled = true;
    button.textContent = '检查中…';
    try {
      const result = await api().check_update();
      if (!result.busy) renderUpdate(result);
    } finally {
      button.disabled = false;
      button.textContent = '检查更新';
    }
  }

  function confirmAction(title, text, ok, opts = {}) {
    const dialog = $('confirm-dialog');
    const items = Array.isArray(opts.items) ? opts.items.filter(Boolean) : [];
    const commands = typeof opts.commands === 'string' ? opts.commands : '';
    const danger = Boolean(opts.danger);
    $('confirm-title').textContent = title;
    $('confirm-text').textContent = text;
    const list = $('confirm-list');
    list.textContent = '';
    for (const entry of items) {
      const li = document.createElement('li');
      li.textContent = entry;
      list.append(li);
    }
    list.hidden = !items.length;
    $('confirm-cmd').textContent = commands;
    $('confirm-cmd-box').hidden = !commands;
    $('confirm-copy').onclick = () => copyToClipboard(commands, '已复制放行命令');
    dialog.classList.toggle('wide', Boolean(commands));
    $('confirm-cancel').className = danger ? 'btn primary' : 'btn';
    $('confirm-ok').className = danger ? 'btn danger' : 'btn primary';
    $('confirm-ok').textContent = ok;
    return new Promise(resolve => {
      for (const button of dialog.querySelectorAll('.dialog-actions button')) {
        button.onclick = () => { dialog.close(); resolve(button.value === 'ok'); };
      }
      dialog.oncancel = () => resolve(false);
      dialog.showModal();
      if (danger) $('confirm-cancel').focus();
    });
  }

  function renderClaudeStatus(status) {
    const view = claudeView(status);
    $('claude-state').className = 'claude-state ' + view.cls;
    $('claude-state').textContent = view.text;
    $('claude-detail').textContent = view.detail;
    $('claude-close').hidden = !view.canClose;
  }

  function renderAutostart(result) {
    const list = $('claude-autostart');
    list.textContent = '';
    const entries = (result && result.entries) || [];
    if (!entries.length) {
      const item = document.createElement('li');
      item.className = 'muted';
      item.textContent = result && result.ok === false ? result.message : '没有发现 Claude 的开机启动项';
      list.append(item);
      return;
    }
    for (const entry of entries) {
      const item = document.createElement('li');
      const name = document.createElement('span');
      name.textContent = entry.name;
      const state = document.createElement('span');
      state.className = 'chip ' + (entry.enabled ? 'degraded' : 'ok');
      state.textContent = entry.enabled ? '已开启' : '已关闭';
      item.append(name, state);
      if (entry.enabled && !entry.locked) {
        const off = document.createElement('button');
        off.className = 'btn';
        off.type = 'button';
        off.textContent = '关闭';
        off.onclick = async () => {
          const result = await act(api().disable_claude_autostart(entry.id));
          if (result.ok) renderAutostart({ ok: true, entries: result.entries });
        };
        item.append(off);
      } else if (entry.locked) {
        const note = document.createElement('span');
        note.className = 'muted';
        note.textContent = '由组织策略控制';
        item.append(note);
      }
      list.append(item);
    }
  }

  function renderChecklist(data) {
    const list = $('checklist');
    list.textContent = '';
    const summary = checklistSummary(data.items);
    $('checklist-summary').textContent = summary.text;
    $('checklist-score').hidden = !summary.needScore;
    const expand = $('checklist-expand');
    expand.hidden = !summary.hasWarn;
    warnExpanded = false;
    expand.textContent = '展开需调整项';
    for (const entry of data.items) {
      const item = document.createElement('li');
      item.dataset.warn = entry.status === 'warn' ? '1' : '0';
      const details = document.createElement('details');
      const summary = document.createElement('summary');
      const title = document.createElement('span');
      title.className = 'title';
      title.textContent = entry.title;
      const chip = document.createElement('span');
      chip.className = 'chip ' + checkClass(entry.status);
      chip.textContent = CHECK_TEXT[entry.status] || entry.status;
      const note = document.createElement('span');
      note.className = 'note';
      note.textContent = entry.note;
      summary.append(title, chip, note);
      const body = document.createElement('div');
      body.className = 'body';
      const why = document.createElement('p');
      why.className = 'why';
      why.textContent = entry.why;
      const how = document.createElement('p');
      how.className = 'how';
      how.textContent = entry.how;
      body.append(why, how);
      details.append(summary, body);
      item.append(details);
      list.append(item);
    }
  }

  async function loadClaude() {
    renderClaudeStatus(await api().claude_status());
    renderAutostart(await api().claude_autostart());
    renderChecklist(await api().claude_code_checklist());
  }

  function renderLeakAlert(overall, claude) {
    const view = leakRiskView(overall, claude);
    $('leak-alert').hidden = !view.show;
    $('leak-text').textContent = view.text;
  }

  async function closeClaude() {
    const body = hostPlatform === 'macos'
      ? '会结束 Claude 的所有窗口和后台进程，正在运行的 Claude Code 任务也会中断。'
      : '会结束 Claude 的所有窗口和后台进程，并停止它的后台服务，正在运行的 Claude Code 任务也会中断。';
    const ok = await confirmAction('关闭 Claude？', body, '关闭 Claude');
    if (!ok) return;
    const result = await act(api().close_claude());
    renderClaudeStatus(result.status);
    renderLeakAlert(lastSnapOverall, result.status);
  }

  async function loadUpdatePrefs() {
    const prefs = await api().update_prefs();
    $('auto-update').checked = prefs.auto_update_check;
    canInstall = prefs.can_install;
    if (prefs.result) renderUpdate(prefs.result);
  }

  let historyRequest = 0;
  async function loadHistory() {
    const request = ++historyRequest;
    const data = await api().timeline(historyWindow);
    if (request !== historyRequest || active !== 'history') return;
    const { summary } = data;
    for (const key of ['monitored', 'fail', 'degraded']) {
      $('duration-' + key).textContent = duration(summary[key]);
    }
    $('duration-gap').textContent = duration(data.window - summary.monitored);
    const incidents = $('incidents');
    incidents.textContent = summary.recent.length ? '' :
      (summary.monitored ? '监测期间未记录失效或降级' : '该时段暂无监测数据');
    const labels = new Map(data.rows.map(row => [row.id, row.label]));
    for (const item of summary.recent) {
      const button = document.createElement('button');
      button.type = 'button';
      button.className = 'incident';
      const chip = document.createElement('span');
      chip.className = 'chip ' + item.state;
      chip.textContent = STATE_TEXT[item.state];
      const label = document.createElement('strong');
      label.textContent = labels.get(item.id);
      const time = document.createElement('time');
      time.textContent = clock(item.s, true) + ' – ' + clock(item.e, true);
      const span = document.createElement('span');
      span.textContent = duration(item.e - item.s);
      button.append(chip, label, time, span, '›');
      button.title = '查看当前状态和处理指引';
      button.onclick = () => { select('status'); openDrawer(item.id); };
      incidents.append(button);
    }
    const box = $('history');
    box.textContent = '';
    for (const row of data.rows) {
      const line = document.createElement('div');
      line.className = 'history-row';
      const label = document.createElement('span');
      label.textContent = row.label;
      const bar = document.createElement('div');
      bar.className = 'bar';
      fillBar(bar, row.segments, data.now, data.window);
      line.append(label, bar);
      box.append(line);
    }
    const axis = document.createElement('div');
    axis.className = 'axis';
    axis.innerHTML = '<span></span><div><span></span><span>现在</span></div>';
    axis.querySelector(':scope > div > span').textContent = data.window > 86400 ? '7 天前' : data.window === 3600 ? '1 小时前' : '24 小时前';
    box.append(axis);
  }

  function renderLog(delta) {
    if (!delta.rebuild && !delta.rows.length) return;
    logRows = mergeLog(logRows, delta, LOG_LIMIT);
    const box = $('log');
    const stick = box.scrollHeight - box.scrollTop - box.clientHeight < 40;
    if (delta.rebuild) box.textContent = '';
    for (const row of delta.rows) {
      const line = document.createElement('div');
      line.className = 'log-row ' + (row.level || 'info');
      const time = document.createElement('time');
      time.textContent = row.time;
      const kind = document.createElement('span');
      kind.className = 'kind';
      kind.textContent = row.kind;
      const text = document.createElement('span');
      text.className = 'text';
      text.textContent = row.text;
      line.append(time, kind, text);
      box.append(line);
    }
    while (box.children.length > LOG_LIMIT) box.firstChild.remove();
    if (stick) scrollLog();
  }

  function scrollLog() {
    const box = $('log');
    box.scrollTop = box.scrollHeight;
  }

  function render(snap) {
    const cls = stateClass(snap.overall);
    lastSnapOverall = snap.overall;
    lastClaudeState = snap.claude || null;
    $('subtitle').textContent = subtitleText(snap);
    $('banner').className = 'banner ' + cls;
    $('headline').textContent = snap.headline;
    $('detail').textContent = snap.detail;
    $('detail').title = snap.detail;
    if (!fwBusy) {
      const fw = firewallActionView(snap.rows);
      fwAction = fw.action;
      const fwBtn = $('fw-toggle');
      fwBtn.hidden = !fw.action;
      if (fw.action) {
        fwBtn.textContent = fw.text;
        fwBtn.className = fw.primary ? 'btn primary' : 'btn';
      }
    }
    renderLeakAlert(snap.overall, snap.claude);
    const badge = $('badge');
    badge.hidden = !snap.problems;
    badge.textContent = snap.problems || '';
    badge.className = 'badge ' + stateClass(snap.worst);
    if (lastOverall !== cls) {
      $('logo').src = 'logo-' + cls + '.png';
      lastOverall = cls;
    }
    for (const row of snap.rows) {
      card(row);
      if (row.id === openCheck && row.state + row.code !== openKey) openDrawer(row.id);
    }
    const claude = claudeView(snap.claude);
    $('claude-pill').hidden = !claude.pill;
    $('claude-pill').textContent = claude.pill || '';
    $('claude-pill').className = 'claude-pill ' + claude.cls;
    $('claude-badge').hidden = !(snap.claude && snap.claude.background);
    if (snap.update_available) $('update-badge').hidden = false;
    renderLog(snap.log);
    logTotal = snap.log.total;
    if (snap.notice) toast(snap.notice);
    if (!fitted && snap.rows.length) {
      fitted = true;
      requestAnimationFrame(fitWindow);
    }
  }

  // Size the window to the status page's natural content, once, after the cards exist.
  async function fitWindow() {
    try { await document.fonts.ready; } catch (_) { /* 字体未就绪不影响尺寸计算 */ }
    const page = $('page-status');
    const style = getComputedStyle(page);
    const main = $('page-status').closest('main');
    const top = main.querySelector('.top');
    const mainHeight = top.offsetHeight + page.querySelector('.inner').offsetHeight +
      parseFloat(style.paddingTop) + parseFloat(style.paddingBottom);
    const side = document.querySelector('.sidebar');
    const sideHeight = Array.from(side.children).reduce((sum, child) => sum + child.offsetHeight, 0) + 120;
    // +2: sub-pixel rounding would otherwise leave a 1px scroll range.
    await api().fit(DESIGN_WIDTH, Math.max(MIN_HEIGHT, Math.ceil(Math.max(mainHeight, sideHeight)) + 2),
      window.innerWidth, window.innerHeight);
  }

  async function poll() {
    try {
      render(await api().snapshot(logTotal));
    } catch (error) {
      toast('读取状态失败：' + error);
    }
    setTimeout(poll, 1000);
  }

  async function loadSettings() {
    const s = await api().settings();
    const selectClient = $('client');
    if (Array.isArray(s.clients) && s.clients.length) {
      selectClient.textContent = '';
      for (const item of s.clients) {
        const option = document.createElement('option');
        option.value = item.id;
        option.textContent = item.label;
        selectClient.append(option);
      }
    }
    selectClient.value = s.client || 'custom';
    $('config-format').value = s.config_format || 'auto';
    $('runtime-config').value = s.runtime_config || '';
    $('interval').value = s.interval;
    $('cooldown').value = s.cooldown;
    for (const box of document.querySelectorAll('input[name=notify]')) box.checked = !!s.notify[box.value];
    $('paused').checked = s.paused;
  }

  function form() {
    const notify = {};
    for (const box of document.querySelectorAll('input[name=notify]')) notify[box.value] = box.checked;
    return {
      client: $('client').value,
      config_format: $('config-format').value,
      runtime_config: $('runtime-config').value,
      interval: $('interval').value,
      cooldown: $('cooldown').value,
      notify,
      paused: $('paused').checked,
    };
  }

  async function act(promise) {
    const result = await promise;
    if (result && result.message) toast(result.message);
    return result;
  }

  async function askClose() {
    const choices = await api().close_choices();
    const canHide = choices.includes('hide');
    const dialog = $('close-dialog');
    const trayWord = hostPlatform === 'macos' ? '菜单栏' : '托盘';
    $('close-question').textContent = canHide ? ('隐藏到' + trayWord + '继续监测，还是退出？') : '退出后监测会停止。';
    const hideBtn = dialog.querySelector('[value=hide]');
    hideBtn.textContent = '隐藏到' + trayWord;
    hideBtn.hidden = !canHide;
    dialog.querySelector('[value=exit]').className = canHide ? 'btn' : 'btn primary';
    if (!dialog.open) dialog.showModal();
  }

  for (const button of document.querySelectorAll('.nav')) button.onclick = () => select(button.dataset.page);
  for (const button of document.querySelectorAll('.seg')) {
    button.onclick = () => {
      historyWindow = Number(button.dataset.window);
      for (const other of document.querySelectorAll('.seg')) other.classList.toggle('active', other === button);
      loadHistory();
    };
  }
  $('refresh').onclick = () => act(api().refresh());
  $('score-run').onclick = runScore;
  $('score-detail').onclick = () => act(api().open_ip_detail());
  $('score-credit').onclick = () => act(api().open_ip_detail());
  $('update-run').onclick = runUpdate;
  $('update-download').onclick = async () => {
    if (!canInstall) { act(api().open_release(downloadUrl)); return; }
    const ok = await confirmAction('安装新版本？', '会下载安装程序并校验，然后关闭 CCGuard 完成安装，安装后自动重新打开。', '下载并安装');
    if (!ok) return;
    $('update-download').disabled = true;
    $('update-download').textContent = '下载中…';
    const result = await act(api().install_update());
    if (!result.ok) {
      $('update-download').disabled = false;
      $('update-download').textContent = '下载并安装';
    }
  };
  $('auto-update').onchange = event => act(api().set_auto_update(event.target.checked));
  $('claude-close').onclick = closeClaude;
  $('leak-close-claude').onclick = closeClaude;
  $('fw-toggle').onclick = async () => {
    if (fwBusy || !fwAction) return;
    const action = fwAction;
    const fwBtn = $('fw-toggle');
    fwBusy = true;
    fwBtn.disabled = true;
    try {
      let ok = false;
      if (action === 'allow') {
        const running = !!(lastClaudeState && lastClaudeState.running);
        ok = await confirmAction(
          '暂时放行防火墙出站？',
          running
            ? '会先关闭正在运行的 Claude（含后台进程与服务），再弹出管理员授权把默认出站改为允许。请同时确认浏览器没有打开 claude.ai，用完后再点“恢复出站阻止”。'
            : '当前未检测到 Claude 运行，将弹出管理员授权把默认出站改为允许。请同时确认浏览器没有打开 claude.ai，用完后再点“恢复出站阻止”。',
          '暂时放行');
      } else {
        fwBtn.textContent = '检查中…';
        let readiness;
        try {
          readiness = await api().firewall_block_readiness();
        } catch (_) {
          readiness = { ok: false };
        }
        fwBtn.textContent = '恢复出站阻止';
        const prompt = firewallBlockPrompt(readiness);
        ok = await confirmAction(prompt.title, prompt.text, prompt.okText, prompt);
      }
      if (!ok) return;
      fwBtn.textContent = '授权中…';
      await act(action === 'allow' ? api().allow_firewall_outbound() : api().block_firewall_outbound());
      await api().refresh();
    } finally {
      fwBusy = false;
      fwBtn.disabled = false;
      try {
        render(await api().snapshot(logTotal));
      } catch (_) { /* 下一次轮询会恢复按钮状态 */ }
    }
  };
  $('claude-pill').onclick = () => select('claude');
  $('startup-settings').onclick = () => act(api().open_startup_settings());
  $('checklist-score').onclick = () => { select('exit'); runScore(); };
  $('checklist-expand').onclick = () => {
    warnExpanded = !warnExpanded;
    for (const details of $('checklist').querySelectorAll('li[data-warn="1"] details')) details.open = warnExpanded;
    $('checklist-expand').textContent = warnExpanded ? '收起需调整项' : '展开需调整项';
  };
  $('guide-open').onclick = () => act(api().open_claude_code_guide());
  $('about-repo').onclick = () => act(api().open_repo_link('repo'));
  $('about-issues').onclick = () => act(api().open_repo_link('issues'));
  $('about-releases').onclick = () => act(api().open_repo_link('releases'));
  async function copyDiagnostic() {
    copyToClipboard(await api().diagnostic_summary(), '已复制诊断摘要');
  }
  $('copy-diag').onclick = copyDiagnostic;
  $('about-copy-diag').onclick = copyDiagnostic;
  $('drawer-close').onclick = closeDrawer;
  $('detect-runtime').onclick = async () => {
    const result = await act(api().detect_runtime_config($('client').value));
    if (result && result.ok && result.path) $('runtime-config').value = result.path;
  };
  $('browse-runtime').onclick = async () => {
    const result = await api().browse_runtime_config();
    if (result && result.ok && result.path) $('runtime-config').value = result.path;
  };
  $('settings').onsubmit = event => { event.preventDefault(); act(api().apply(form(), false)); };
  $('save').onclick = () => act(api().apply(form(), true));
  $('open-config').onclick = () => act(api().open_config());
  $('copy-log').onclick = async () => { copyToClipboard(await api().log_text(), '已复制'); };
  $('clear-log').onclick = async () => {
    const result = await act(api().clear_log());
    logRows = [];
    logTotal = result.total;
    $('log').textContent = '';
  };
  $('autostart').onchange = async event => {
    const result = await act(api().set_autostart(event.target.checked));
    event.target.checked = result.enabled;
  };
  for (const button of $('close-dialog').querySelectorAll('button')) {
    button.onclick = () => {
      $('close-dialog').close();
      if (button.value !== 'cancel') api().close(button.value);
    };
  }
  document.addEventListener('keydown', event => {
    if (event.key === 'F5' || ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'r')) {
      event.preventDefault();
      act(api().refresh());
    }
    if (event.key === 'Escape' && openCheck) closeDrawer();
    if ((event.metaKey || event.ctrlKey) && ['1', '2', '3', '4', '5', '6', '7'].includes(event.key)) {
      event.preventDefault();
      select(PAGES[Number(event.key) - 1]);
    }
  });
  document.addEventListener('contextmenu', event => {
    if (!event.target.closest('.log, .drawer, input, .confirm-cmd')) event.preventDefault();
  });

  window.CCGuard = { askClose, select, openDrawer, closeDrawer, renderScore };

  (async () => {
    try {
      for (const font of await api().fonts()) {
        const face = new FontFace(font.family, base64ToBytes(font.data));
        document.fonts.add(await face.load());
      }
    } catch (_) { /* 字体加载失败不影响面板 */ }
  })();
  api().autostart_status().then(result => { $('autostart').checked = result.enabled; });
  poll();
}

if (typeof module !== 'undefined' && module.exports) {
  module.exports = { duration, exitChange, stateClass, pageTitle, PAGE_TITLES, subtitleText, barBlocks, codeParts, clock, scoreView, tzView, zoneOffset, updateView, claudeView, checklistSummary, leakRiskView, firewallActionView, firewallBlockPrompt, checkClass, mergeLog, logLine, base64ToBytes, LOG_LIMIT };
} else if (typeof window !== 'undefined') {
  if (window.pywebview && window.pywebview.api) bind();
  else window.addEventListener('pywebviewready', bind, { once: true });
}
