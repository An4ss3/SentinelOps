// Interactive validation of the SentinelOps dashboards in headless Edge/Chrome (Chrome DevTools Protocol, Node >= 22,
// no npm packages). Real mouse/keyboard events are dispatched; every count read on screen is compared with a direct
// OpenSearch count obtained through the Dashboards console proxy for the same absolute window.
// Also captures high-resolution screenshots (device scale factor 2) of the full dashboards and of key panels.
// Usage: node interact-dashboard.mjs <fromISO> <toISO> <outDir>
// Credentials: read at runtime from SENTINELOPS_SECRETS/wazuh-passwords.txt; never printed or written.
import { spawn } from 'node:child_process';
import { readFileSync, writeFileSync, mkdtempSync, rmSync, existsSync, mkdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0'; // lab dashboard uses a self-signed certificate (10.10.10.10 only)
const [from, to, outDir] = process.argv.slice(2);
const base = process.env.SENTINELOPS_URL ?? 'https://10.10.10.10';
const secrets = process.env.SENTINELOPS_SECRETS ?? join(process.env.USERPROFILE ?? '', 'SentinelOps-lab', 'secrets');
const browser = ['C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe', 'C:/Program Files/Google/Chrome/Application/chrome.exe'].find(existsSync);
const pw = readFileSync(join(secrets, 'wazuh-passwords.txt'), 'utf8').split(/\r?\n/).find((l) => l.startsWith('admin=')).slice(6).trim();
const auth = 'Basic ' + Buffer.from(`admin:${pw}`).toString('base64');
mkdirSync(outDir, { recursive: true });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const results = [];
const record = (test, ok, details = {}) => { results.push({ test, result: ok ? 'PASS' : 'FAIL', ...details }); console.log(JSON.stringify(results.at(-1))); };

const profile = mkdtempSync(join(tmpdir(), 'so-ui-'));
const port = 9300 + Math.floor(Math.random() * 500);
const proc = spawn(browser, ['--headless=new', `--remote-debugging-port=${port}`, `--user-data-dir=${profile}`, '--ignore-certificate-errors',
  '--no-first-run', '--disable-gpu', '--hide-scrollbars', 'about:blank'], { stdio: 'ignore' });
let ws; let id = 0; const pending = new Map();
const send = (method, params = {}) => new Promise((res, rej) => {
  const i = ++id; pending.set(i, { res, rej }); ws.send(JSON.stringify({ id: i, method, params }));
  setTimeout(() => { if (pending.has(i)) { pending.delete(i); rej(new Error(`CDP timeout: ${method}`)); } }, 60000); // watchdog
});
const js = async (expr) => (await send('Runtime.evaluate', { expression: expr, returnByValue: true })).result?.value;

async function direct(q) {
  const body = { query: { bool: { filter: [{ range: { timestamp: { gte: from, lte: to } } }, { query_string: { query: q } }] } } };
  const r = await fetch(`${base}/api/console/proxy?path=${encodeURIComponent('wazuh-alerts-*/_count')}&method=POST`, {
    method: 'POST', headers: { Authorization: auth, 'osd-xsrf': 'true', 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
  return (await r.json()).count;
}
async function ready(timeout = 90000) {
  const t0 = Date.now();
  await sleep(2500);
  while (Date.now() - t0 < timeout) {
    const s = await js(`(() => ({ p: document.querySelectorAll('[data-test-subj="embeddablePanel"]').length,
      pend: document.querySelectorAll('[data-render-complete="false"]').length,
      load: document.querySelectorAll('.euiLoadingChart, .euiLoadingSpinner').length }))()`);
    if (s && s.p > 0 && s.pend === 0 && s.load === 0) { await sleep(2500); return true; }
    await sleep(2000);
  }
  return false;
}
async function open(dash, scale = 1, width = 1920, height = 1080) {
  await send('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: scale, mobile: false });
  const g = `_g=(filters:!(),refreshInterval:(pause:!t,value:0),time:(from:'${from}',to:'${to}'))`;
  const a = `_a=(filters:!(),query:(language:kuery,query:''))`; // explicit empty app state: no filter carried over
  await send('Page.navigate', { url: 'about:blank' }); await sleep(500);   // full reload: no scroll or state carried over
  await send('Page.navigate', { url: `${base}/app/dashboards#/view/${dash}?${g}&${a}` });
  const ok = await ready();
  await js('window.scrollTo(0, 0)'); await sleep(300);
  return ok;
}
const panelBox = (title) => js(`(() => { const p=[...document.querySelectorAll('[data-test-subj="embeddablePanel"]')]
  .find(x => ((x.querySelector('[data-test-subj="dashboardPanelTitle"]')||{}).innerText||'').trim().split('\\n').pop().trim() === ${JSON.stringify(title)});
  if (!p) return null; p.scrollIntoView({block:'center'}); const r=p.getBoundingClientRect(); return {x:r.x,y:r.y,w:r.width,h:r.height,
  total:(p.innerText.match(/of\\s+([\\d,]+)/)||[])[1]}; })()`);
const total = async (title) => { const b = await panelBox(title); return b?.total ? parseInt(b.total.replace(/,/g, ''), 10) : null; };
const pills = () => js(`[...document.querySelectorAll('[data-test-subj*="filter-key-"]')].map(e => e.innerText.trim())`);
async function click(x, y) {
  for (const type of ['mouseMoved', 'mousePressed', 'mouseReleased']) await send('Input.dispatchMouseEvent', { type, x, y, button: 'left', clickCount: 1 });
}
async function shot(name, clip) {
  const params = { format: 'png', captureBeyondViewport: !!clip };
  if (clip) params.clip = { ...clip, scale: 1 };
  writeFileSync(join(outDir, `${name}.png`), Buffer.from((await send('Page.captureScreenshot', params)).data, 'base64'));
}
async function shotPanel(title, name) {
  const b = await panelBox(title);
  if (!b) return record(`screenshot ${name}`, false, { reason: 'panel not found' });
  await sleep(600);
  const b2 = await panelBox(title);
  await shot(name, { x: Math.max(0, b2.x - 4), y: Math.max(0, b2.y - 4) + (await js('window.scrollY')), width: b2.w + 8, height: b2.h + 8 });
}

try {
  let target;
  for (let i = 0; i < 40 && !target; i++) { try { target = (await (await fetch(`http://127.0.0.1:${port}/json/list`)).json()).find((t) => t.type === 'page'); } catch { await sleep(500); } }
  ws = new WebSocket(target.webSocketDebuggerUrl);
  await new Promise((r) => (ws.onopen = r));
  ws.onmessage = (m) => { const d = JSON.parse(m.data); if (d.id && pending.has(d.id)) { const p = pending.get(d.id); pending.delete(d.id); d.error ? p.rej(new Error(d.error.message)) : p.res(d.result); } };
  await send('Network.enable'); await send('Network.setExtraHTTPHeaders', { headers: { Authorization: auth } }); await send('Page.enable');

  const TABLE = 'Searchable alert table';
  const SHOTS_ONLY = process.env.SHOTS_ONLY === '1';   // re-capture screenshots without re-running the interaction tests
  if (!SHOTS_ONLY) {
  const BASEQ = 'NOT rule.groups:cti_enrichment AND rule.level:>=3';
  // ---------------- baseline consistency (investigation console)
  await open('sentinelops-investigation-console');
  const n0 = await total(TABLE); const d0 = await direct(BASEQ);
  record('baseline: alert table total = direct count', n0 === d0, { rendered: n0, direct: d0 });
  const cn = await total('Enriched indicator details'); const cd = await direct('rule.groups:cti_enrichment');
  record('baseline: enrichment table total = direct count', cn === cd, { rendered: cn, direct: cd });

  // ---------------- input control (Agent) -> filter pill + counts
  const ctl = await js(`(() => { const i=document.querySelector('[data-test-subj="listControlSelect0"] input') ||
      document.querySelectorAll('.icvContainer input')[0]; if(!i) return null; i.scrollIntoView({block:'center'});
      const r=i.getBoundingClientRect(); return {x:r.x+r.width/2, y:r.y+r.height/2}; })()`);
  if (ctl) {
    await click(ctl.x, ctl.y); await sleep(1500);
    const opt = await js(`(() => { const o=[...document.querySelectorAll('[role="option"]')].find(e=>e.innerText.trim()==='web-lnx01');
      if(!o) return null; const r=o.getBoundingClientRect(); return {x:r.x+r.width/2, y:r.y+r.height/2}; })()`);
    if (opt) { await click(opt.x, opt.y); await sleep(1000); }
    await send('Input.dispatchKeyEvent', { type: 'keyDown', key: 'Escape', code: 'Escape', windowsVirtualKeyCode: 27 });
    await ready();
    const p = await pills(); const n = await total(TABLE); const d = await direct(`${BASEQ} AND agent.name:"web-lnx01"`);
    record('input control "Agent" = web-lnx01 adds a filter and the table matches the direct count', !!opt && p.some((x) => x.includes('web-lnx01')) && n === d,
      { option_found: !!opt, filters: p, rendered: n, direct: d });
    await shot('ui-filter-agent');
  } else record('input control "Agent"', false, { reason: 'control not found' });

  // ---------------- DQL query bar
  await open('sentinelops-investigation-console');
  const qb = await js(`(() => { const q=document.querySelector('[data-test-subj="queryInput"]'); if(!q) return null; window.scrollTo(0,0); const r=q.getBoundingClientRect(); return {x:r.x+r.width/2,y:r.y+r.height/2}; })()`);
  if (qb) {
    await click(qb.x, qb.y); await send('Input.insertText', { text: 'data.srcip:"10.10.10.66"' }); await sleep(800);
    await send('Input.dispatchKeyEvent', { type: 'keyDown', key: 'Escape', code: 'Escape', windowsVirtualKeyCode: 27 });
    const sb = await js(`(() => { const b=document.querySelector('[data-test-subj="querySubmitButton"]'); if(!b) return null; const r=b.getBoundingClientRect(); return {x:r.x+r.width/2,y:r.y+r.height/2}; })()`);
    if (sb) await click(sb.x, sb.y);
    await ready();
    await shot('ui-dql-query');
    const n = await total(TABLE); const d = await direct(`${BASEQ} AND data.srcip:"10.10.10.66"`);
    record('DQL query data.srcip:"10.10.10.66" filters every panel; table matches direct count', n === d, { rendered: n, direct: d });
  } else record('DQL query bar', false, { reason: 'query input not found' });

  // ---------------- tooltip and click-to-filter on a chart
  // The tooltip is read on the correlation date histogram. The click uses a terms bar chart: the P4.5 click on the date
  // histogram added no filter (likely the x-axis brush used to drag-zoom the time range; not investigated further).
  await open('sentinelops-investigation-console');
  const before = await total(TABLE);
  const barIn = (title) => js(`(() => { const p=[...document.querySelectorAll('[data-test-subj="embeddablePanel"]')].find(x =>
      ((x.querySelector('[data-test-subj="dashboardPanelTitle"]')||{}).innerText||'').trim().split('\\n').pop().trim()===${JSON.stringify(title)});
      if(!p) return null; p.scrollIntoView({block:'center'});
      const rs=[...p.querySelectorAll('svg g.series rect, svg rect.bar, svg .series rect')].filter(r=>{const b=r.getBoundingClientRect(); return b.width>2 && b.height>2;});
      if(!rs.length) return null; const b=rs.sort((a,c)=>(c.getBoundingClientRect().height*c.getBoundingClientRect().width)-(a.getBoundingClientRect().height*a.getBoundingClientRect().width))[0].getBoundingClientRect();
      return {x:b.x+b.width/2, y:b.y+b.height/2}; })()`);
  const bar = await barIn('Correlation alerts over time');
  if (bar) {
    for (const dx of [-3, 0, 2]) { await send('Input.dispatchMouseEvent', { type: 'mouseMoved', x: bar.x + dx, y: bar.y }); await sleep(400); }
    await sleep(800);
    const tip = await js(`(() => { const t=[...document.querySelectorAll('.visTooltip, .euiToolTipPopover')].find(e => getComputedStyle(e).display!=='none' && getComputedStyle(e).visibility!=='hidden' && e.innerText.trim());
      return t ? t.innerText.replace(/\\s+/g,' ').slice(0,160) : null; })()`);
    record('tooltip appears on hover (correlation chart)', !!tip && /Count/i.test(tip), { tooltip: tip });
    await shot('ui-tooltip');
  } else record('tooltip', false, { reason: 'no bar found' });
  const hbar = await barIn('Outbound connections by binary (auditd)');
  if (hbar) {
    await send('Input.dispatchMouseEvent', { type: 'mouseMoved', x: hbar.x, y: hbar.y }); await sleep(600);
    await click(hbar.x, hbar.y); await ready();
    const p = await pills(); const after = await total(TABLE);
    const exe = (p.find((x) => x.includes('data.audit.exe')) || '').split(':').slice(1).join(':').trim();
    const d = exe ? await direct(`${BASEQ} AND data.audit.exe:"${exe}"`) : null;
    record('click on a chart bar adds a filter and narrows the alert table to the direct count', p.length >= 1 && after !== null && after < before && after === d,
      { filters: p, table_before: before, table_after: after, direct: d });
    await shot('ui-click-filter');
  } else record('click-to-filter', false, { reason: 'no bar found' });

  // ---------------- Windows (P4.6): agent filter, registry panel, platform split without double counting
  await open('sentinelops-investigation-console');
  const ctl2 = await js(`(() => { const i=document.querySelector('[data-test-subj="listControlSelect0"] input') ||
      document.querySelectorAll('.icvContainer input')[0]; if(!i) return null; i.scrollIntoView({block:'center'});
      const r=i.getBoundingClientRect(); return {x:r.x+r.width/2, y:r.y+r.height/2}; })()`);
  if (ctl2) {
    await click(ctl2.x, ctl2.y); await sleep(1500);
    const opt = await js(`(() => { const o=[...document.querySelectorAll('[role="option"]')].find(e=>e.innerText.trim()==='win-srv01');
      if(!o) return null; const r=o.getBoundingClientRect(); return {x:r.x+r.width/2, y:r.y+r.height/2}; })()`);
    if (opt) { await click(opt.x, opt.y); await sleep(1000); }
    await send('Input.dispatchKeyEvent', { type: 'keyDown', key: 'Escape', code: 'Escape', windowsVirtualKeyCode: 27 });
    await ready();
    const p = await pills(); const n = await total(TABLE); const d = await direct(`${BASEQ} AND agent.name:"win-srv01"`);
    const r = await total('Windows registry events (Sysmon 12/13/14 and registry FIM)');
    const rd = await direct('(rule.groups:registry OR rule.groups:syscheck_registry) AND agent.name:"win-srv01"');
    record('Windows filter: Agent = win-srv01 narrows the alert table and the registry panel to direct counts',
      !!opt && p.some((x) => x.includes('win-srv01')) && n === d && r === rd, { filters: p, rendered: n, direct: d, registry_rendered: r, registry_direct: rd });
    await shot('ui-filter-windows');
  } else record('Windows agent filter', false, { reason: 'control not found' });
  const all = await direct('rule.level:>=5 AND NOT rule.groups:cti_enrichment');
  const win = await direct('rule.level:>=5 AND NOT rule.groups:cti_enrichment AND agent.name:"win-srv01"');
  const lnx = await direct('rule.level:>=5 AND NOT rule.groups:cti_enrichment AND NOT agent.name:"win-srv01"');
  record('platform split: Linux + Windows security alerts = total (no double counting)', lnx + win === all, { linux: lnx, windows: win, total: all });

  }
  // ---------------- high-resolution screenshots
  await open('sentinelops-executive-overview', 2, 1920, 1080);
  await shot('executive-overview-16x9');
  await open('sentinelops-executive-overview', 1, 1920, 1960);
  await shot('executive-overview-full');
  await open('sentinelops-investigation-console', 2, 1920, 1080);
  await shotPanel('Correlation alerts R1-R5 (incl. R1b)', 'panel-correlation-table');
  await shotPanel('Correlation alerts over time', 'panel-correlation-time');
  await shotPanel('Enriched indicator details', 'panel-cti-enrichment');
  await shotPanel('Investigation timeline (oldest first)', 'panel-incident-timeline');
  await shotPanel('Containment actions (active response, reversible)', 'panel-containment');
  await shotPanel('Windows registry events (Sysmon 12/13/14 and registry FIM)', 'panel-windows-registry');
  await shotPanel('Windows authentication (Security 4624 success / 4625 failure)', 'panel-windows-auth');
  await shotPanel('Windows process creation (Sysmon 1)', 'panel-windows-process');
  await open('sentinelops-investigation-console', 1, 1920, 3500);
  await shot('investigation-console-full');
} catch (e) {
  record('runner', false, { error: String(e).slice(0, 200) });
} finally {
  if (process.env.SHOTS_ONLY !== '1') writeFileSync(join(outDir, 'ui-interaction-results.json'), JSON.stringify({ window: [from, to], results }, null, 1));
  try { ws?.close(); } catch {}
  proc.kill(); await sleep(500);
  try { rmSync(profile, { recursive: true, force: true }); } catch {}
}
