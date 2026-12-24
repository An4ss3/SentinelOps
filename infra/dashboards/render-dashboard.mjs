// Render a SentinelOps dashboard in headless Edge/Chrome (Chrome DevTools Protocol, Node >= 22, no npm packages),
// save a PNG and a JSON report (panel titles, render status, visible text such as KPI values).
// Usage: node render-dashboard.mjs <dashboardId> <out-prefix> [height=1500] [timeFrom=now-7d] [timeTo=now] [_a rison state]
// Absolute times must be rison-quoted, e.g. \"'2026-12-22T00:00:00.000Z'\". _a example: (query:(language:kuery,query:'rule.id:100107'))
// Credentials: read from SENTINELOPS_SECRETS/wazuh-passwords.txt (admin=...) at runtime, never printed or stored.
import { spawn } from 'node:child_process';
import { readFileSync, writeFileSync, mkdtempSync, rmSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const [dashId, outPrefix, heightArg = '1500', from = 'now-7d', to = 'now', appState = ''] = process.argv.slice(2);
const base = process.env.SENTINELOPS_URL ?? 'https://10.10.10.10';
const secrets = process.env.SENTINELOPS_SECRETS ?? join(process.env.USERPROFILE ?? '', 'SentinelOps-lab', 'secrets');
const browser = ['C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe', 'C:/Program Files/Google/Chrome/Application/chrome.exe'].find(existsSync);
const pw = readFileSync(join(secrets, 'wazuh-passwords.txt'), 'utf8').split(/\r?\n/).find((l) => l.startsWith('admin=')).slice(6).trim();
const auth = 'Basic ' + Buffer.from(`admin:${pw}`).toString('base64');
const profile = mkdtempSync(join(tmpdir(), 'so-render-'));
const port = 9300 + Math.floor(Math.random() * 500);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const proc = spawn(browser, ['--headless=new', `--remote-debugging-port=${port}`, `--user-data-dir=${profile}`, '--ignore-certificate-errors',
  '--no-first-run', '--disable-gpu', '--hide-scrollbars', 'about:blank'], { stdio: 'ignore' });
let ws; let id = 0; const pending = new Map();
const send = (method, params = {}) => new Promise((res, rej) => { const i = ++id; pending.set(i, { res, rej }); ws.send(JSON.stringify({ id: i, method, params })); });
const evalJs = async (expr) => (await send('Runtime.evaluate', { expression: expr, returnByValue: true })).result?.value;

try {
  let target;
  for (let i = 0; i < 40 && !target; i++) {
    try { target = (await (await fetch(`http://127.0.0.1:${port}/json/list`)).json()).find((t) => t.type === 'page'); } catch { await sleep(500); }
  }
  ws = new WebSocket(target.webSocketDebuggerUrl);
  await new Promise((r) => (ws.onopen = r));
  ws.onmessage = (m) => { const d = JSON.parse(m.data); if (d.id && pending.has(d.id)) { const p = pending.get(d.id); pending.delete(d.id); d.error ? p.rej(new Error(d.error.message)) : p.res(d.result); } };
  const height = parseInt(heightArg, 10);
  await send('Network.enable');
  await send('Network.setExtraHTTPHeaders', { headers: { Authorization: auth } });
  await send('Emulation.setDeviceMetricsOverride', { width: 1920, height, deviceScaleFactor: 1, mobile: false });
  await send('Page.enable');
  const app = appState ? `&_a=${encodeURIComponent(appState)}` : '';
  const url = `${base}/app/dashboards#/view/${dashId}?_g=(filters:!(),refreshInterval:(pause:!t,value:0),time:(from:${from},to:${to}))${app}`;
  await send('Page.navigate', { url });
  const t0 = Date.now(); let state = {};
  while (Date.now() - t0 < 150000) {
    await sleep(3000);
    state = await evalJs(`(() => { const p=[...document.querySelectorAll('[data-test-subj="embeddablePanel"]')];
      return { panels:p.length, done:p.filter(x=>x.getAttribute('data-render-complete')==='true').length,
               loading:document.querySelectorAll('.euiLoadingChart, .euiLoadingSpinner').length, url:location.pathname }; })()`) ?? {};
    if (state.panels > 0 && state.done === state.panels && state.loading === 0) break;
  }
  await sleep(4000);
  const report = await evalJs(`(() => [...document.querySelectorAll('[data-test-subj="embeddablePanel"]')].map(p => ({
      title: (p.querySelector('[data-test-subj="dashboardPanelTitle"], .embPanel__titleText, h2')||{}).innerText || '',
      renderComplete: (p.querySelector('[data-render-complete]')||p).getAttribute('data-render-complete'),
      error: !!p.querySelector('.embPanel__error, [data-test-subj="embeddableError"], .visError'),
      text: (p.innerText||'').replace(/\\s+/g,' ').slice(0,260) })))()`);
  const shot = await send('Page.captureScreenshot', { format: 'png', captureBeyondViewport: false });
  writeFileSync(`${outPrefix}.png`, Buffer.from(shot.data, 'base64'));
  writeFileSync(`${outPrefix}.json`, JSON.stringify({ dashboard: dashId, from, to, appState, finalState: state, panels: report }, null, 2));
  console.log(JSON.stringify({ dashboard: dashId, panels: state.panels, renderComplete: state.done, panelErrors: report.filter((p) => p.error).length, path: state.url }));
} finally {
  try { ws?.close(); } catch {}
  proc.kill();
  await sleep(500);
  try { rmSync(profile, { recursive: true, force: true }); } catch {}
}
