#!/usr/bin/env node
'use strict';
// Stand-in for `cua-driver mcp` in the tests: the same browser tool, with the
// driver's own page view, on a headless browser with an empty profile. Set
// PLAYWRIGHT to the folder of an installed playwright-core.
const fs = require('node:fs');
const path = require('node:path');
const { chromium } = require(process.env.PLAYWRIGHT);
const VIEW = fs.readFileSync(path.join(__dirname, '../../../rust/crates/cua-driver/src/live/browser/view.js'), 'utf8');

const text = (value) => ({ type: 'text', text: value });
let cdp, page;

async function start() {
  const browser = await chromium.launch({ channel: process.env.TEST_BROWSER ? undefined : 'chromium-headless-shell', executablePath: process.env.TEST_BROWSER });
  page = await browser.newPage();
  cdp = await page.context().newCDPSession(page);
}
async function evaluate(expression) {
  try {
    const r = await cdp.send('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true, userGesture: true, timeout: 4000 });
    if (r.exceptionDetails) throw Error('threw: ' + (r.exceptionDetails.exception?.description || '').split('\n')[0]);
    return r.result.value ?? r.result.description ?? 'undefined';
  } catch (e) {
    if (/navigat|destroyed|context/i.test(e.message)) return 'navigated';
    throw e;
  }
}
async function browser(args) {
  const content = [];
  let isError = false;
  let n = 0;
  for (const step of args.steps || []) {
    const [name] = Object.keys(step);
    n++;
    try {
      let value = 'ok';
      if (name === 'open') await page.goto(step.open);
      else if (name === 'eval') value = await evaluate(step.eval);
      else if (name === 'cdp') await cdp.send(step.cdp, step.params || {});
      if (typeof value !== 'string') value = JSON.stringify(value);
      content.push(text(`${n}. ${name}: ${value.slice(0, 4000)}`));
    } catch (e) {
      content.push(text(`Step ${n} (${name}): ${e.message}`));
      isError = true;
      break;
    }
  }
  await page.waitForLoadState().catch(() => {});
  const v = (await cdp.send('Runtime.evaluate', { expression: `${VIEW}("")`, returnByValue: true })).result.value;
  content.push(text([`Tabs: *t1`, `URL: ${v.url}`, ...v.controls, 'Text:', ...v.text].join('\n')));
  if (args.image) {
    const { data } = await cdp.send('Page.captureScreenshot', { format: 'png' });
    content.push({ type: 'image', data, mimeType: 'image/png' });
  }
  return { content, isError };
}
async function main() {
  const send = (m) => process.stdout.write(JSON.stringify({ jsonrpc: '2.0', ...m }) + '\n');
  let last = start().catch((e) => { process.stderr.write(e.message.split('\n')[0] + '\n'); process.exit(1); });
  // Like the driver: without a handshake, each request has to say what the client speaks.
  let greeted = false;
  const one = async (m) => {
    if (m.method === 'initialize') greeted = true;
    else if (m.id !== undefined && !greeted && m.params?._meta?.['io.modelcontextprotocol/protocolVersion'] !== '2026-07-28')
      return send({ id: m.id, error: { code: -32602, message: 'Missing required per-request MCP metadata' } });
    if (m.method === 'server/discover') return send({ id: m.id, result: { supportedVersions: ['2026-07-28'], capabilities: { tools: {} }, instructions: 'Driver.', resultType: 'complete' } });
    if (m.method === 'initialize') send({ id: m.id, result: { protocolVersion: '2025-06-18', capabilities: { tools: {} }, serverInfo: { name: 'fake', version: '0' }, instructions: 'Driver.' } });
    else if (m.method === 'tools/list') send({ id: m.id, result: { tools: [{ name: 'browser', inputSchema: { type: 'object' } }] } });
    else if (m.method === 'tools/call') send({ id: m.id, result: await browser(m.params.arguments || {}) });
  };
  require('node:readline')
    .createInterface({ input: process.stdin })
    .on('line', (line) => (last = last.then(() => one(JSON.parse(line)))).catch((e) => process.stderr.write(e.stack + '\n')))
    .on('close', () => process.exit(0));
}
main();
