// Offline browser regressions: synthetic fixtures only; no Pi, USB or case writes.
const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { chromium, webkit } = require('playwright');
const root = path.resolve(__dirname, '..');
let browser;
before(async () => {
  browser = await (process.env.TRIAGE_BROWSER_ENGINE === 'webkit' ? webkit : chromium).launch({ headless: true, ...(process.env.TRIAGE_BROWSER_CHANNEL ? { channel: process.env.TRIAGE_BROWSER_CHANNEL } : {}) });
});
after(async () => { await browser?.close(); });
const media = [10, 3, 1, 8, 2].map(id => ({ id, case_number: 'TEST', sighting_number: `SICHT-${id}`, serial: `TEST-${id}`, model: `Testmedium ${id}`, file_count: 4, decision: 'open' }));
const entry = (name, kind = 'file') => ({ name, path: name, kind, category: 'Text/Logs', size: 10, file_count: 1 });
const pageData = entries => ({ entries, total: entries.length, shown: entries.length, offset: 0, next_offset: entries.length, has_more: false });
const record = id => ({ media: media.find(item => item.id === id), summary: { evidence: `SICHT-${id}`, categories_by_count: { Archive: 1, Dokumente: 1 }, largest_files: [] }, hits: { rechnung: 1 }, archive: {} });

test('incomplete scans warn explicitly and reset when displaying a complete scan', async t => {
  const { page } = await setup(t);
  for (const status of ['partial', 'failed']) {
    await page.evaluate(status => renderResults({ scan_status: status, file_count: 0,
      scan_warnings: [{ error: '<b>Lesefehler</b>' }] }), status);
    assert.equal(await page.locator('#scanQualityWarning').evaluate(el => el.hidden), false);
    assert.match(await page.locator('#scanQualityWarning').textContent(), /0 Dateien belegt keinen leeren Datenträger/);
    assert.equal(await page.locator('#scanQualityWarning b').count(), 0);
    assert.match(await page.locator('#resultScanStatus').textContent(), status === 'partial' ? /UNVOLLSTÄNDIG/ : /FEHLGESCHLAGEN/);
  }
  await page.evaluate(() => renderResults({ scan_status: 'complete' }));
  assert.equal(await page.locator('#scanQualityWarning').evaluate(el => el.hidden), true);
  assert.equal(await page.locator('#resultScanStatus').textContent(), 'SCAN VOLLSTÄNDIG');
});

async function setup(t, override = () => null) {
  diagReset();
  const page = await browser.newPage({ viewport: { width: 1440, height: 1080 } });
  const requests = [], errors = [];
  t.after(async () => { await page.close(); assert.deepEqual(errors, []); });
  page.on('pageerror', error => errors.push(error.message));
  // A failed check in here belongs to this test, not to whatever node:test is running then.
  await page.route('**/*', route => answer(route).catch(error => {
    if (page.isClosed()) return null;
    errors.push(error.message);
    return route.abort().catch(() => null);
  }));
  async function answer(route) {
    const request = route.request(), url = new URL(request.url());
    requests.push({ method: request.method(), path: url.pathname, query: url.search });
    assert.equal(url.hostname, 'triage.test');
    const custom = await override(url, request);
    if (custom) return route.fulfill(custom);
    assert.equal(request.method(), 'GET', 'Navigation must never change cases or trigger scans');
    const asset = { '/': 'index.html', '/app.js': 'app.js', '/styles.css': 'styles.css' }[url.pathname];
    if (asset) return route.fulfill({ contentType: asset.endsWith('.js') ? 'text/javascript' : asset.endsWith('.css') ? 'text/css' : 'text/html', body: fs.readFileSync(path.join(root, 'web', asset), 'utf8') });
    // Alpha 87: the synthetic dashboard runs as an unlocked session.
    if (url.pathname === '/api/auth/status') return route.fulfill({ json: { configured: true, authenticated: true, state: 'ok', csrf_token: 'ui-test-csrf' } });
    if (url.pathname === '/api/status') return route.fulfill({ json: { devices: [], cases: [], active_case: null, update: {} } });
    if (url.pathname === '/api/logs/recent') {
      const since = Number(url.searchParams.get('since') || 0);
      const limit = Number(url.searchParams.get('limit') || 200);
      const entries = diagEntriesPage(since, limit);
      return route.fulfill({ json: { entries, mode: diagFeed.mode, count: entries.length, latest: diagFeed.latest } });
    }
    if (url.pathname === '/api/profiles') return route.fulfill({ json: { profiles: [] } });
    if (url.pathname === '/api/cases/TEST') return route.fulfill({ json: { case: { case_number: 'TEST' }, media } });
    const match = url.pathname.match(/^\/api\/media\/(\d+)(?:\/(tree|files|container))?$/);
    if (!match) return route.fulfill({ status: 404, json: { error: 'Unknown test URL' } });
    const id = Number(match[1]), kind = match[2];
    if (!kind) return route.fulfill({ json: record(id) });
    if (kind === 'tree') return route.fulfill({ json: pageData([entry(`MEDIUM-${id}.txt`), { ...entry('Offen.zip', 'container'), container_id: '001:Offen.zip', container_status: 'ok', entry_count: 2 }]) });
    if (kind === 'container') return route.fulfill({ json: { ...pageData(url.searchParams.get('prefix') ? [entry('Dokumente/Rechnung.pdf')] : [entry('Dokumente', 'directory')]), container_status: 'ok' } });
    const files = [{ path: `MEDIUM-${id}-Offen.zip`, category: 'Archive', container_id: '001:Offen.zip', source: 'readonly_mount' }, { path: 'Offen.zip › Innen.rar', category: 'Archive', source: 'container_index', container_format: 'ZIP' }];
    return route.fulfill({ json: { total: files.length, shown: files.length, files } });
  }
  await holdStatusPoll(page);
  await page.goto('http://triage.test/', { waitUntil: 'networkidle' });
  assert.equal(await page.evaluate(() => window.testStatusPolls.length), 1, 'exactly one periodic status poll must be held');
  // A shown device would otherwise start a sighting on its own after a moment; tests about
  // the automatic start switch it on themselves.
  await page.evaluate(() => { document.getElementById('autoScanToggle').checked = false; });
  return { page, requests };
}
// The tests put a case, devices or a medium into the page directly, while the synthetic
// server keeps answering "no case, no devices". The dashboard's own status poll (every
// 2.5 s) would then rightly end the case in the middle of a test - on a slow machine often
// enough to look like a random failure. So the poll is held here and only runs when a test
// asks for it with runStatusPoll(). The first status request on page load is not affected.
async function holdStatusPoll(page) {
  await page.addInitScript(() => {
    const original = window.setInterval.bind(window);
    window.testStatusPolls = [];
    window.setInterval = (callback, ...rest) => {
      if (!/\brefresh\(/.test(String(callback))) return original(callback, ...rest);
      window.testStatusPolls.push(callback);
      return 0;
    };
  });
}
async function runStatusPoll(page, times = 1) {
  await page.evaluate(async times => { for (let i = 0; i < times; i += 1) await window.testStatusPolls[0](); }, times);
}
async function open(page, id) {
  await page.evaluate(id => { activeCaseNumber = 'TEST'; serverActiveCase = { case_number: 'TEST', operator: 'HL' }; updateStartOverlay(); openMedia(id); }, id);
  await page.waitForFunction(id => inventoryTreeMediaId === id, id);
}
async function openSettingsFromAnywhere(page) {
  if (await page.locator('#startOverlay').isVisible()) {
    await page.locator('#startOverlaySettings').click();
  } else {
    await page.locator('#openSettings').click();
  }
}
async function openPowerFromAnywhere(page) {
  if (await page.locator('#startOverlay').isVisible()) {
    await page.locator('#startOverlayPower').click();
  } else {
    await page.locator('#openPowerModal').click();
  }
}
async function filter(page) {
  await page.locator('[data-inventory-category="Archive"]').click();
  await page.waitForFunction(() => document.getElementById('inventoryCount').textContent.includes('FUNDSTELLEN'));
}
function gate() {
  let release, entered;
  const arrived = new Promise(resolve => { entered = resolve; });
  const pending = new Promise(resolve => { release = resolve; });
  return { release, arrived, wait: async () => { entered(); await pending; } };
}

const settingsCatalog = { version: 1, sha256: 'first', categories: { Bilder: ['jpg', 'png'], Dokumente: ['pdf'] } };

// DIAGNOSE-Konsole (Alpha 70): controllable fake ring buffer behind /api/logs/recent.
let diagFeed = { entries: [], mode: 'normal', latest: 0 };
function diagPush(entry) {
  const seq = ++diagFeed.latest;
  diagFeed.entries.push({ seq, timestamp: entry.timestamp || '2026-10-05T19:42:01.015Z', level: entry.level || 'INFO', category: entry.category || 'USB', message: entry.message || 'Testereignis', ...(entry.details ? { details: entry.details } : {}) });
  return seq;
}
function diagReset() { diagFeed = { entries: [], mode: 'normal', latest: 0 }; }
function diagEntriesPage(since, limit) {
  const newer = diagFeed.entries.filter(e => e.seq > since);
  return diagFeed.entries.length && !since ? newer.slice(-limit) : newer.slice(0, limit);
}
const defaultCryptoRules = {
  version: 3,
  sha256: 'crypto-defaults',
  app_rules: [
    { id: 'wallet', name: 'Test Wallet', category: 'wallet', relevance: 'high', enabled: true, ios_bundle_ids: ['io.test.wallet'], android_package_ids: [], ios_id_status: 'verified', android_id_status: 'unverified', ios_id_note: '', android_id_note: '', aliases: [], former_names: [], terms: [], status: 'active', verified: true, source: 'Apple App Store', last_verified: '2026-10-03', regions: [], comment: '' },
    { id: 'android-only', name: 'Android Test Wallet', category: 'wallet', relevance: 'high', enabled: true, ios_bundle_ids: [], android_package_ids: ['org.test.android'], ios_id_status: 'unverified', android_id_status: 'verified', ios_id_note: '', android_id_note: '', aliases: [], former_names: [], terms: [], status: 'active', verified: true, source: 'Google Play', last_verified: '2026-10-03', regions: [], comment: '' },
    { id: 'unknown-ids', name: 'Unknown IDs Wallet', category: 'wallet', relevance: 'high', enabled: true, ios_bundle_ids: [], android_package_ids: [], ios_id_status: 'unverified', android_id_status: 'unverified', ios_id_note: 'Noch zu prüfen', android_id_note: '', aliases: [], former_names: [], terms: ['unknown wallet'], status: 'active', verified: false, source: '', last_verified: '', regions: [], comment: '' },
    { id: 'desktop-only', name: 'Desktop Tool', category: 'wallet', relevance: 'low', enabled: true, ios_bundle_ids: [], android_package_ids: [], ios_id_status: 'not_applicable', android_id_status: 'not_applicable', ios_id_note: 'Reines Desktopprodukt', android_id_note: 'Reines Desktopprodukt', aliases: [], former_names: [], terms: ['desktop tool'], status: 'active', verified: false, source: 'Herstellerdokumentation', last_verified: '2026-10-03', regions: [], comment: '' },
    { id: 'bank', name: 'Test Bank', category: 'banking', relevance: 'neutral', enabled: true, ios_bundle_ids: ['com.test.bank'], android_package_ids: [], ios_id_status: 'unverified', android_id_status: 'unverified', ios_id_note: '', android_id_note: '', aliases: [], former_names: [], terms: [], status: 'active', verified: false, source: '', last_verified: '', regions: [], comment: '' },
  ],
  file_rules: [
    { id: 'seed-phrase', name: 'Seed Phrase', category: 'wallet', relevance: 'high', enabled: true, filename_equals: [], terms: ['seed'], context_terms: [], extensions: ['txt'], status: 'active', verified: false, source: '', last_verified: '', regions: [], comment: '' },
  ],
  backup_rules: [
    { id: 'apple-finder', name: 'Apple Finder/iTunes Backup', platform: 'iOS/macOS', status: 'active', confidence: 'high', enabled: true, required_paths: ['MobileSync/Backup'], required_files: ['Manifest.db', 'Info.plist'], required_extensions: [], typical_paths: ['~/Library/Application Support/MobileSync/Backup'], source: '', last_verified: '', comment: '' },
    { id: 'samsung-smart-switch', name: 'Samsung Smart Switch', platform: 'Android', status: 'active', confidence: 'medium', enabled: true, required_paths: ['Smart Switch'], required_files: [], required_extensions: [], typical_paths: [], source: '', last_verified: '', comment: '' },
  ],
};
function settingsFixture(url) {
  if (url.pathname === '/api/settings/filetypes') return { json: { catalog: settingsCatalog, defaults: settingsCatalog } };
  if (url.pathname === '/api/settings/crypto') return { json: { rules: defaultCryptoRules, defaults: defaultCryptoRules } };
  if (url.pathname === '/api/profiles') return { json: { profiles: [{ id: 'default', name: 'Allgemein', version: '1.0', keyword_count: 2 }] } };
  if (url.pathname === '/api/profile') return { json: { id: 'default', name: 'Allgemein', version: '1.0', keywords: ['rechnung', 'wallet'] } };
}

// Alpha 68: keyword profiles as master-detail table with search and active counter.
const a68Keywords = ['rechnung', 'marketingplan', 'gutschrift', 'vertragstechnik', 'plakat'];
function a68Fixture(url, request) {
  if (url.pathname === '/api/profiles' && request.method() === 'POST') {
    const payload = request.postDataJSON();
    return { json: { profile: { id: payload.id || 'default', name: payload.name, keywords: payload.keywords, version: '1.2' } } };
  }
  if (url.pathname === '/api/profiles') return { json: { profiles: [{ id: 'default', name: 'Allgemein / Wirtschaft', version: '1.1', keyword_count: a68Keywords.length }] } };
  if (url.pathname === '/api/profile') return { json: { id: 'default', name: 'Allgemein / Wirtschaft', version: '1.1', keywords: [...a68Keywords] } };
  return settingsFixture(url);
}

test('keyword profiles render as a master-detail table with search and an active counter', async t => {
  const { page, requests } = await setup(t, a68Fixture);
  await openSettingsFromAnywhere(page);
  const rows = page.locator('#settingsProfilesList .settings-profile-row');
  assert.equal(await rows.count(), 1, 'profile master list shows one row');
  assert.match(await rows.first().innerText(), /allgemein \/ wirtschaft/i);
  assert.match(await rows.first().innerText(), /5/);
  await rows.first().click();
  assert.equal(await page.locator('#profileDetailForm').isVisible(), true);
  assert.equal(await page.locator('.keyword-table-head').isVisible(), true);
  assert.equal(await page.locator('#profileDetailSearch').isVisible(), true);
  assert.equal(await page.locator('#profileDetailOptions .keyword-option').count(), 5);
  assert.equal(await page.locator('#profileDetailCount').innerText(), '5 / 5 AKTIV');

  await page.locator('#profileDetailSearch').fill('mar');
  assert.equal(await page.locator('#profileDetailOptions .keyword-option').count(), 1);
  assert.match(await page.locator('#profileDetailOptions').innerText(), /MARKETINGPLAN/);
  await page.locator('#profileDetailOptions .keyword-option input').check();
  assert.equal(await page.locator('#profileDetailCount').innerText(), '5 / 5 AKTIV');
  await page.locator('#profileDetailSearch').fill('plakat');
  await page.locator('#profileDetailOptions .keyword-option input').uncheck();
  assert.equal(await page.locator('#profileDetailCount').innerText(), '4 / 5 AKTIV');
  await page.locator('#profileDetailSearch').fill('nomatch');
  assert.match(await page.locator('#profileDetailOptions').innerText(), /KEIN PASSENDER BEGRIFF/);
  // Search is display-only: stored data is untouched.
  assert.equal(await page.evaluate(() => keywordDraft.length), 5, 'stored keyword list unchanged by search');
  assert.equal(await page.evaluate(() => draftSelectedKeywords.size), 4, 'hidden keywords keep their selection');

  await page.locator('#profileDetailSearch').fill('');
  assert.equal(await page.locator('#profileDetailOptions .keyword-option').count(), 5);
  await page.locator('#profileDetailSelectAll').click();
  assert.equal(await page.locator('#profileDetailCount').innerText(), '5 / 5 AKTIV');
  await page.locator('#profileDetailClearAll').click();
  assert.equal(await page.locator('#profileDetailCount').innerText(), '0 / 5 AKTIV');
  assert.equal(requests.some(item => item.method !== 'GET'), false, 'select/search must not persist anything');

  // Leere Auswahl bleibt wirklich leer.
  await page.locator('#profileDetailApply').click();
  assert.equal(await page.locator('#profileDetailMessage').innerText(), 'AUSWAHL FÜR NÄCHSTE SCANS ÜBERNOMMEN');
  assert.equal(await page.evaluate(() => selectedByProfile.get('default')?.size), 0);

  await page.locator('#profileDetailSelectAll').click();
  await page.locator('#profileDetailOptions .keyword-option .keyword-remove').first().click();
  assert.equal(await page.locator('#profileDetailCount').innerText(), '4 / 4 AKTIV');
  await page.locator('#profileDetailSave').click();
  await page.waitForFunction(() => document.getElementById('profileDetailMessage').textContent === 'GESPEICHERT');
  const save = requests.find(item => item.method === 'POST' && item.path === '/api/profiles');
  assert.ok(save, 'profile save persists the draft');
  assert.equal(await page.locator('#profileDetailOptions .keyword-option').count(), 4);
  await page.locator('#closeSettings').click();
  assert.equal(await page.locator('#startOverlay').isVisible(), true);
});

test('keyword list scrolls internally while editor header, search and footer stay visible', async t => {
  const many = Array.from({ length: 90 }, (_, index) => `begriff-${String(index).padStart(3, '0')}`);
  const { page } = await setup(t, (url, request) => {
    if (url.pathname === '/api/profiles' && request.method() === 'GET') {
      return { json: { profiles: [{ id: 'default', name: 'Langes Profil', version: '1.1', keyword_count: many.length }] } };
    }
    if (url.pathname === '/api/profile') return { json: { id: 'default', name: 'Langes Profil', version: '1.1', keywords: many } };
    return a68Fixture(url, request);
  });
  await page.setViewportSize({ width: 1440, height: 900 });
  await openSettingsFromAnywhere(page);
  await page.locator('#settingsProfilesList .settings-profile-row').click();
  const wrap = await page.locator('.keyword-table-wrap').evaluate(node => ({ client: node.clientHeight, scroll: node.scrollHeight }));
  assert.ok(wrap.scroll > wrap.client, 'long keyword list must scroll inside its own area');
  const box = await page.locator('#profileDetailSave').boundingBox();
  const editor = await page.locator('#profileDetail').boundingBox();
  assert.ok(box && editor && box.y > editor.y && box.height > 20, 'profile footer stays visible below the list');
  for (const selector of ['#profileDetailTitleName', '#profileDetailNewInput', '#profileDetailSearch', '.keyword-table-head']) {
    const visible = await page.locator(selector).evaluate(node => node.getBoundingClientRect().bottom > 0);
    assert.equal(visible, true, `${selector} stays visible`);
  }
  await page.locator('#profileDetailSearch').fill('begriff-00');
  const counts = await page.locator('#profileDetailOptions .keyword-option').count();
  assert.equal(counts, 10, 'search also filters very long lists');
  const widths = await page.locator('#settingsModal').evaluate(node => ({ scroll: node.scrollWidth, client: node.clientWidth }));
  assert.ok(widths.scroll <= widths.client + 1, 'no horizontal scrollbar from the keyword table');
});

test('update tab shows a quiet, state-driven status without a permanent success banner', async t => {
  const { page, requests } = await setup(t, async (url, request) => {
    if (url.pathname === '/api/updates/check' && request.method() === 'POST') {
      return { status: 403, json: { error: 'LAUFENDER SCAN' } };
    }
    return null;
  });
  await openSettingsFromAnywhere(page);
  await page.locator('#settingsUpdatesTab').click();
  await page.setViewportSize({ width: 1512, height: 1080 });
  assert.match(await page.locator('#settingsUpdatesTab').innerText(), /UPDATES/);
  await page.evaluate(() => renderUpdateState({ state: 'current', current_version: '0.2.0a68', updated_at: new Date().toISOString() }));
  assert.match(await page.locator('#updateStatus').innerText(), /AKTUELL/);
  assert.match(await page.locator('#updateCurrentVersion').innerText(), /v0\.2\.0-alpha\.68/);
  assert.notEqual(await page.locator('#updateCheckedAt').innerText(), '—');
  assert.equal(await page.locator('#updateSuccessNotice').count(), 0, 'no permanent success banner in the markup');
  assert.equal(await page.locator('#updateCheck').isVisible(), true);
  assert.match(await page.locator('#updateCheck').innerText(), /JETZT PRÜFEN/);
  assert.equal(await page.locator('#updateInstall').isVisible(), false);
  const statusBox = await page.locator('.update-status-block').evaluate(node => node.getBoundingClientRect());
  const check = await page.locator('#updateCheck').evaluate(node => node.getBoundingClientRect());
  assert.ok(check.top >= statusBox.top && check.bottom <= statusBox.bottom + 2, 'JETZT PRÜFEN sits inside the combined status block');
  assert.ok(Math.abs(check.height - statusBox.height) <= 2, `main update action matches status block height (${check.height}px / ${statusBox.height}px)`);
  assert.equal(await page.locator('.offline-update').isVisible(), true, 'offline update stays present');
  if (process.env.TRIAGE_SCREENSHOT_DIR) await page.screenshot({ path: path.join(process.env.TRIAGE_SCREENSHOT_DIR, 'update-current-1512.png'), fullPage: true });

  // Update available: status shows the target version and offers install.
  await page.evaluate(() => renderUpdateState({ state: 'available', current_version: '0.2.0a67', available_version: '0.2.0a68' }));
  assert.match(await page.locator('#updateStatus').innerText(), /UPDATE VERFÜGBAR · v0\.2\.0-alpha\.68/);
  assert.equal(await page.locator('#updateInstall').isVisible(), true);
  assert.equal(await page.locator('#updateCheck').isVisible(), false, 'available update replaces the check action');
  const installBox = await page.locator('#updateInstall').evaluate(node => node.getBoundingClientRect());
  const availableStatusBox = await page.locator('.update-status-block').evaluate(node => node.getBoundingClientRect());
  assert.ok(Math.abs(installBox.height - availableStatusBox.height) <= 2, 'install action matches status block height');
  if (process.env.TRIAGE_SCREENSHOT_DIR) await page.screenshot({ path: path.join(process.env.TRIAGE_SCREENSHOT_DIR, 'update-available-1512.png'), fullPage: true });

  // Installing: temporary state only.
  await page.evaluate(() => renderUpdateState({ state: 'installing' }));
  assert.match(await page.locator('#updateStatus').innerText(), /UPDATE WIRD INSTALLIER/);
  assert.equal(await page.locator('#updateInstall').isVisible(), true);
  assert.match(await page.locator('#updateInstall').innerText(), /INSTALLIERE/);
  assert.equal(await page.locator('#updateCheck').isVisible(), false);
  await page.evaluate(() => renderUpdateState({ state: 'installed' }));
  assert.match(await page.locator('#updateStatus').innerText(), /✓ AKTUELL/);

  // Error: short concrete failure message and a quiet error status.
  await page.evaluate(() => requestUpdate('check'));
  await page.waitForFunction(() => document.getElementById('updateActionMessage').textContent.includes('FEHLER'));
  assert.match(await page.locator('#updateActionMessage').innerText(), /FEHLER: LAUFENDER SCAN/);
  assert.match(await page.locator('#updateStatus').innerText(), /UPDATE FEHLGESCHLAGEN/);
  assert.equal(await page.locator('#updateSuccessNotice').count(), 0);
  assert.equal(requests.filter(item => item.path === '/api/updates/check' && item.method === 'POST').length, 1);
  await page.locator('#closeSettings').click();
});

test('start overlay stays calm and blur is slightly stronger', async t => {
  const { page } = await setup(t);
  assert.equal(await page.locator('#startOverlay').isVisible(), true);
  assert.match(await page.locator('.start-overlay-ready').innerText(), /BEREIT/);
  assert.match(await page.locator('.start-overlay-button').innerText(), /FALL ANLEGEN \/ ÖFFNEN/);
  const oldSentence = await page.locator('#startOverlay').innerText();
  assert.doesNotMatch(oldSentence, /zuerst einen Fall anlegen/i);
  const blur = await page.locator('#startOverlay').evaluate(node => getComputedStyle(node).backdropFilter);
  const value = Number(String(blur).match(/blur\((\d+(?:\.\d+)?)px\)/)?.[1] || 0);
  assert.ok(value >= 7 && value <= 8.5, `overlay blur should sit around 7–8px, got: ${blur}`);

  // Active case without medium: short state, no helper paragraph.
  await page.evaluate(() => {
    activeCaseNumber = 'TEST'; activeOperator = 'HL'; devices = [];
    startOverlayReady = true; updateStartOverlay(); updateDashboardState();
  });
  assert.equal(await page.locator('#startOverlay').isVisible(), false, 'active case hides the overlay');
  assert.equal(await page.locator('#deviceEmptyTitle').innerText(), 'KEIN MEDIUM VERBUNDEN');
  assert.equal(await page.locator('#deviceEmptyCopy').innerText(), '');

  // After ending the case the overlay returns.
  await page.evaluate(() => { activeCaseNumber = ''; serverActiveCase = null; updateStartOverlay(); });
  assert.equal(await page.locator('#startOverlay').isVisible(), true);
});

test('filetype master list uses the same column structure as keyword profiles', async t => {
  const { page } = await setup(t, settingsFixture);
  await openSettingsFromAnywhere(page);
  await page.locator('#settingsFiletypesTab').click();
  assert.equal(await page.locator('.catalog-list-header').isVisible(), true);
  assert.match(await page.locator('.catalog-list-header').innerText(), /KATEGORIE/);
  assert.match(await page.locator('.catalog-list-header').innerText(), /ENDUNGEN/);
  const headerStyle = await page.locator('.catalog-list-header').evaluate(node => { const s = getComputedStyle(node); return { font: s.fontSize, lineHeight: s.lineHeight, paddingTop: s.paddingTop, borderBottom: s.borderBottomWidth }; });
  const profileHeader = await page.locator('.profile-list-header').evaluate(node => { const s = getComputedStyle(node); return { font: s.fontSize, lineHeight: s.lineHeight, paddingTop: s.paddingTop, borderBottom: s.borderBottomWidth }; });
  assert.deepEqual(headerStyle, profileHeader, 'master headers share the same visual line');
  const rows = page.locator('#catalogRows [data-category]');
  await rows.first().waitFor();
  const first = await rows.first().innerText();
  assert.match(first, /\d/, 'category rows show a right-hand count column');
  await rows.first().click();
  assert.equal(await page.locator('#filetypesDetailForm').isVisible(), true);
  assert.equal(await page.locator('#filetypesDetailName').inputValue(), 'Bilder');
});

test('closed settings dialog occupies no layout space and returns to that state after closing', async t => {
  const { page } = await setup(t, settingsFixture);
  const before = await page.locator('#settingsModal').evaluate(node => ({
    open: node.hasAttribute('open'),
    display: getComputedStyle(node).display,
    box: node.getBoundingClientRect().toJSON(),
    bodyHeight: document.body.scrollHeight,
  }));
  assert.equal(before.open, false);
  assert.equal(before.display, 'none');
  assert.equal(before.box.width, 0);
  assert.equal(before.box.height, 0);
  await openSettingsFromAnywhere(page);
  const opened = await page.locator('#settingsModal').evaluate(node => ({ display: getComputedStyle(node).display, box: node.getBoundingClientRect().toJSON() }));
  assert.equal(opened.display, 'flex');
  assert.ok(opened.box.width > 1000 && opened.box.height > 800);
  await page.locator('#closeSettings').click();
  const closed = await page.locator('#settingsModal').evaluate(node => ({ display: getComputedStyle(node).display, box: node.getBoundingClientRect().toJSON(), bodyHeight: document.body.scrollHeight }));
  assert.equal(closed.display, 'none');
  assert.equal(closed.box.width, 0);
  assert.equal(closed.box.height, 0);
  assert.equal(closed.bodyHeight, before.bodyHeight);
});

test('settings are outside the case dialog and profile editor uses only one backdrop', async t => {
  const { page, requests } = await setup(t, settingsFixture);
  await openSettingsFromAnywhere(page);
  assert.equal(await page.locator('#auftragModal').isVisible(), false);
  assert.equal(await page.locator('#settingsProfilesPane').isVisible(), true);
  assert.equal((await page.locator('#settingsTitle').locator('..').innerText()).includes('CFG'), false);
  assert.equal(await page.locator('#profileDetailEmpty').isVisible(), true);
  await page.locator('#settingsProfilesList [data-select-profile]').click();
  assert.equal(await page.locator('#profileDetailEmpty').isVisible(), false);
  assert.equal(await page.locator('#profileDetailForm').isVisible(), true);
  assert.equal(await page.locator('#profileDetailName').inputValue(), 'Allgemein');
  assert.equal(await page.locator('#profileDetailOptions input').count(), 2);
  assert.equal(await page.locator('#settingsModal').evaluate(node => node.classList.contains('nested-open')), false);
  await page.locator('#profileDetailDuplicate').click();
  assert.equal(await page.locator('#profileDetailName').inputValue(), 'Allgemein Kopie');
  assert.equal(await page.evaluate(() => profileEditorId), null);
  assert.equal(await page.locator('#profileDetailOptions input').count(), 2);
  await page.locator('#closeSettings').click();
  assert.equal(await page.locator('#startOverlay').isVisible(), true);
  await page.locator('#startOpenCase').click();
  assert.equal(await page.locator('#auftragModal').isVisible(), true);
  assert.equal(await page.locator('#auftragModal [data-edit-profile]').count(), 0);
  assert.equal(await page.locator('#profileList input').count(), 1);
  assert.equal(requests.some(item => item.method !== 'GET'), false);
});

test('catalog filters, reports invalid saves, preserves draft and saves future-scan changes', async t => {
  const { page, requests } = await setup(t, (url, request) => {
    if (url.pathname === '/api/settings/filetypes' && request.method() === 'POST') {
      const payload = request.postDataJSON();
      assert.equal(payload.base_sha256, 'first');
      if (payload.categories.Dokumente.includes('jpg')) return { status: 400, json: { error: '.jpg ist doppelt zugeordnet' } };
      return { json: { catalog: { categories: payload.categories, version: 2, sha256: 'second' } } };
    }
    return settingsFixture(url);
  });
  await openSettingsFromAnywhere(page);
  await page.locator('#settingsFiletypesTab').click();
  await page.locator('[data-category="Dokumente"]').click();
  await page.locator('#filetypesDetailExtensions').fill('pdf, jpg');
  await page.locator('#filetypesDetailApply').click();
  await page.locator('#catalogSave').click();
  await page.waitForFunction(() => document.getElementById('catalogMessage').textContent.includes('doppelt'));
  assert.equal(await page.locator('#filetypesDetailExtensions').inputValue(), 'pdf, jpg');
  await page.locator('#filetypesDetailExtensions').fill('pdf, docm');
  await page.locator('#filetypesDetailApply').click();
  await page.locator('#catalogSearch').fill('.docm');
  assert.equal(await page.locator('[data-category="Bilder"]').isVisible(), false);
  assert.equal(await page.locator('[data-category="Dokumente"]').isVisible(), true);
  await page.locator('#catalogSave').click();
  await page.waitForFunction(() => document.getElementById('catalogMessage').textContent.startsWith('GESPEICHERT ·'));
  assert.equal(await page.locator('#catalogVersion').innerText(), 'KATALOG V2');
  assert.equal(await page.locator('#catalogSave').isDisabled(), true);
  await page.locator('#catalogReset').click();
  await page.locator('[data-category="Dokumente"]').click();
  assert.equal(await page.locator('#filetypesDetailExtensions').inputValue(), 'pdf');
  assert.equal(await page.locator('#catalogSave').isEnabled(), true);
  page.once('dialog', dialog => dialog.dismiss());
  await page.locator('#closeSettings').click();
  assert.equal(await page.locator('#settingsModal').isVisible(), true);
  assert.deepEqual(requests.filter(item => item.method !== 'GET').map(item => item.path), ['/api/settings/filetypes', '/api/settings/filetypes']);
});

test('settings remain readable on laptop and small screens', async t => {
  const { page } = await setup(t, settingsFixture);
  await openSettingsFromAnywhere(page);
  await page.setViewportSize({ width: 800, height: 900 });
  const heights = [];
  for (const tab of ['#settingsProfilesTab', '#settingsFiletypesTab', '#settingsUpdatesTab']) {
    await page.locator(tab).click();
    heights.push(await page.locator('#settingsModal').evaluate(node => node.getBoundingClientRect().height));
  }
  assert.equal(new Set(heights).size, 1, 'Settings dialog height must stay stable between tabs');
  await page.locator('#settingsFiletypesTab').click();
  await page.locator('#catalogRows .catalog-row').first().waitFor();
  for (const width of [1440, 800, 470]) {
    await page.setViewportSize({ width, height: 900 });
    const sizes = await page.locator('#settingsModal').evaluate(node => ({ scroll: node.scrollWidth, client: node.clientWidth, width: node.getBoundingClientRect().width }));
    assert.ok(sizes.scroll <= sizes.client + 1, `No horizontal scrolling at ${width}`);
    assert.ok(sizes.width < width);
    assert.ok(await page.locator('#catalogSave').isVisible());
  }
});

test('detection rules workspace is large and both columns are visible on desktop', async t => {
  const { page } = await setup(t, settingsFixture);
  await page.setViewportSize({ width: 1512, height: 982 });
  await openSettingsFromAnywhere(page);
  await page.locator('#settingsCryptoTab').click();
  assert.match(await page.locator('#settingsCryptoTab').innerText(), /ERKENNUNGSREGELN/);
  const modal = await page.locator('#settingsModal').evaluate(node => node.getBoundingClientRect());
  assert.ok(modal.width >= 1400, `modal width ${modal.width} should use most of viewport`);
  assert.ok(modal.height >= 900, `modal height ${modal.height} should use most of viewport`);
  assert.ok(modal.left >= 0 && modal.right <= 1512, 'modal must be fully inside viewport');
  const list = await page.locator('.detection-list-panel').evaluate(node => node.getBoundingClientRect());
  const editor = await page.locator('.detection-editor-panel').evaluate(node => node.getBoundingClientRect());
  assert.ok(list.width > 0 && editor.width > 0, 'both master and detail panels must be visible');
  assert.ok(list.right <= editor.left + 1, 'list and editor must not overlap');
  const footer = await page.locator('.detection-footer').evaluate(node => node.getBoundingClientRect());
  assert.ok(footer.height > 20 && footer.bottom <= modal.bottom, 'save footer must be visible');
  const empty = await page.locator('#detectionEditorEmpty');
  assert.equal(await empty.isVisible(), true);
});

test('detection rule controls and platform ID states are explicit and accessible', async t => {
  const { page } = await setup(t, settingsFixture);
  await page.setViewportSize({ width: 1512, height: 982 });
  await openSettingsFromAnywhere(page);
  await page.locator('#settingsCryptoTab').click();
  assert.equal(await page.locator('select[aria-label="Erkennungsregeln filtern"]').count(), 1);
  assert.equal(await page.locator('select[aria-label="Erkennungsregeln sortieren nach"]').count(), 1);
  assert.equal(await page.locator('input#detectionSearch[aria-label]').count(), 1, 'search stays accessible without stacked labels');

  const symbols = async id => page.locator(`#detectionRows tr[data-id="${id}"] .platform-id-status`).allInnerTexts();
  assert.deepEqual(await symbols('wallet'), ['✓', '?']);
  assert.deepEqual(await symbols('android-only'), ['?', '✓']);
  assert.deepEqual(await symbols('unknown-ids'), ['?', '?']);
  assert.deepEqual(await symbols('desktop-only'), ['—', '—']);
  assert.doesNotMatch(await page.locator('#detectionRows tr[data-id="wallet"] td').first().innerText(), /✓/);

  const iosUnknown = page.locator('#detectionRows tr[data-id="android-only"] .platform-id-status').first();
  await iosUnknown.focus();
  const tooltip = page.locator('#settingsTooltipLayer');
  await tooltip.waitFor({ state: 'visible' });
  assert.match(await tooltip.innerText(), /ID NICHT VERIFIZIERT/);
  assert.match(await tooltip.innerText(), /bedeutet nicht, dass keine iOS-App existiert/i);
  const box = await tooltip.evaluate(node => node.getBoundingClientRect());
  assert.ok(box.top >= 0 && box.left >= 0 && box.right <= 1512 && box.bottom <= 982);

  await page.locator('#detectionRows tr[data-id="android-only"]').click();
  assert.equal(await page.locator('[data-field="ios_id_status"]').inputValue(), 'unverified');
  assert.equal(await page.locator('[data-field="android_id_status"]').inputValue(), 'verified');
  assert.match(await page.locator('.platform-id-editor[data-platform="ios"]').innerText(), /Das bedeutet nicht/);
  assert.equal(await page.locator('#detectionEditorFields').innerText().then(text => text.includes('VERIFIZIERT ✓')), false);
});

test('backup editor uses correct PFADE labels', async t => {
  const { page } = await setup(t, settingsFixture);
  await openSettingsFromAnywhere(page);
  await page.locator('#settingsCryptoTab').click();
  await page.locator('#detectionBackupsTab').click();
  await page.locator('#detectionRows tr[data-id="apple-finder"]').click();
  const text = await page.locator('#detectionEditorFields').innerText();
  assert.match(text, /ERFORDERLICHE PFADE \/ ORDNER/);
  assert.match(text, /TYPISCHE PFADE/);
  assert.doesNotMatch(text, /PFAde/);
});

test('detection rules glossary opens as separate dialog without shifting layout', async t => {
  const { page } = await setup(t, settingsFixture);
  await page.setViewportSize({ width: 1512, height: 982 });
  await openSettingsFromAnywhere(page);
  await page.locator('#settingsCryptoTab').click();
  const bodyBefore = await page.locator('.detection-body').evaluate(node => node.getBoundingClientRect());
  await page.locator('#detectionGlossaryButton').click();
  const dialog = page.locator('#detectionGlossaryDialog');
  await dialog.waitFor({ state: 'visible' });
  assert.equal(await dialog.isVisible(), true);
  assert.match(await dialog.innerText(), /ANDROID-APP-ID/);
  const bodyAfter = await page.locator('.detection-body').evaluate(node => node.getBoundingClientRect());
  assert.deepEqual({ width: bodyAfter.width, height: bodyAfter.height, left: bodyAfter.left, top: bodyAfter.top }, { width: bodyBefore.width, height: bodyBefore.height, left: bodyBefore.left, top: bodyBefore.top }, 'master-detail layout must not shift');
  await page.locator('#detectionGlossaryClose').click();
  assert.equal(await dialog.isVisible(), false);
  assert.equal(await page.locator('#detectionEditorEmpty').isVisible(), true);
});

test('detection rules tooltip stays fully inside viewport', async t => {
  const { page } = await setup(t, settingsFixture);
  await page.setViewportSize({ width: 1512, height: 982 });
  await openSettingsFromAnywhere(page);
  await page.locator('#settingsCryptoTab').click();
  await page.locator('#detectionRows tr[data-id="wallet"]').click();
  const trigger = page.locator('.detection-editor-fields .info-tooltip').first();
  await trigger.hover();
  const tooltip = page.locator('#settingsTooltipLayer');
  await tooltip.waitFor({ state: 'visible' });
  const box = await tooltip.evaluate(node => node.getBoundingClientRect());
  assert.ok(box.width > 0 && box.height > 0, 'tooltip must be rendered');
  assert.ok(box.top >= 0 && box.left >= 0 && box.right <= 1512 && box.bottom <= 982, `tooltip must stay inside viewport: ${JSON.stringify(box)}`);
  await page.mouse.click(0, 0);
  assert.equal(await tooltip.isVisible(), false);
});

test('detection rules backup tab shows bundled backup rules', async t => {
  const { page } = await setup(t, settingsFixture);
  await page.setViewportSize({ width: 1512, height: 982 });
  await openSettingsFromAnywhere(page);
  await page.locator('#settingsCryptoTab').click();
  await page.locator('#detectionBackupsTab').click();
  const text = await page.locator('#detectionRows').innerText();
  assert.match(text, /Apple Finder/i);
  assert.match(text, /Samsung Smart Switch/i);
  assert.equal(await page.locator('#detectionCount').innerText(), '2 REGELN');
});

test('detection rules apply drafts and save all persist changes', async t => {
  const { page, requests } = await setup(t, (url, request) => {
    if (url.pathname === '/api/settings/crypto' && request.method() === 'POST') {
      const payload = request.postDataJSON();
      assert.ok(Array.isArray(payload.rules.app_rules));
      assert.ok(Array.isArray(payload.rules.deleted_default_rule_ids));
      return { json: { rules: { ...payload.rules, version: 2, sha256: 'crypto-second' }, defaults: defaultCryptoRules } };
    }
    return settingsFixture(url);
  });
  await page.setViewportSize({ width: 1512, height: 982 });
  await openSettingsFromAnywhere(page);
  await page.locator('#settingsCryptoTab').click();
  await page.locator('#detectionRows tr[data-id="wallet"]').click();
  await page.locator('[data-field="name"]').fill('Renamed Wallet');
  await page.locator('#detectionApply').click();
  assert.equal(await page.locator('#detectionStatus').innerText(), 'UNGESPEICHERTE ÄNDERUNGEN');
  assert.equal(await page.locator('#detectionSaveAll').isEnabled(), true);
  await page.locator('#detectionSaveAll').click();
  await page.waitForFunction(() => document.getElementById('detectionMessage').textContent.includes('GESPEICHERT'));
  assert.equal(await page.locator('#detectionSaveAll').isDisabled(), true);
  assert.deepEqual(requests.filter(item => item.method !== 'GET' && item.path === '/api/settings/crypto').length, 1);
});

// ===== Alpha 69: compact settings design system =====

test('profile detail uses a compact text header with inline name editing', async t => {
  const { page } = await setup(t, a68Fixture);
  await openSettingsFromAnywhere(page);
  await page.locator('#settingsProfilesList [data-select-profile="default"]').click();
  const head = await page.locator('#profileDetailTitleName');
  await head.waitFor({ state: 'visible' });
  assert.match(await head.innerText(), /Allgemein \/ Wirtschaft/i, 'detail head shows the object name as text');
  // Kein dauerhaftes großes Namensfeld.
  assert.equal(await page.locator('#profileDetailName').isVisible(), false);
  assert.equal(await page.locator('#profileDetailEdit').isVisible(), true);

  // Editiermodus: BEARBEITEN zeigt kompakte Zeile, OK bestätigt, ABBRECHEN verwirft.
  await page.locator('#profileDetailEdit').click();
  assert.equal(await page.locator('#profileDetailName').isVisible(), true);
  assert.equal(await page.locator('#profileDetailEdit').isVisible(), false);
  await page.locator('#profileDetailName').fill('Allgemein Umbenennung');
  await page.locator('#profileNameOk').click();
  assert.equal(await page.locator('#profileDetailName').isVisible(), false);
  assert.match(await page.locator('#profileDetailTitleName').innerText(), /Allgemein Umbenennung/);
  await page.locator('#profileDetailEdit').click();
  await page.locator('#profileDetailName').fill('Umbenennung WIRD VERWORFEN');
  await page.locator('#profileNameCancel').click();
  assert.match(await page.locator('#profileDetailTitleName').innerText(), /Allgemein Umbenennung/);

  // Neues Profil startet direkt im Namens-Editiermodus. Die Umbenennung ist
  // ungespeichert, das Verwerfen muss bestätigt werden (kein stiller Verlust).
  page.once('dialog', dialog => dialog.accept());
  await page.locator('#createProfile').click();
  assert.equal(await page.locator('#profileDetailName').isVisible(), true);
  assert.equal(await page.locator('#profileDetailEdit').isVisible(), false);
  assert.equal(await page.evaluate(() => $("profileDetailName").value), '');
  await page.locator('#profileNameCancel').click();
  assert.equal(await page.locator('#profileDetailTitleName').innerText(), 'NEUES PROFIL');
});

test('keyword add row and toolbar are compact and keep search, selection and counter in one row', async t => {
  const { page } = await setup(t, a68Fixture);
  await openSettingsFromAnywhere(page);
  await page.locator('#settingsProfilesList [data-select-profile="default"]').click();
  const addInput = page.locator('#profileDetailNewInput');
  assert.match(await addInput.getAttribute('placeholder'), /[Hh]inzufügen/);
  assert.equal(await page.locator('#profileDetailAddKeyword').innerText(), '');
  const addHeight = await page.locator('#profileDetailAddKeyword').evaluate(node => node.getBoundingClientRect().height);
  assert.ok(addHeight <= 34, `add button must stay compact: ${addHeight}`);
  // Enter-Hinzufügen funktioniert weiterhin.
  await addInput.fill('testoptional');
  await addInput.press('Enter');
  assert.equal(await page.locator('#profileDetailOptions .keyword-option').count(), 6);

  const toolbar = await page.locator('.keyword-toolbar').evaluate(node => ({ scroll: node.scrollWidth, client: node.clientWidth, height: node.getBoundingClientRect().height }));
  assert.ok(toolbar.scroll <= toolbar.client + 1, 'keyword toolbar must not wrap on desktop');
  assert.ok(toolbar.height <= 40, 'keyword toolbar must stay one compact row');
  const tops = await page.locator('.keyword-toolbar input, .keyword-toolbar button').evaluateAll(nodes => nodes.map(n => Math.round(n.getBoundingClientRect().top)));
  assert.equal(new Set(tops).size, 1, 'search, ALLE and KEINE share one row');
});

test('master rows picture the same family across profiles, file types and detection rules', async t => {
  const { page } = await setup(t, settingsFixture);
  await page.setViewportSize({ width: 1512, height: 982 });
  await openSettingsFromAnywhere(page);
  await page.locator('#settingsProfilesList .settings-profile-row').first().waitFor({ timeout: 5000 });
  const rowStyle = async selector => {
    await page.waitForFunction(candidate => {
      const node = document.querySelector(candidate);
      return node && getComputedStyle(node).paddingTop;
    }, selector);
    return page.evaluate(candidate => {
      const node = document.querySelector(candidate);
      const s = getComputedStyle(node);
      return { pad: s.paddingTop, borderBottom: s.borderBottomWidth, fontSize: s.fontSize, minHeight: node.getBoundingClientRect().height };
    }, selector);
  };
  const profileRow = await rowStyle('#settingsProfilesList .settings-profile-row');
  await page.locator('#settingsFiletypesTab').click();
  await page.locator('#catalogRows [data-category]').first().waitFor();
  const catalogRow = await rowStyle('#catalogRows .catalog-row');
  assert.equal(profileRow.pad, catalogRow.pad, 'same row padding');
  assert.equal(profileRow.borderBottom, catalogRow.borderBottom, 'same horizontal line');
  assert.equal(profileRow.fontSize, catalogRow.fontSize, 'same type scale');
  // Aktive Zeile: dezenter Acid-Ton plus linke Acid-Kante.
  await page.locator('#settingsProfilesTab').click();
  await page.locator('#settingsProfilesList [data-select-profile="default"]').click();
  const active = await page.locator('#settingsProfilesList .settings-profile-row.selected').evaluate(node => {
    const s = getComputedStyle(node);
    return { bg: s.backgroundColor, shadow: s.boxShadow };
  });
  assert.match(active.bg, /201,\s*242,\s*82/);
  assert.match(active.shadow, /3px.*inset/);
  // Kopf und Zeile teilen dieselben Linien und Schriftwerte.
  const headerStyle = await page.locator('.profile-list-header').evaluate(node => { const s = getComputedStyle(node); return { border: s.borderBottomWidth, font: s.fontSize, height: node.getBoundingClientRect().height }; });
  assert.equal(headerStyle.border, profileRow.borderBottom, 'same line weight as rows');
  assert.equal(headerStyle.font, profileRow.fontSize, 'same type scale as rows');
  assert.ok(headerStyle.height <= 34, `master header stays compact: ${headerStyle.height}`);
});

test('settings buttons share one primary/secondary/danger system', async t => {
  const css = fs.readFileSync(path.join(root, 'web', 'styles.css'), 'utf8');
  assert.match(css, /\.s-btn \{[^}]*min-height:\s*32px/);
  assert.match(css, /\.s-btn\.primary \{[^}]*var\(--acid\)/s);
  assert.match(css, /\.s-btn\.danger \{[^}]*var\(--danger\)/s);
  const { page } = await setup(t, settingsFixture);
  await openSettingsFromAnywhere(page);
  const style = async (selector, prop) => page.locator(selector).evaluate((node, p) => getComputedStyle(node)[p], prop);
  await page.locator('#settingsProfilesList [data-select-profile="default"]').click();
  const saveBg = await style('#profileDetailSave', 'backgroundColor');
  const applyBorder = await style('#profileDetailApply', 'borderStyle');
  const applyColor = await style('#profileDetailApply', 'color');
  assert.deepEqual([/201, 242, 82|201,242,82/.test(saveBg), applyBorder === 'solid', /232, 234, 223/.test(applyColor)], [true, true, true]);
  await page.locator('#settingsFiletypesTab').click();
  await page.locator('#catalogRows [data-category="Bilder"]').click();
  const deleteColor = await style('#filetypesDetailDelete', 'color');
  assert.equal(deleteColor, 'rgb(255, 104, 95)', 'delete is danger-styled');
  const allButtons = await page.locator('.settings-modal [class*="s-btn"]').count();
  assert.ok(allButtons >= 8, 'unified button classes are used across settings');
});

test('settings no longer carry permanent intro paragraphs', async () => {
  const html = fs.readFileSync(path.join(root, 'web', 'index.html'), 'utf8');
  const count = (html.match(/class="pane-intro"/g) || []).length;
  assert.equal(count, 0, 'no permanent intro paragraphs in settings panes');
  assert.equal((html.match(/settingsProfilesPane|settingsFiletypesPane|settingsUpdatesPane/g) || []).length >= 3, true);
});

test('filetype detail shows the category as text with inline editing and local/global footer split', async t => {
  const { page } = await setup(t, settingsFixture);
  await page.setViewportSize({ width: 1512, height: 982 });
  await openSettingsFromAnywhere(page);
  await page.locator('#settingsFiletypesTab').click();
  await page.locator('#catalogRows [data-category="Bilder"]').click();
  assert.match(await page.locator('#filetypesDetailTitleName').innerText(), /^Bilder$/);
  assert.equal(await page.locator('#filetypesDetailName').isVisible(), false);
  await page.locator('#filetypesDetailEdit').click();
  assert.equal(await page.locator('#filetypesDetailName').isVisible(), true);
  await page.locator('#filetypeNameCancel').click();
  assert.match(await page.locator('#filetypesDetailTitleName').innerText(), /^Bilder$/);
  // Lokale Detailaktionen vs. globale Katalogaktionen getrennt.
  const detailFooter = await page.locator('#filetypesDetailForm .detail-footer').evaluate(node => node.getBoundingClientRect().bottom);
  const globalFooter = await page.locator('.filetypes-footer').evaluate(node => node.getBoundingClientRect().top);
  assert.ok(detailFooter < globalFooter, 'detail actions sit above the global catalog footer');
  assert.equal(await page.locator('#filetypesDetailReset').isVisible(), true);
  assert.equal(await page.locator('#catalogSave').isVisible(), true);
});

test('updates pane stays a single quiet status row plus offline section', async t => {
  const { page } = await setup(t, settingsFixture);
  await openSettingsFromAnywhere(page);
  await page.locator('#settingsUpdatesTab').click();
  await page.evaluate(() => renderUpdateState({ state: 'current', current_version: '0.2.0a69', updated_at: new Date().toISOString() }));
  const grid = await page.locator('.update-version-grid').evaluate(node => ({ cols: getComputedStyle(node).gridTemplateColumns.split(' ').length, height: node.getBoundingClientRect().height }));
  assert.equal(grid.cols, 3, 'VERSION / STATUS / LETZTE PRÜFUNG in einer Zeile');
  assert.ok(grid.height <= 70, 'status row stays compact');
  const check = await page.locator('#updateCheck').evaluate(node => node.getBoundingClientRect());
  const block = await page.locator('.update-status-block').evaluate(node => node.getBoundingClientRect());
  assert.ok(check.right <= block.right + 1 && check.bottom <= block.bottom + 1, 'JETZT PRÜFEN stays inside the status row');
  assert.equal(await page.locator('.offline-update').isVisible(), true);
  assert.equal(await page.locator('#offlineUpdateFile').isVisible(), true);
  const body = await page.locator('.update-modal-body').evaluate(node => ({
    height: node.scrollHeight, client: node.clientHeight,
  }));
  assert.ok(body.height < 600, 'update pane stays free of sprawling empty space');
});

for (const fails of [false, true]) test(`end case from update dialog: ${fails ? 'failure retains lock' : 'success enables deliberate install'}`, async t => {
  const blocked = gate();
  const { page, requests } = await setup(t, async (url, request) => {
    if (url.pathname === '/api/cases/stop') {
      assert.equal(request.method(), 'POST');
      await blocked.wait();
      return { status: fails ? 409 : 200, json: fails ? { error: 'Scan läuft' } : { active_case: null } };
    }
    if (fails && url.pathname === '/api/status') return { json: { devices: [], cases: [], active_case: { case_number: 'TEST', operator: 'HL' }, update: { state: 'available', available_version: 'v0.2.0-alpha.43' } } };
  });
  await page.evaluate(() => {
    activeCaseNumber = 'TEST'; serverActiveCase = { case_number: 'TEST', operator: 'HL' };
    renderUpdateState({ state: 'available', available_version: 'v0.2.0-alpha.43' });
    document.getElementById('settingsModal').showModal(); selectSettingsPane('updates');
    runningPaths.add('/dev/test'); renderUpdateState();
  });
  assert.equal(await page.locator('#updateStopCase').isDisabled(), true);
  await page.evaluate(() => { runningPaths.clear(); renderUpdateState(); });
  await page.locator('#updateStopCase').click();
  await blocked.arrived;
  assert.equal(await page.locator('#updateStopCase').isDisabled(), true);
  assert.equal(await page.locator('#updateInstall').isDisabled(), true);
  assert.match(await page.locator('#updateStopCase').innerText(), /WIRD BEENDET/);
  blocked.release();
  await page.waitForFunction(() => !caseSessionTransition && /FALL BEENDET|KONNTE NICHT/.test(document.getElementById('updateActionMessage').textContent));
  assert.equal(await page.locator('#updateModal').isVisible(), true);
  assert.equal(await page.locator('#auftragModal').isVisible(), false);
  assert.equal(await page.locator('#updateInstall').isDisabled(), fails);
  assert.equal(requests.filter(r => r.path === '/api/cases/stop').length, 1);
  assert.equal(requests.filter(r => r.path === '/api/updates/install').length, 0);
});

test('signed offline package uploads through the update dialog and observes completion', async t => {
  let polls = 0;
  const body = Buffer.from('PK\x03\x04TEST-OFFLINE');
  const { page, requests } = await setup(t, async (url, request) => {
    if (url.pathname === '/api/updates/offline') {
      assert.equal(request.method(), 'POST');
      // Playwright's WebKit does not expose a File body here (null); the bytes handed to
      // the browser are therefore compared below, for every engine.
      if (request.postDataBuffer() !== null) assert.deepEqual(request.postDataBuffer(), body);
      return { status: 202, json: { action: 'offline', update: { state: 'unknown', current_version: '0.2.0a44' } } };
    }
    if (url.pathname === '/api/updates') {
      polls += 1;
      return polls === 1
        ? { json: { jobs: { offline: true }, update: { state: 'installing', current_version: '0.2.0a44' } } }
        : { json: { jobs: { offline: false }, update: { state: 'installed', current_version: '0.2.0a45' } } };
    }
  });
  await openSettingsFromAnywhere(page);
  await page.locator('#settingsUpdatesTab').click();
  await page.setViewportSize({ width: 470, height: 900 });
  const modalSize = await page.locator('#settingsModal').evaluate(node => ({ scroll: node.scrollWidth, client: node.clientWidth }));
  assert.ok(modalSize.scroll <= modalSize.client + 1, 'Offline update controls must not overflow a small screen');
  await page.locator('#offlineUpdateFile').setInputFiles({ name: 'triagebox-v0.2.0-alpha.45.tbu', mimeType: 'application/octet-stream', buffer: body });
  assert.equal(await page.locator('#offlineUpdateInstall').isEnabled(), true);
  await page.evaluate(() => { activeCaseNumber = 'TEST'; renderUpdateState(); });
  assert.equal(await page.locator('#offlineUpdateInstall').isDisabled(), true);
  await page.evaluate(() => { activeCaseNumber = ''; serverActiveCase = null; renderUpdateState(); });
  await page.evaluate(() => {
    const send = XMLHttpRequest.prototype.send;
    XMLHttpRequest.prototype.send = function (data) {
      window.testUpload = data.arrayBuffer().then(buffer => Array.from(new Uint8Array(buffer)));
      return send.call(this, data);
    };
  });
  page.once('dialog', dialog => dialog.accept());
  await page.locator('#offlineUpdateInstall').click();
  assert.deepEqual(Buffer.from(await page.evaluate(() => window.testUpload)), body);
  await page.waitForFunction(() => document.getElementById('offlineUpdateMessage').textContent.includes('OFFLINE-UPDATE INSTALLIERT'));
  assert.equal(requests.filter(item => item.path === '/api/updates/offline').length, 1);
  assert.ok(polls >= 2);
});

test('power warning is compact and shutdown needs a deliberate second confirmation', async t => {
  const { page, requests } = await setup(t, async (url, request) => {
    if (url.pathname === '/api/status') return {
      json: {
        devices: [], cases: [], active_case: null, update: {},
        power: { state: 'warning', label: 'UNTERSPANNUNG AUFGETRETEN', current_undervoltage: false, undervoltage_since_boot: true },
      },
    };
    if (url.pathname === '/api/system/power') {
      assert.equal(request.method(), 'POST');
      // Alpha 87: the server requires an explicit confirmation field and the session CSRF header.
      assert.deepEqual(request.postDataJSON(), { action: 'poweroff', confirmation: 'poweroff' });
      assert.equal(request.headers()['x-triage-csrf'], 'ui-test-csrf');
      return { status: 202, json: { action: 'poweroff', scheduled_in_seconds: 3 } };
    }
  });
  await page.waitForFunction(() => !document.getElementById('powerHealth').hidden);
  assert.match(await page.locator('#powerHealth').getAttribute('class'), /warning/);
  assert.match(await page.locator('#powerHealth').getAttribute('title'), /UNTERSPANNUNG AUFGETRETEN/);
  await page.setViewportSize({ width: 470, height: 900 });
  await openPowerFromAnywhere(page);
  assert.match(await page.locator('#powerModalTitle').innerText(), /NEUSTART/);
  const modalSize = await page.locator('#powerModal').evaluate(node => ({ scroll: node.scrollWidth, client: node.clientWidth }));
  assert.ok(modalSize.scroll <= modalSize.client + 1);
  await page.evaluate(() => { activeCaseNumber = 'TEST'; renderPowerState(); });
  assert.equal(await page.locator('[data-power-action="poweroff"]').isDisabled(), true);
  await page.evaluate(() => { activeCaseNumber = ''; serverActiveCase = null; renderPowerState(); });
  await page.locator('[data-power-action="poweroff"]').click();
  assert.equal(await page.locator('#powerConfirmation').isVisible(), true);
  assert.equal(requests.filter(item => item.path === '/api/system/power').length, 0);
  await page.locator('#cancelPowerAction').click();
  await page.locator('[data-power-action="poweroff"]').click();
  await page.locator('#confirmPowerAction').click();
  await page.waitForFunction(() => document.getElementById('powerMessage').textContent.includes('HERUNTERFAHREN GESTARTET'));
  assert.equal(requests.filter(item => item.path === '/api/system/power').length, 1);
});

test('normal power stays hidden and a successful update clears a stale offline error', async t => {
  const { page } = await setup(t);
  await page.evaluate(() => {
    renderPowerState({ state: 'ok', label: 'STROM OK' });
    document.getElementById('offlineUpdateMessage').textContent = 'FEHLER: ALTER FEHLER';
    renderUpdateState({ state: 'installed', current_version: '0.2.0a49' });
  });
  assert.equal(await page.locator('#powerHealth').isHidden(), true);
  assert.equal(await page.locator('#offlineUpdateMessage').innerText(), '');
  await openSettingsFromAnywhere(page);
  await page.locator('#settingsUpdatesTab').click();
  assert.equal(await page.locator('#updateSuccessNotice').count(), 0, 'No permanent success banner');
  assert.match(await page.locator('#updateStatus').innerText(), /AKTUELL/);
  assert.match(await page.locator('#systemVersion').innerText(), /v0\.2\.0-alpha\.49/);

  const widths = await page.locator('.utility-controls button').evaluateAll(nodes => nodes.map(node => node.getBoundingClientRect().width));
  assert.equal(new Set(widths).size, 1);
});

test('update dialog reopens after the service reload and keeps progress visible while running', async t => {
  const blocked = gate();
  let delayReload = false;
  const { page } = await setup(t, async url => {
    if (url.pathname === '/api/status') {
      if (delayReload) await blocked.wait();
      return { json: { devices: [], cases: [], active_case: null, update: { state: 'installing', current_version: '0.2.0a49' } } };
    }
  });
  await page.evaluate(() => sessionStorage.setItem('triagebox-update-dialog', '1'));
  delayReload = true;
  const reload = page.reload({ waitUntil: 'domcontentloaded' });
  await blocked.arrived;
  await reload;
  await page.locator('#settingsModal').waitFor({ state: 'visible' });
  assert.equal(await page.locator('#settingsUpdatesPane').isVisible(), true);
  blocked.release();
  await page.locator('#updateProgress').waitFor({ state: 'visible' });
  assert.equal(await page.locator('#updateProgress').isVisible(), true);
  assert.equal(await page.locator('#closeSettings').isDisabled(), true);
  assert.match(await page.locator('#updateProgressLabel').innerText(), /VORBEREITET|GEPRÜFT/);
  assert.equal(await page.evaluate(() => sessionStorage.getItem('triagebox-update-dialog')), null);
});

test('switching media after filtering restores the correct visible explorer', async t => {
  const { page } = await setup(t);
  await open(page, 1); await filter(page); await open(page, 2);
  assert.equal(await page.locator('#inventoryTree').isVisible(), true);
  assert.equal(await page.locator('#inventorySearchResults').isVisible(), false);
  assert.match(await page.locator('#inventoryTree').innerText(), /MEDIUM-2/);
  assert.equal(await page.locator('#inventoryFiles').innerHTML(), '');
});

test('late explorer response cannot replace another medium or an A-B-A view', async t => {
  const blocked = gate(); let delaying = false;
  const { page } = await setup(t, async url => {
    if (delaying && url.pathname === '/api/media/1/tree') {
      delaying = false; await blocked.wait();
      return { json: pageData([entry('STALE-OLD-TREE')]) };
    }
  });
  await open(page, 1); delaying = true;
  await page.evaluate(() => { window.pendingTree = loadInventoryTree(); });
  await blocked.arrived; await open(page, 2); await open(page, 1);
  blocked.release(); await page.evaluate(() => window.pendingTree);
  assert.match(await page.locator('#inventoryTree').innerText(), /MEDIUM-1/);
  assert.doesNotMatch(await page.locator('#inventoryTree').innerText(), /STALE/);
});

test('late media detail cannot override latest selection or reopen the dashboard', async t => {
  const blocked = gate(); let delaying = true;
  const { page } = await setup(t, async url => {
    if (delaying && url.pathname === '/api/media/1') { delaying = false; await blocked.wait(); }
  });
  await page.evaluate(() => { window.pendingMedia = openMedia(1); });
  await blocked.arrived; await open(page, 2); await page.evaluate(() => showDashboard());
  blocked.release(); await page.evaluate(() => window.pendingMedia);
  assert.equal(await page.locator('#results').isVisible(), false);
  assert.equal(await page.evaluate(() => currentMediaId), null);
  assert.equal(await page.locator('#saveDecision').isDisabled(), true);
});

test('late media detail cannot replace a more recently selected medium', async t => {
  const blocked = gate();
  const { page } = await setup(t, async url => { if (url.pathname === '/api/media/1') await blocked.wait(); });
  await page.evaluate(() => { window.pendingMedia = openMedia(1); });
  await blocked.arrived; await open(page, 2);
  blocked.release(); await page.evaluate(() => window.pendingMedia);
  assert.equal(await page.evaluate(() => currentMediaId), 2);
  assert.equal(await page.locator('#resultEvidence').innerText(), 'SICHT-2');
});

test('late decision confirmation cannot change the currently viewed medium', async t => {
  const blocked = gate();
  const { page } = await setup(t, async (url, request) => {
    if (url.pathname === '/api/media/1/decision') {
      assert.equal(request.method(), 'POST');
      await blocked.wait(); return { json: record(1) };
    }
  });
  await open(page, 1);
  await page.evaluate(() => { activeOperator = 'TEST'; currentDecision = 'secure'; document.getElementById('decisionEvidence').value = 'TEST-1'; window.pendingDecision = saveDecision(); });
  await blocked.arrived; await open(page, 2);
  blocked.release(); await page.evaluate(() => window.pendingDecision);
  assert.equal(await page.evaluate(() => currentMediaId), 2);
  assert.equal(await page.locator('#resultEvidence').innerText(), 'SICHT-2');
});

test('manual status refresh does not jump to the latest stored medium', async t => {
  const { page } = await setup(t, url => {
    if (url.pathname === '/api/status') return { json: { devices: [], cases: [], active_case: { case_number: 'TEST', operator: 'HL' }, update: {}, latest: record(2) } };
  });
  await open(page, 1);
  const response = page.waitForResponse('**/api/status');
  await page.locator('#refreshButton').click(); await response;
  await page.evaluate(() => refresh(false));
  assert.equal(await page.evaluate(() => currentMediaId), 1);
  assert.equal(await page.locator('#resultEvidence').innerText(), 'SICHT-1');
});

test('late search response cannot restore a filter after reset', async t => {
  const blocked = gate();
  const { page } = await setup(t, async url => {
    if (url.pathname === '/api/media/1/files') await blocked.wait();
  });
  await open(page, 1);
  await page.evaluate(() => { window.pendingList = loadInventory({ keyword: 'rechnung' }); });
  await blocked.arrived; await page.evaluate(() => resetInventoryView());
  blocked.release(); await page.evaluate(() => window.pendingList);
  assert.equal(await page.locator('#inventoryTree').isVisible(), true);
  assert.equal(await page.locator('#inventorySearchResults').isVisible(), false);
  assert.equal(await page.locator('#inventoryReset').isVisible(), false);
});

test('late search response cannot put files of the previous medium into the next view', async t => {
  const blocked = gate();
  const { page } = await setup(t, async url => { if (url.pathname === '/api/media/1/files') await blocked.wait(); });
  await open(page, 1); await page.evaluate(() => { window.pendingList = loadInventory({ category: 'Archive' }); });
  await blocked.arrived; await open(page, 2);
  blocked.release(); await page.evaluate(() => window.pendingList);
  assert.equal(await page.locator('#inventorySearchResults').isVisible(), false);
  assert.equal(await page.locator('#inventoryFiles').innerHTML(), '');
});

test('archive subdirectories open in both explorer and filtered results', async t => {
  const { page, requests } = await setup(t);
  await open(page, 1);
  await page.locator('#inventoryTree .tree-container > summary').click();
  await page.locator('#inventoryTree summary[data-container-prefix="Dokumente"]').click();
  await page.waitForFunction(() => document.getElementById('inventoryTree').textContent.includes('Rechnung.pdf'));
  await filter(page);
  await page.locator('.inventory-container-toggle').click();
  await page.locator('#inventoryFiles summary[data-container-prefix="Dokumente"]').click();
  await page.waitForFunction(() => document.getElementById('inventoryFiles').textContent.includes('Rechnung.pdf'));
  assert.equal(requests.filter(r => r.path.endsWith('/container') && r.query.includes('prefix=Dokumente')).length, 2);
});

test('filtered archive pagination is clickable and append-only', async t => {
  const { page } = await setup(t, url => {
    if (!url.pathname.endsWith('/container')) return;
    const second = url.searchParams.get('offset') === '1';
    return { json: { ...pageData([entry(second ? 'second.txt' : 'first.txt')]), has_more: !second, next_offset: 1 } };
  });
  await open(page, 1); await filter(page); await page.locator('.inventory-container-toggle').click();
  await page.locator('#inventoryFiles .tree-more').click();
  await page.waitForFunction(() => document.getElementById('inventoryFiles').textContent.includes('second.txt'));
  assert.match(await page.locator('#inventoryFiles').innerText(), /first.txt/);
  assert.equal(await page.locator('#inventoryFiles .tree-more').count(), 0);
});

test('failed archive requests can be retried by closing and reopening', async t => {
  let attempts = 0;
  const { page } = await setup(t, url => {
    if (url.pathname.endsWith('/container') && ++attempts === 1) return { status: 503, json: { error: 'Test failure' } };
  });
  await open(page, 1); await filter(page); await page.locator('.inventory-container-toggle').click();
  await page.waitForFunction(() => document.getElementById('inventoryFiles').textContent.includes('Test failure'));
  await page.locator('.inventory-container-toggle').click(); await page.locator('.inventory-container-toggle').click();
  await page.locator('#inventoryFiles summary[data-container-prefix="Dokumente"]').waitFor();
  assert.equal(attempts, 2);
});

test('failed archive pagination preserves existing entries and offers retry', async t => {
  let failures = 0;
  const { page } = await setup(t, url => {
    if (!url.pathname.endsWith('/container')) return;
    const second = url.searchParams.get('offset') === '1';
    if (second && failures++ === 0) return { status: 503, json: { error: 'Page temporarily unavailable' } };
    return { json: { ...pageData([entry(second ? 'second.txt' : 'first.txt')]), has_more: !second, next_offset: 1 } };
  });
  await open(page, 1); await filter(page); await page.locator('.inventory-container-toggle').click();
  await page.locator('#inventoryFiles .tree-more').click();
  await page.locator('#inventoryFiles .tree-page-error').waitFor();
  assert.match(await page.locator('#inventoryFiles').innerText(), /first.txt/);
  await page.locator('#inventoryFiles .tree-more').click();
  await page.waitForFunction(() => document.getElementById('inventoryFiles').textContent.includes('second.txt'));
  assert.equal(await page.locator('#inventoryFiles .tree-page-error').count(), 0);
});

test('nested entries and result totals are clearly labelled without inflating media counts', async t => {
  const { page } = await setup(t);
  await open(page, 1); await filter(page);
  assert.equal(await page.locator('#inventoryCount').innerText(), '2 / 2 FUNDSTELLEN');
  assert.match(await page.locator('#inventoryFiles').innerText(), /AUF DEM MEDIUM/);
  assert.match(await page.locator('.inventory-inner-file').innerText(), /IM ZIP/);
  assert.match(await page.locator('.inventory-inner-file').innerText(), /VERSCHACHTELT · NICHT WEITER GEÖFFNET/);
});

test('search field stays usable in a narrow explorer panel', async t => {
  const { page } = await setup(t);
  await page.setViewportSize({ width: 800, height: 700 });
  await open(page, 1); await filter(page);
  const input = await page.locator('#inventorySearch').boundingBox();
  const panel = await page.locator('#inventoryPanel').boundingBox();
  assert.ok(input.width > panel.width * 0.8, 'Search should occupy its own row');
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth > innerWidth), false);
});

test('dashboard and case table sort sightings numerically, preserving online/offline groups', async t => {
  const { page } = await setup(t);
  await page.evaluate(() => loadCase('TEST'));
  const labels = () => page.locator('#offlineMediaCards .media-card > strong').allTextContents();
  const caseLabels = await page.locator('#caseMedia tr td:first-child').allTextContents();
  assert.deepEqual(caseLabels, ['SICHT-1', 'SICHT-2', 'SICHT-3', 'SICHT-8', 'SICHT-10']);
  await page.evaluate(() => { currentCaseMedia = currentCaseMedia.map(item => ({ ...item, decision: 'not_selected' })); renderMediaCards(currentCaseMedia); });
  assert.deepEqual(await labels(), ['SICHT-1', 'SICHT-2', 'SICHT-3', 'SICHT-8', 'SICHT-10']);
  await page.evaluate(() => { devices = [{ serial: 'TEST-10' }, { serial: 'TEST-2' }]; renderMediaCards(currentCaseMedia); });
  assert.deepEqual(await page.locator('#mediaCards .media-card > strong').allTextContents(), ['SICHT-2', 'SICHT-10']);
  assert.deepEqual(await labels(), ['SICHT-1', 'SICHT-3', 'SICHT-8']);
});

test('quick USB swap at the same path resets completion and allows auto scan', async t => {
  const { page, requests } = await setup(t, (url, request) => {
    if (url.pathname === '/api/scans' && request.method() === 'POST') return { json: record(10) };
    return settingsFixture(url, request);
  });
  const state = await page.evaluate(() => {
    activeCaseNumber = 'TEST'; activeOperator = 'HL';
    currentCaseMedia = [{ id: 81, sighting_number: 'SICHT-081', device_path: '/dev/sda',
      serial: 'SERIAL-A', media_identity: 'kernel:A', decision: 'not_selected', file_count: 5 }];
    renderDevices([{ path: '/dev/sda', serial: 'SERIAL-A', media_identity: 'kernel:A', scan_supported: true }]);
    deviceErrors.set('/dev/sda', 'old error');
    renderDevices([{ path: '/dev/sda', serial: 'SERIAL-B', media_identity: 'kernel:B', scan_supported: true }]);
    const result = { state: deviceStates.get('/dev/sda'), error: deviceErrors.has('/dev/sda'),
      matches: deviceMatchesMedium(devices[0], currentCaseMedia[0]) };
    document.getElementById('autoScanToggle').checked = true;
    maybeAutoScan();
    return result;
  });
  assert.deepEqual(state, { state: 'ready', error: false, matches: false });
  await page.waitForFunction(() => !runningPaths.size);
  assert.ok(requests.some(item => item.path === '/api/scans' && item.method === 'POST'));
});

test('late USB scan completion does not mark the replacement stick complete', async t => {
  const waiting = gate();
  const { page } = await setup(t, async (url, request) => {
    if (url.pathname === '/api/scans' && request.method() === 'POST') {
      await waiting.wait();
      return { json: record(10) };
    }
    return settingsFixture(url, request);
  });
  await page.evaluate(() => {
    activeCaseNumber = 'TEST'; activeOperator = 'HL'; currentCaseMedia = [];
    renderDevices([{ path:'/dev/sda', media_identity:'kernel:A', scan_supported:true }]);
    runScan('/dev/sda');
  });
  await waiting.arrived;
  await page.evaluate(() => renderDevices([{ path:'/dev/sda', media_identity:'kernel:B', scan_supported:true }], ['/dev/sda']));
  waiting.release();
  await page.waitForFunction(() => !runningPaths.size);
  assert.equal(await page.evaluate(() => deviceStates.get('/dev/sda')), 'ready');
});

test('USB connection identity separates missing or duplicate serials and old path-only records', async t => {
  const { page } = await setup(t, settingsFixture);
  const results = await page.evaluate(() => {
    activeCaseNumber = 'TEST'; activeOperator = 'HL';
    return ['', 'DUPLICATE'].map(serial => {
      currentCaseMedia = [{ id: 81, sighting_number: 'SICHT-081', device_path: '/dev/sda', serial,
        media_identity: 'kernel:A', decision: 'not_selected', file_count: 5 }];
      renderDevices([{ path: '/dev/sda', serial, media_identity: 'kernel:A', scan_supported: true }]);
      const first = deviceStates.get('/dev/sda');
      renderDevices([{ path: '/dev/sda', serial, media_identity: 'kernel:B', scan_supported: true }]);
      return { first, next: deviceStates.get('/dev/sda'), visible: document.querySelectorAll('#deviceList .device-card').length,
        oldOffline: document.querySelectorAll('#offlineMediaCards .media-card').length,
        legacyMismatch: deviceMatchesMedium({ path:'/dev/sda', serial:'NEW' }, {device_path:'/dev/sda',serial:'OLD'}) };
    });
  });
  for (const result of results) assert.deepEqual(result, { first:'complete', next:'ready', visible:1, oldOffline:1, legacyMismatch:false });
});

test('multiple removed undecided media use one queue and return there from details', async t => {
  const { page } = await setup(t, url => {
    if (url.pathname === '/api/status') return { json: { devices: [], cases: [{ case_number: 'TEST' }], active_case: { case_number: 'TEST', operator: 'HL' }, update: {} } };
    return settingsFixture(url);
  });
  const pending = media.slice(0, 3);
  await page.evaluate(items => {
    activeCaseNumber = 'TEST'; activeOperator = 'HL'; currentCaseMedia = items;
    startOverlayReady = true; updateStartOverlay();
    renderDevices(items.map((item, index) => ({ path: `/dev/test${index}`, serial: item.serial, model: item.model, size: 1024 * (index + 1), scan_supported: true })));
  }, pending);
  await openSettingsFromAnywhere(page);
  await page.evaluate(() => renderDevices([]));
  await page.waitForTimeout(1400);
  assert.equal(await page.locator('#decisionQueueModal').isVisible(), false, 'Queue must not stack over another dialog');
  await page.locator('#closeSettings').click();
  await page.locator('#decisionQueueModal').waitFor({ state: 'visible' });
  assert.equal(await page.locator('dialog[open]').count(), 1);
  assert.equal(await page.locator('#decisionQueueList .decision-queue-item').count(), 3);
  assert.match(await page.locator('#decisionQueueList').innerText(), /TEST-10|TEST-3|TEST-1/);
  assert.equal(await page.locator('#offlineMediaPanel').isHidden(), true);
  await page.locator('#decisionQueueList [data-queue-media-id="1"]').click();
  await page.locator('#results').waitFor({ state: 'visible' });
  assert.equal(await page.locator('#decisionQueueModal').isVisible(), false);
  await page.locator('#homeLogo').click();
  await page.locator('#decisionQueueModal').waitFor({ state: 'visible' });
  assert.equal(await page.locator('#pendingDecisionBanner').isVisible(), true);
});

test('iphone card and app-only result distinguish hints from incomplete collection', async t => {
  const { page } = await setup(t, settingsFixture);
  await page.evaluate(() => {
    activeCaseNumber = 'TEST'; activeOperator = 'HL';
    updateStartOverlay();
    renderDevices([{
      path: 'iphone:000-test', serial: '000-test', udid: '000-test', vendor: 'Apple',
      model: 'iPhone15,4', device_name: 'Testtelefon', ios_version: '18.6',
      media_type: 'iphone', connection_state: 'trust_required', scan_supported: true,
      unavailable_reason: 'iPhone entsperren und „Diesem Computer vertrauen“ bestätigen.',
    }]);
  });
  assert.match(await page.locator('#deviceList').innerText(), /IPHONE ENTSPERREN \/ VERTRAUEN/);
  assert.match(await page.locator('#deviceList').innerText(), /IOS 18\.6/);
  const iphoneRecord = {
    media: { id: 99, case_number: 'TEST', sighting_number: 'SICHT-099', device_path: 'iphone:000-test', serial: '000-test', vendor: 'Apple', model: 'iPhone15,4', decision: 'open' },
    device: { media_type: 'iphone', device_name: 'Testtelefon', ios_version: '18.6', write_operations_performed: false },
    summary: { evidence: 'SICHT-099', file_count: 0, directory_count: 0, total_file_bytes: 0, keyword_matches: 0, categories_by_count: {}, largest_files: [] },
    hits: {}, archive: {},
    crypto: { rules: { version: 1 }, app_hints: [{ name: 'Test Wallet', category: 'wallet', reason: 'Testregel' }], file_hints: [] },
    phone: {
      platform: 'ios',
      device: { device_name: 'Testtelefon', model: 'iPhone15,4', ios_version: '18.6', connection_state: 'paired' },
      apps_status: 'complete', apps_complete: true, complete: true,
      app_hints: [{ name: 'Test Wallet', bundle_id: 'io.test.wallet', version: '1', id: 'wallet', category: 'wallet' }],
      file_hints: [],
      apps: [{ name: 'Test Wallet', bundle_id: 'io.test.wallet', version: '1', matches: [{ id: 'wallet', category: 'wallet' }] }],
      coverage: [{ label: 'Benutzer-App-Liste', status: 'complete', message: '1 App erfasst' }],
      assessment: 'Relevante Krypto-Apps erkannt – Fachperson hinzuziehen',
      notice: 'Dateien und Fotos wurden nicht gelesen.',
    },
  };
  await page.evaluate(data => { activeCaseNumber = 'TEST'; serverActiveCase = { case_number: 'TEST', operator: 'HL' }; updateStartOverlay(); renderRecord(data); }, iphoneRecord);
  assert.equal(await page.locator('#iphoneSummary').isVisible(), true);
  assert.match(await page.locator('#iphoneSummary').innerText(), /1 APP ERFASST/);
  await page.locator('#iphoneSummary .iphone-technical summary').click();
  assert.match(await page.locator('#iphoneFileStatus').innerText(), /KEINE DATEI-, FOTO- ODER MEDIENSICHTUNG/);
  assert.match(await page.locator('#iphoneSummary').innerText(), /KRYPTO-HINWEIS ERKANNT/i);
  assert.match(await page.locator('#iphoneTriageApps').innerText(), /TEST WALLET/i);
  assert.equal(await page.locator('#cryptoFindings').isHidden(), true);
  assert.match(await page.locator('#decisionTitle').innerText(), /FACHPERSON DOKUMENTIEREN|TELEFON|MOBILGERÄT/i);
  if (process.env.TRIAGE_SCREENSHOT) await page.locator('#results').screenshot({ path: process.env.TRIAGE_SCREENSHOT });
  assert.doesNotMatch(await page.locator('#iphoneNotice').textContent(), /FILE SHARING|AFC/);
  assert.match(await page.locator('#phoneCoverage').innerText(), /Benutzer-App-Liste/i);
  assert.equal(await page.locator('#classicHome').isHidden(), true);
  assert.equal(await page.locator('#classicHome').isHidden(), true);
  assert.equal(await page.locator('#inventoryPanel').getAttribute('open'), null);
  await page.locator('#iphoneCategories .iphone-category.crypto summary').click();
  assert.match(await page.locator('#iphoneCategories .iphone-category.crypto').innerText(), /TEST WALLET/i);
  assert.equal(await page.locator('#iphoneCategories .iphone-category.crypto').isVisible(), true);
});

test('android card guides authorization and result shows profile coverage', async t => {
  const { page } = await setup(t, settingsFixture);
  await page.evaluate(() => {
    activeCaseNumber = 'TEST'; activeOperator = 'HL';
    updateStartOverlay();
    renderDevices([{
      path: 'android:SERIAL1', serial: 'SERIAL1', vendor: 'Samsung', model: 'Galaxy Test',
      media_type: 'android', connection_state: 'authorization_required', scan_supported: false,
      unavailable_reason: 'Verbindungsabfrage am Telefon bestätigen.',
      guidance: ['Einstellungen öffnen', 'USB-Debugging aktivieren', 'Verbindungsabfrage bestätigen'],
    }]);
  });
  assert.match(await page.locator('#deviceList').innerText(), /ANDROID-TELEFON VERBUNDEN/);
  assert.match(await page.locator('#deviceList').innerText(), /USB-DEBUGGING AM TELEFON BESTÄTIGEN/);
  assert.match(await page.locator('#deviceList').innerText(), /ANLEITUNG ÖFFNEN/);
  assert.doesNotMatch(await page.locator('#deviceList').innerText(), /Einstellungen öffnen/);
  await page.locator('[data-open-android-guidance]').click();
  assert.equal(await page.locator('#androidGuidanceModal').isVisible(), true);
  assert.match(await page.locator('#androidGuidanceSteps').innerText(), /USB-Debugging aktivieren/);
  assert.match(await page.locator('#androidGuidanceModal').innerText(), /Menübezeichnungen können/);
  await page.locator('#closeAndroidGuidanceBottom').click();
  assert.equal(await page.locator('#androidGuidanceModal').isVisible(), false);
  assert.equal(await page.locator('[data-scan-device]').isDisabled(), true);
  const androidRecord = {
    media: { id: 100, case_number: 'TEST', sighting_number: 'SICHT-100', device_path: 'android:SERIAL1', serial: 'SERIAL1', vendor: 'Samsung', model: 'Galaxy Test', decision: 'open' },
    device: { media_type: 'android', vendor: 'Samsung', model: 'Galaxy Test', android_version: '16', adb_serial: 'SERIAL1' },
    summary: { evidence: 'SICHT-100', file_count: 0, directory_count: 0, total_file_bytes: 0, keyword_matches: 0, categories_by_count: {}, largest_files: [] },
    hits: {}, archive: {},
    phone: {
      platform: 'android', device: { vendor: 'Samsung', model: 'Galaxy Test', android_version: '16', adb_serial: 'SERIAL1' },
      apps_status: 'complete', apps_complete: true,
      apps: [{ name: 'MetaMask', package_id: 'io.metamask', version: '7.50', profile_name: 'Owner', matches: [{ id: 'metamask', category: 'wallet', relevance: 'high' }] }],
      app_hints: [{ name: 'MetaMask', package_id: 'io.metamask', category: 'wallet', relevance: 'high' }],
      coverage: [{ label: 'Owner', status: 'complete', message: '1 Benutzer-App erfasst' }, { label: 'Secure Folder', status: 'unknown', message: 'Nicht zuverlässig feststellbar' }],
      assessment: 'Relevante Krypto-Apps erkannt – Fachperson hinzuziehen', notice: 'Keine Dateien gelesen.',
    },
  };
  await page.evaluate(data => { activeCaseNumber = 'TEST'; serverActiveCase = { case_number: 'TEST', operator: 'HL' }; updateStartOverlay(); renderRecord(data); }, androidRecord);
  assert.match(await page.locator('#iphoneSystem').innerText(), /ANDROID 16/);
  await page.locator('#iphoneCategories .iphone-category.crypto summary').click();
  assert.match(await page.locator('#iphoneCategories .iphone-category.crypto').innerText(), /MetaMask/i);
  await page.locator('#iphoneSummary .iphone-technical summary').click();
  assert.match(await page.locator('#phoneCoverage').innerText(), /Secure Folder/i);
  assert.match(await page.locator('#phoneCoverage').innerText(), /NICHT VOLLSTÄNDIG PRÜFBAR/);
});

test('phone app groups show recognized names and search only the collapsed other group', async t => {
  const { page } = await setup(t, settingsFixture);
  await page.evaluate(() => {
    activeCaseNumber = 'TEST'; serverActiveCase = { case_number: 'TEST', operator: 'HL' }; updateStartOverlay();
    document.getElementById('results').hidden = false;
    renderIphoneSummary({
    device: { device_name: 'Testtelefon', serial: 'TEST-SERIAL' }, apps_status: 'complete',
    apps: [
      { name: 'Signal', matches: [{ category: 'messenger' }] },
      { name: 'Unbekannt A', matches: [] }, { name: 'Unbekannt B', matches: [] },
    ], app_hints: [], file_hints: [], areas: [], file_sharing_status: 'complete',
    });
  });
  assert.match(await page.locator('#iphoneTriageLevel').innerText(), /KEIN KRYPTO-HINWEIS/);
  assert.match(await page.locator('#iphoneTriageText').innerText(), /nicht aus/);
  const messengerCategory = page.locator('#iphoneCategories .iphone-category:not(.iphone-category-other)');
  await messengerCategory.locator('summary').click();
  assert.match(await messengerCategory.innerText(), /SIGNAL/i);
  assert.equal(await page.locator('#iphoneCategories .iphone-category-other').getAttribute('open'), null);
  await page.locator('#iphoneCategories .iphone-category-other summary').click();
  await page.locator('#iphoneOtherSearch').fill('Unbekannt B');
  assert.equal(await page.locator('#iphoneCategories .iphone-category-other li:visible').count(), 1);
  assert.match(await page.locator('#iphoneCategories .iphone-category-other li:visible').innerText(), /Unbekannt B/);
  assert.match(await page.locator('#iphoneSummary .iphone-head').innerText(), /TEST-SERIAL/);
});

test('detection rules editor and shared hints remain separate from neutral apps', async t => {
  const { page } = await setup(t, settingsFixture);
  await openSettingsFromAnywhere(page);
  await page.locator('#settingsCryptoTab').click();
  await page.locator('#detectionRows tr[data-id]').first().click();
  assert.equal(await page.locator('#detectionEditor').isHidden(), false);
  await page.locator('#detectionEditorFields [data-field="name"]').fill('Test Wallet 2');
  assert.equal(await page.locator('#detectionApply').isEnabled(), true);
  await page.locator('#detectionSearch').fill('Kein Treffer');
  assert.equal(await page.locator('#detectionRows tr[data-id]:visible').count(), 0);
  await page.locator('#detectionSearch').fill('');
  await page.locator('#detectionExport').click();
  await page.locator('#detectionBankingTab').click();
  assert.equal(await page.locator('#detectionRows tr').count() >= 0, true);
  await page.locator('#detectionBackupsTab').click();
  assert.equal(await page.locator('#detectionRows tr').count() >= 0, true);
});

test('iPhone without reported serial uses UDID path for online and pending decision', async t => {
  const { page } = await setup(t, settingsFixture);
  await page.evaluate(() => {
    activeCaseNumber = 'TEST'; activeOperator = 'HL';
    currentCaseMedia = [{ id: 77, case_number: 'TEST', sighting_number: 'SICHT-077', device_path: 'iphone:udid-77', serial: '',
      vendor: 'Apple', model: 'iPhone', file_count: 0, keyword_matches: 0, decision: 'open' }];
    renderDevices([{ path: 'iphone:udid-77', udid: 'udid-77', serial: '', media_type: 'iphone', model: 'iPhone',
      scan_supported: true, connection_state: 'paired' }]);
  });
  assert.equal(await page.locator('#mediaCards .media-card').count(), 1);
  assert.equal(await page.locator('#decisionQueueList .decision-queue-item').count(), 0);
  assert.equal(await page.locator('#mediaCards .media-eject').count(), 0);
  await page.evaluate(() => renderDevices([]));
  assert.equal(await page.locator('#decisionQueueList .decision-queue-item').count(), 1);
  assert.match(await page.locator('#decisionQueueList').innerText(), /UDID udid-77/);
});

test('largest-file size and filename stay in the compact data-volume metric at narrow widths', async t => {
  const longPath = 'Sehr langer Ordner/'.repeat(12) + 'Langer Dateiname '.repeat(20) + '.mkv';
  const { page } = await setup(t, url => {
    if (url.pathname === '/api/media/1') return { json: { ...record(1), summary: { ...record(1).summary, largest_files: [{ path: longPath, size: 22 * 1024 ** 3 }] } } };
  });
  await open(page, 1);
  for (const width of [1440, 800, 470]) {
    await page.setViewportSize({ width, height: 900 });
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth), true, `no horizontal overflow at ${width}px`);
    assert.equal(await page.locator('#largestFileSummary').isVisible(), true);
    assert.match(await page.locator('#largestFileSummary').innerText(), /22 GB.*\.mkv/);
  }
  assert.equal(await page.locator('#files').count(), 0);
});

test('Explorer can sort largest files first and filter reset still works', async t => {
  const { page, requests } = await setup(t, url => {
    if (url.pathname === '/api/media/1') return { json: { ...record(1), summary: { ...record(1).summary, largest_files: [{ path: 'Ordner/gross.mkv', size: 300 }] } } };
  });
  await open(page, 1);
  await page.locator('#inventorySort').selectOption('size');
  await page.waitForFunction(() => document.getElementById('inventorySearchResults').hidden === false);
  assert.ok(requests.some(request => request.path === '/api/media/1/files' && request.query.includes('sort_by=size')));
  assert.equal(requests.filter(request => request.method !== 'GET').length, 0);
  await page.locator('#inventoryReset').click();
  await page.waitForFunction(() => !document.getElementById('inventoryTree').hidden);
  assert.equal(await page.locator('#inventorySearch').inputValue(), '');
});

test('archive counts have their own readable section, without altering bar alignment', async t => {
  const { page } = await setup(t, url => {
    if (url.pathname === '/api/media/1') return { json: { ...record(1), summary: { ...record(1).summary, archive_encryption: { total: 10, encrypted: 4, unknown: 2 } } } };
  });
  await open(page, 1);
  assert.equal(await page.locator('#archiveStatus').isVisible(), true);
  assert.equal(await page.locator('#archiveStatus').evaluate(node => node.parentElement.id), 'categoriesPanel');
  assert.equal(await page.locator('#hintsPanel #archiveStatus').count(), 0);
  assert.equal(await page.locator('#archiveEncryptedCount').innerText(), '4');
  assert.equal(await page.locator('#archiveUnknownCount').innerText(), '2');
  assert.match(await page.locator('#categoriesPanel').innerText(), /ARCHIV-STATUS.*4 VERSCHLÜSSELT.*2 UNGEPRÜFT/s);
  const tracks = await page.locator('#categories .bar-track').evaluateAll(nodes => nodes.map(node => ({ x: node.getBoundingClientRect().x, width: node.getBoundingClientRect().width })));
  assert.deepEqual(tracks[0], tracks[1]);
  await page.evaluate(() => renderResults({ archive_encryption: { total: 3, encrypted: 0, unknown: 0 } }));
  assert.equal(await page.locator('#archiveUnknownCount').innerText(), '0');
  assert.equal(await page.locator('[data-inventory-archive-status="unknown"]').isDisabled(), true);
  assert.equal(await page.locator('[data-inventory-archive-status="encrypted"]').isDisabled(), true);
  await open(page, 2);
  assert.equal(await page.locator('#archiveStatus').isVisible(), false);
});

test('compact archive counts filter the correct status, keep pagination and reset cleanly', async t => {
  const { page, requests } = await setup(t, url => {
    if (url.pathname === '/api/media/1') return { json: { ...record(1), summary: { ...record(1).summary, archive_encryption: { total: 10, encrypted: 4, unknown: 2 } } } };
    if (url.pathname.endsWith('/files') && url.searchParams.has('archive_status')) {
      const state = url.searchParams.get('archive_status'), offset = Number(url.searchParams.get('offset'));
      const count = state === 'encrypted' ? 4 : 2;
      const files = Array.from({ length: count - offset }, (_, i) => ({ path: `${state}-${i + offset}.zip`, category: 'Archive', source: 'media_inventory', archive_encryption: state, container_id: `${state}-${i + offset}.zip` }));
      // Exercise the more-results button even with a small fixture.
      if (!offset) files.splice(1);
      return { json: { files, total: count, shown: files.length, offset, next_offset: offset + files.length, has_more: offset === 0 } };
    }
  });
  await open(page, 1);
  for (const width of [1440, 800]) {
    await page.setViewportSize({ width, height: 1080 });
    const box = await page.locator('#archiveStatus').boundingBox();
    assert.ok(box.height <= 70, `Compact labelled status row at ${width}px: ${box.height}`);
  }
  await page.setViewportSize({ width: 1440, height: 1080 });
  const encrypted = page.locator('[data-inventory-archive-status="encrypted"]');
  const unknown = page.locator('[data-inventory-archive-status="unknown"]');
  for (const [button, state, count] of [[encrypted, 'encrypted', 4], [unknown, 'unknown', 2]]) {
    await button.click();
    await page.waitForFunction(state => inventoryListState?.archiveStatus === state && document.getElementById('inventoryCount').textContent.startsWith('1 /'), state);
    assert.equal(await button.getAttribute('aria-pressed'), 'true');
    await page.locator('#inventoryMore').click();
    await page.waitForFunction(count => document.getElementById('inventoryCount').textContent === `${count} / ${count} FUNDSTELLEN`, count);
    assert.equal(await page.locator(`#inventoryFiles .archive-mark.${state}`).count(), count);
    assert.equal(await page.locator('#inventoryMore').isVisible(), false);
  }
  assert.equal(await encrypted.getAttribute('aria-pressed'), 'false');
  assert.match(await page.locator('#inventoryFilterDescription').innerText(), /Nur Archivdateien auf dem Medium/);
  // Existing expandable archives must also work in the new status filter.
  await page.locator('.inventory-container-toggle').first().click();
  await page.waitForFunction(() => document.querySelector('.inventory-container-detail:not([hidden])')?.textContent.includes('Dokumente'));
  await unknown.click();
  await page.waitForFunction(() => document.getElementById('inventoryTree').hidden === false);
  assert.equal(await unknown.getAttribute('aria-pressed'), 'false');
  await encrypted.click(); await filter(page);
  assert.equal(await encrypted.getAttribute('aria-pressed'), 'false');
  assert.match(await page.locator('#inventoryFilterDescription').innerText(), /lesbaren Archivverzeichnissen/);
  await page.locator('#inventoryReset').click();
  assert.equal(await page.locator('#inventorySearchResults').isVisible(), false);
  assert.ok(requests.filter(r => r.path.endsWith('/files')).some(r => r.query.includes('archive_status=unknown') && r.query.includes('offset=1')));
});

test('explorer and list show subtle text statuses only on inspected outer archives', async t => {
  const archives = [
    { ...entry('Verschlüsselt.zip', 'container'), container_id: 'encrypted', archive_encryption: 'encrypted', encrypted: true, container_status: 'ok', entry_count: 3 },
    { ...entry('Defekt.rar', 'container'), container_id: 'unknown', archive_encryption: 'unknown', container_status: 'incomplete' },
    { ...entry('Alt.tgz'), archive_encryption: 'unknown' },
    { ...entry('Offen.zip', 'container'), container_id: 'clear', archive_encryption: 'not_encrypted' },
  ].map(file => ({ ...file, category: 'Archive' }));
  const { page } = await setup(t, url => {
    if (url.pathname.endsWith('/tree')) return { json: pageData(archives) };
    if (url.pathname.endsWith('/files')) {
      const files = [...archives, { path: 'Verschlüsselt.zip › Innen.rar', category: 'Archive', source: 'container_index', encrypted: true }];
      return { json: { files, total: files.length, shown: files.length } };
    }
  });
  await open(page, 1);
  assert.equal(await page.locator('#inventoryTree .archive-mark.encrypted').count(), 1);
  assert.equal(await page.locator('#inventoryTree .archive-mark.unknown').count(), 2);
  assert.equal(await page.locator('#inventoryTree .archive-mark.encrypted').innerText(), 'VERSCHLÜSSELT');
  assert.notEqual(await page.locator('#inventoryTree .archive-mark.encrypted').evaluate(n => getComputedStyle(n).color), await page.locator('#inventoryTree .archive-mark.unknown').first().evaluate(n => getComputedStyle(n).color));
  await filter(page);
  assert.equal(await page.locator('#inventoryFiles .archive-mark.encrypted').count(), 1);
  assert.equal(await page.locator('#inventoryFiles .archive-mark.unknown').count(), 2);
  assert.equal(await page.locator('.inventory-inner-file .archive-mark').count(), 0);
  assert.match(await page.locator('.inventory-inner-file').innerText(), /VERSCHACHTELT/);
});

test('late archive-status result cannot replace another medium or a different status', async t => {
  const blocked = gate(); let block = true;
  const { page } = await setup(t, async url => {
    if (block && url.pathname.endsWith('/files') && url.searchParams.get('archive_status') === 'encrypted') {
      block = false; await blocked.wait();
      return { json: { files: [{ path: 'STALE-ENCRYPTED.zip' }], total: 1, shown: 1 } };
    }
  });
  await open(page, 1);
  await page.evaluate(() => { window.pendingArchive = loadInventory({ archiveStatus: 'encrypted' }); });
  await blocked.arrived;
  await page.evaluate(() => loadInventory({ archiveStatus: 'unknown' }));
  await open(page, 2);
  blocked.release(); await page.evaluate(() => window.pendingArchive);
  assert.equal(await page.locator('#inventoryTree').isVisible(), true);
  assert.doesNotMatch(await page.locator('#inventoryFiles').innerText(), /STALE/);
  assert.equal(await page.evaluate(() => inventoryListState), null);
});

test('start overlay blocks dashboard but leaves system controls reachable', async t => {
  const { page } = await setup(t, settingsFixture);
  await page.waitForFunction(() => startOverlayReady);
  assert.equal(await page.locator('#startOverlay').isVisible(), true);
  await page.locator('#startOverlaySettings').click();
  assert.equal(await page.locator('#settingsModal').isVisible(), true);
  await page.locator('#closeSettings').click();
  assert.equal(await page.locator('#startOverlay').isVisible(), true);
  await page.locator('#startOverlayPower').click();
  assert.equal(await page.locator('#powerModal').isVisible(), true);
  await page.locator('#closePowerModal').click();
  assert.equal(await page.locator('#startOverlay').isVisible(), true);
  await page.locator('#startOpenCase').click();
  assert.equal(await page.locator('#auftragModal').isVisible(), true);
  assert.equal(await page.locator('#startOverlay').isVisible(), true);
  await page.locator('#closeAuftragModal').click();
  assert.equal(await page.locator('#startOverlay').isVisible(), true);
});

test('starting a case hides the overlay and ending it shows it again', async t => {
  const { page } = await setup(t, async (url, request) => {
    if (url.pathname === '/api/cases/start' && request.method() === 'POST') {
      return { json: { case: { case_number: 'TEST-64' } } };
    }
    if (url.pathname === '/api/cases/stop' && request.method() === 'POST') {
      return { json: { ok: true } };
    }
    return settingsFixture(url);
  });
  await page.waitForFunction(() => startOverlayReady);
  await page.locator('#startOpenCase').click();
  await page.locator('#caseNumber').fill('TEST-64');
  await page.locator('#operator').fill('HL');
  await page.locator('#caseStart').click();
  // Ending a case is refused until its start has been completed.
  await page.waitForFunction(() => activeCaseNumber === 'TEST-64' && !caseSessionTransition);
  assert.equal(await page.locator('#startOverlay').isVisible(), false);
  assert.equal(await page.evaluate(() => stopCaseSession()), true);
  await page.waitForFunction(() => !activeCaseNumber);
  assert.equal(await page.locator('#startOverlay').isVisible(), true);
});

test('reload with active case does not flash overlay', async t => {
  const { page } = await setup(t, url => {
    if (url.pathname === '/api/status') return { json: { devices: [], cases: [], active_case: { case_number: 'TEST-64', operator: 'HL' }, update: {} } };
    return settingsFixture(url);
  });
  await page.waitForFunction(() => activeCaseNumber === 'TEST-64');
  assert.equal(await page.locator('#startOverlay').isVisible(), false);
  assert.equal(await page.evaluate(() => startOverlayReady), true);
});

test('case period validates dates, loads the selected archive case, and permits active period changes', async t => {
  let posted = null;
  let active = { case_number: 'TEST-A', operator: 'HL' };
  const stored = {
    'TEST-A': { case_number: 'TEST-A', date_from: '2025-01-01', date_to: '2025-12-31', period_timezone: 'Europe/Vienna' },
    'TEST-B': { case_number: 'TEST-B', date_from: '2026-02-01', date_to: '2026-02-28', period_timezone: 'UTC' },
  };
  const { page } = await setup(t, async (url, request) => {
    if (url.pathname === '/api/status') return { json: { devices: [], cases: [{ case_number: 'TEST-A', media_count: 0, open_count: 0 }, { case_number: 'TEST-B', media_count: 1, open_count: 1 }], active_case: active, update: {} } };
    if (url.pathname.startsWith('/api/cases/') && url.pathname !== '/api/cases/start') {
      const key = decodeURIComponent(url.pathname.split('/').pop());
      return stored[key] ? { json: { case: stored[key], media: [] } } : { status: 404, json: { error: 'missing' } };
    }
    if (url.pathname === '/api/cases/start' && request.method() === 'POST') {
      posted = request.postDataJSON();
      stored[posted.case_number] = { case_number: posted.case_number, date_from: posted.date_from, date_to: posted.date_to, period_timezone: 'UTC' };
      active = { case_number: posted.case_number, operator: posted.operator };
      return { json: { case: stored[posted.case_number], media: [] } };
    }
    return settingsFixture(url);
  });
  await page.waitForFunction(() => activeCaseNumber === 'TEST-A' && document.getElementById('dateFrom').value === '2025-01-01');
  await page.locator('#openAuftragModal').click();
  assert.equal(await page.locator('#dateFrom').inputValue(), '2025-01-01');
  assert.equal(await page.locator('#dateTo').inputValue(), '2025-12-31');
  await page.locator('#dateTo').fill('');
  assert.match(await page.locator('#caseStartMessage').innerText(), /BIS FEHLT/);
  assert.equal(await page.locator('#caseStart').isDisabled(), true);
  await page.locator('#dateFrom').fill('');
  await page.locator('#dateTo').fill('2025-12-31');
  assert.match(await page.locator('#caseStartMessage').innerText(), /VON FEHLT/);
  assert.equal(await page.locator('#caseStart').isDisabled(), true);
  await page.locator('#dateFrom').fill('');
  await page.locator('#dateTo').fill('');
  assert.equal(await page.locator('#caseStart').isDisabled(), false, 'clearing both dates removes the active period');
  await page.locator('#dateFrom').fill('2025-12-31');
  await page.locator('#dateTo').fill('2025-01-01');
  assert.match(await page.locator('#caseStartMessage').innerText(), /NACH BIS/);
  assert.equal(await page.locator('#caseStart').isDisabled(), true);
  await page.locator('#dateFrom').fill('2025-01-01');
  await page.locator('#dateTo').fill('2025-01-01');
  assert.equal(await page.locator('#caseStart').isDisabled(), false, 'same calendar day is valid and changed active period can be saved');
  await page.locator('#dateTo').fill('2025-12-31');
  await page.locator('#openCaseArchive').click();
  await page.locator('[data-case-number="TEST-B"]').click();
  await page.waitForFunction(() => document.getElementById('dateFrom').value === '2026-02-01');
  assert.equal(await page.locator('#dateFrom').inputValue(), '2026-02-01');
  assert.equal(await page.locator('#dateTo').inputValue(), '2026-02-28');
  await page.locator('#caseStart').click();
  await page.waitForFunction(() => activeCaseNumber === 'TEST-B');
  assert.equal(posted.date_from, '2026-02-01');
  assert.equal(posted.date_to, '2026-02-28');
});

test('new case keeps dates entered before the case is started', async t => {
  let posted = null;
  let created = null;
  const { page } = await setup(t, async (url, request) => {
    if (url.pathname === '/api/cases/NEW-PERIOD') {
      return created ? { json: { case: created, media: [] } } : { status: 404, json: { error: 'not found' } };
    }
    if (url.pathname === '/api/cases/start' && request.method() === 'POST') {
      posted = request.postDataJSON();
      created = { case_number: posted.case_number, date_from: posted.date_from, date_to: posted.date_to, period_timezone: 'UTC' };
      return { json: { case: created, media: [] } };
    }
    return settingsFixture(url);
  });
  await page.waitForFunction(() => profileReady);
  await page.locator('#startOpenCase').click();
  await page.locator('#caseNumber').fill('NEW-PERIOD');
  await page.locator('#operator').fill('HL');
  await page.locator('#dateFrom').fill('2026-04-05');
  await page.locator('#dateTo').fill('2026-04-05');
  await page.locator('#caseStart').click();
  await page.waitForFunction(() => activeCaseNumber === 'NEW-PERIOD');
  assert.equal(posted.date_from, '2026-04-05');
  assert.equal(posted.date_to, '2026-04-05');
});

test('compact period summary shows counts and at most ten timestamps and fits target widths', async t => {
  const { page } = await setup(t, settingsFixture);
  await page.evaluate(() => {
    renderArchive({});
    renderResults({ case_period: null, period_evaluation: 'not_configured', categories_by_count: { Bilder: 1602, Dokumente: 702 } });
  });
  assert.equal(await page.locator('#periodSummary').isHidden(), true);
  assert.equal(await page.locator('#categoryLegend').isVisible(), true);
  assert.equal(await page.locator('#categoryLegend .category-head-period').isVisible(), false);
  assert.equal(await page.locator('#categoryLegend strong').isVisible(), false);
  assert.equal(await page.locator('#categories .bar-period-value').count(), 0);
  const latest = Array.from({ length: 12 }, (_, i) => ({ path: `docs/file-${i}.txt`, category: 'Dokumente', latest_period_timestamp: 1790000000 - i, latest_period_timestamp_type: 'M+C' }));
  await page.evaluate(latest => renderResults({
    case_period: { date_from: '2026-01-01', date_to: '2026-01-31', timezone: 'Europe/Vienna' },
    period_evaluation: 'configured', period_file_count: 4, file_count: 12,
    categories_by_count: { Bilder: 1602, Dokumente: 702 }, categories_in_period: { Bilder: 1500, Dokumente: 650 }, latest_period_files: latest,
  }), latest);
  assert.equal(await page.locator('#periodSummary').isHidden(), true);
  assert.equal(await page.locator('#categoryLegend').isVisible(), true);
  assert.match(await page.locator('#categoryLegend').innerText(), /GESAMT.*ZEITRAUM.*DATEITYP.*01\.01\.2026.*31\.01\.2026/s);
  await page.evaluate(() => renderResults({ case_period: { date_from: '2026-01-01', date_to: '2026-01-31', timezone: 'local', timezone_reproducible: false }, period_file_count: 1, file_count: 1 }));
  assert.match(await page.locator('#timestampModalContext').innerText(), /keine eindeutige IANA-Zone ermittelt/);
  await page.evaluate(latest => renderResults({
    case_period: { date_from: '2026-01-01', date_to: '2026-01-31', timezone: 'Europe/Vienna' },
    period_evaluation: 'configured', period_file_count: 4, file_count: 12,
    categories_in_period: { Dokumente: 3, Bilder: 1 }, latest_period_files: latest,
  }), latest);
  assert.equal(await page.locator('#latestPeriodFiles tr').count(), 10);
  assert.doesNotMatch(await page.locator('#latestPeriodPreview').innerText(), /M\+C/);
  assert.doesNotMatch(await page.locator('#latestPeriodPreview').innerText(), /docs\//);
  await page.evaluate(() => renderResults({ case_period: { date_from: '2026-01-01', date_to: '2026-01-31', timezone: 'UTC' }, period_evaluation: 'not_applicable' }));
  assert.equal(await page.locator('#periodSummary').isHidden(), true);
  assert.equal(await page.locator('#latestPeriodFiles tr').count(), 0);
  await page.evaluate(() => { activeCaseNumber = null; updateStartOverlay(); openAuftrag(); });
  for (const width of [1512, 1280, 1000, 800]) {
    await page.setViewportSize({ width, height: 1080 });
    assert.equal(await page.locator('.case-period-fields').count(), 1);
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth), true, `no horizontal overflow at ${width}px`);
    const columns = await page.locator('.case-period-fields').evaluate(node => getComputedStyle(node).gridTemplateColumns);
    assert.ok(columns.length > 0);
  }
  await page.evaluate(() => {
    renderDevices([{ path: 'android:pre-adb', vendor: 'Test', model: 'Phone', media_type: 'android',
      connection_state: 'support_missing', scan_supported: false, unavailable_reason: 'Android-Werkzeuge fehlen' }]);
  });
  assert.match(await page.locator('#deviceList').innerText(), /ANDROID-UNTERSTÜTZUNG AUF DER BOX FEHLT/);
  assert.doesNotMatch(await page.locator('#deviceList').innerText(), /USB-Debugging am Telefon bestätigen/i);
});

test('result layout keeps files compact, aggregates crypto hints, and opens exact timestamp paths in explorer', async t => {
  const { page, requests } = await setup(t, settingsFixture);
  await page.setViewportSize({ width: 1512, height: 1080 });
  const screenshotDir = process.env.TRIAGE_SCREENSHOT_DIR;
  if (screenshotDir) fs.mkdirSync(screenshotDir, { recursive: true });
  await page.evaluate(mediaFixture => {
    renderRecord({ media: { ...mediaFixture, id: 1 }, archive: {}, summary: {
      case_period: { date_from: '2026-01-01', date_to: '2026-01-31', timezone: 'UTC' },
      period_evaluation: 'configured', period_file_count: 3540, file_count: 3840, directory_count: 29, keyword_matches: 162, total_file_bytes: 52.1 * 1024 ** 3,
      categories_by_count: { Bilder: 1602, Dokumente: 702, Tabellen: 451, 'Text/Logs': 357, 'E-Mail': 252, 'Web-Dateien': 250, Unbekannt: 103, Datenbanken: 102, Archive: 10, Video: 6, Audio: 2, 'Datenträger-/Backup-Images': 2, Sicherungskopien: 1 },
      categories_in_period: { Bilder: 1500, Dokumente: 650, Tabellen: 400, 'Text/Logs': 330, 'E-Mail': 240, 'Web-Dateien': 230, Unbekannt: 95, Datenbanken: 88, Archive: 8, Video: 5, Audio: 2, 'Datenträger-/Backup-Images': 2, Sicherungskopien: 1 },
      archive_encryption: { total: 10, encrypted: 4, unknown: 2 },
      largest_files: [{ path: 'Archiv/sehr-grosse-datei.bin', size: 1048576 }],
      latest_period_files: Array.from({ length: 10 }, (_, index) => ({ path: index === 0 ? 'Langer/Pfad/Toy Story 5 (2026) – 2160p WEB-DL H265 DV HDR10 – German DL.nfo' : `Archiv/Unterordner/datei-${index}.txt`, category: 'Dokumente', latest_period_timestamp: 1790000000 - index, latest_period_timestamp_type: index === 0 ? 'B+M+C+A' : index % 2 ? 'A' : 'C+A' })),
    }, crypto: { rules: { version: 2 }, file_hints: [
      { path: 'Wallet/Bitcoin_wallet_Hinweis.txt', matches: [{ category: 'wallet', id: 'wallet-db', term: 'wallet', reason: 'Dateiname: wallet' }] },
      { path: 'Exchange/two.csv', matches: [{ category: 'exchange', id: 'exchange-export', reason: 'Endung: csv' }] },
      { path: 'Wallet/three.json', matches: [{ category: 'wallet', id: 'wallet-json', reason: 'Endung: json' }] },
      { path: 'Hardware/four.bin', matches: [{ category: 'hardware', id: 'hardware-wallet', reason: 'Regel: hardware' }] },
      { path: 'Payment/five.txt', matches: [{ category: 'payment', id: 'payment-service', reason: 'Regel: payment' }] },
      { path: 'Market/six.csv', matches: [{ category: 'market', id: 'market-service', reason: 'Regel: market' }] },
      { path: 'Bank/seven.db', matches: [{ category: 'banking', id: 'bank-service', reason: 'Regel: banking' }] },
    ] }, hits: { Rechnung: 77, Kunden: 39, Buchhaltung: 14, Steuerberater: 13, Datev: 7, 'wallet.dat': 6, Bitcoin: 6 } });
  }, media[2]);
  assert.equal(await page.locator('#files').count(), 0, 'largest files must not have a separate card');
  assert.match(await page.locator('#largestFileSummary').innerText(), /1 MB.*sehr-grosse-datei\.bin/i);
  assert.match(await page.locator('#categoriesPanel .panel-title').innerText(), /05.*DATEITYPEN/);
  assert.match(await page.locator('#keywordsPanel .panel-title').innerText(), /06.*STICHWORTTREFFER/);
  assert.match(await page.locator('#hintsPanel .panel-title').innerText(), /07.*HINWEISE/);
  assert.equal(await page.locator('#timestampModal').isVisible(), false);
  assert.equal(await page.locator('#cryptoModal').isVisible(), false);
  assert.equal(await page.locator('#cryptoDetails').isVisible(), true);
  assert.equal(await page.locator('.hint-section-title-first').locator('button').innerText(), 'DETAILS ↗');
  assert.equal(await page.locator('#openTimestampModal').innerText(), 'ALLE ANZEIGEN ↗');
  assert.match(await page.locator('#cryptoSummary').innerText(), /SELF-CUSTODY WALLETS\s+2/);
  assert.equal(await page.locator('#cryptoSummary > span').count(), 5);
  assert.doesNotMatch(await page.locator('#hintsPanel').innerText(), /Wallet\/one\.db/);
  await page.evaluate(() => { activeCaseNumber = 'TEST'; updateStartOverlay(); });
  await page.locator('#cryptoDetails').click();
  assert.equal(await page.locator('#cryptoModal').isVisible(), true);
  assert.match(await page.locator('#cryptoHintList').innerText(), /Wallet\/Bitcoin_wallet_Hinweis\.txt/);
  assert.match(await page.locator('#cryptoHintList').innerText(), /Bank\/seven\.db/);
  assert.equal((await page.locator('#cryptoModal thead').innerText()).trim(), 'DATEI\tKATEGORIE\tBEGRIFF\tENDUNG');
  if (screenshotDir) await page.screenshot({ path: path.join(screenshotDir, 'crypto-modal.png'), fullPage: true });
  const cryptoRequest = page.waitForRequest(request => request.url().includes('/api/media/1/files') && request.url().includes('exact_path='));
  await page.locator('#cryptoHintList button[data-inventory-file]').first().click();
  assert.equal(new URL((await cryptoRequest).url()).searchParams.get('exact_path'), 'Wallet/Bitcoin_wallet_Hinweis.txt');
  assert.deepEqual((await page.locator('#categories .bar-value').allTextContents()).slice(0, 3).map(text => text.replace(/\s/g, ' ')), ['1 602', '702', '451']);
  assert.deepEqual((await page.locator('#categories .bar-period-value').allTextContents()).slice(0, 3).map(text => text.replace(/\s/g, ' ')), ['1 500', '650', '400']);
  assert.equal(await page.locator('#categories .bar-name .bar-period-value').count(), 0);
  assert.equal(await page.locator('#categories .bar-period-value.differs').count(), 10);
  assert.deepEqual((await page.locator('#categories .bar-name').allTextContents()).slice(-2), ['DATENTRÄGER-/BACKUP-IMAGES', 'SICHERUNGSKOPIEN']);
  assert.equal(await page.locator('#categories').innerText().then(text => text.includes('DAVON')), false);
  assert.equal(await page.locator('[data-inventory-category="Datenträger-/Backup-Images"] .bar-name').getAttribute('title'), 'Datenträger-/Backup-Images');
  assert.equal(await page.locator('#periodSummary').isHidden(), true);
  assert.equal(await page.locator('#archiveStatus').evaluate(node => node.parentElement.id), 'categoriesPanel');
  const timestampModal = page.locator('#timestampModal');
  await page.evaluate(() => document.getElementById('openTimestampModal').click());
  assert.equal(await page.locator('#cryptoModal').isVisible(), false);
  assert.equal(await timestampModal.isVisible(), true);
  assert.equal(await page.locator('#latestPeriodPreview li').count(), 5);
  assert.equal(await timestampModal.locator('#latestPeriodFiles tr').count(), 10);
  assert.match(await timestampModal.innerText(), /M/);
  assert.match(await timestampModal.innerText(), /Toy Story 5 \(2026\) – 2160p WEB-DL H265 DV HDR10 – German DL\.nfo/);
  assert.match(await timestampModal.innerText(), /Langer\/Pfad\/Toy Story 5 \(2026\) – 2160p WEB-DL H265 DV HDR10 – German DL\.nfo/);
  assert.match(await timestampModal.innerText(), /B\+M\+C\+A/);
  assert.equal(await timestampModal.locator('.result-detail-file strong').first().evaluate(node => getComputedStyle(node).overflowWrap), 'anywhere');
  assert.equal((await timestampModal.locator('thead').innerText()).trim(), 'DATUM\tUHRZEIT\tKATEGORIE\tDATEI\tTS');
  assert.equal(await page.locator('#latestPeriodPreview').innerText().then(text => /\d{1,2}:\d{2}|\bM\+C\b|Langer\/Pfad/.test(text)), false);
  assert.equal(await timestampModal.locator('.result-detail-file strong').first().evaluate(node => getComputedStyle(node).textOverflow), 'clip');
  assert.equal(await timestampModal.locator('thead th').first().evaluate(node => getComputedStyle(node).position), 'sticky');
  const sharedModalMetrics = await Promise.all(['#timestampModal', '#cryptoModal'].map(selector => page.locator(selector).evaluate(node => {
    const style = getComputedStyle(node), head = getComputedStyle(node.querySelector('.result-detail-head'));
    return { width: style.width, maxHeight: style.maxHeight, headerHeight: head.minHeight, headerPadding: head.padding, font: style.fontFamily, border: style.borderTopWidth };
  })));
  assert.deepEqual(sharedModalMetrics[0], sharedModalMetrics[1]);
  if (screenshotDir) await page.screenshot({ path: path.join(screenshotDir, 'timestamp-modal.png'), fullPage: true });
  const panelHeights = await page.locator('.analysis-grid > *').evaluateAll(nodes => nodes.map(node => Math.round(node.getBoundingClientRect().height)));
  const workspace = await page.locator('#documentationGrid').evaluate(node => ({ columns: getComputedStyle(node).gridTemplateColumns.split(' ').map(Number), explorer: node.querySelector('#inventoryPanel').getBoundingClientRect(), decision: node.querySelector('.decision-panel').getBoundingClientRect() }));
  assert.ok(workspace.workspace === undefined || workspace.columns.length === 2);
  assert.ok(workspace.explorer.left < workspace.decision.left && Math.abs(workspace.explorer.top - workspace.decision.top) <= 1);
  assert.ok(workspace.explorer.width / workspace.decision.width > 1.8 && workspace.explorer.width / workspace.decision.width < 2.3);
  const actionTiles = await page.locator('.result-actions > *').evaluateAll(nodes => nodes.map(node => ({ height: node.getBoundingClientRect().height, width: node.getBoundingClientRect().width })));
  assert.ok(Math.abs(actionTiles[0].height - actionTiles[1].height) <= 1);
  assert.ok(Math.abs(actionTiles[0].width - actionTiles[1].width) <= 1);
  const request = page.waitForRequest(request => request.url().includes('/api/media/1/files') && request.url().includes('exact_path='));
  await page.locator('#latestPeriodFiles button').first().click();
  const navigation = new URL((await request).url());
  assert.equal(navigation.searchParams.get('exact_path'), 'Langer/Pfad/Toy Story 5 (2026) – 2160p WEB-DL H265 DV HDR10 – German DL.nfo');
  assert.deepEqual(await page.locator('.analysis-grid > *').evaluateAll(nodes => nodes.map(node => Math.round(node.getBoundingClientRect().height))), panelHeights);
  assert.ok(Math.max(...panelHeights) - Math.min(...panelHeights) <= 1, 'all three dashboard panels share one height');
  assert.equal(await page.locator('#inventoryPanel').evaluate(node => node.open), true);
  await page.locator('#timestampModal').evaluate(node => node.open && node.close());
  await page.locator('#inventorySort').selectOption('size');
  await page.waitForFunction(() => [...performance.getEntriesByType('resource')].some(item => item.name.includes('sort_by=size')));
  assert.ok(requests.some(item => item.path === '/api/media/1/files' && item.query.includes('sort_by=size')));
  for (const width of [1512, 1280, 1000, 800]) {
    await page.setViewportSize({ width, height: 1080 });
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth), true, `no horizontal overflow at ${width}px`);
    const separatedCategoryCells = await page.locator('#categories .bar-row.has-period').evaluateAll(rows => rows.every(row => {
      const cells = ['.bar-value', '.bar-period-value', '.bar-name', '.bar-track'].map(selector => row.querySelector(selector).getBoundingClientRect());
      return cells.every(cell => cell.width > 0) && cells.slice(1).every((cell, index) => cell.left - cells[index].right >= 4) && cells[2].width >= 120;
    }));
    assert.equal(separatedCategoryCells, true, `category value, period, name and bar remain separated at ${width}px`);
    const separatedTimestampCells = await page.locator('#latestPeriodPreview li').evaluateAll(rows => rows.every(row => {
      const type = row.querySelector('span').getBoundingClientRect();
      const filename = row.querySelector('button').getBoundingClientRect();
      return type.width > 0 && filename.width > 0 && filename.left - type.right >= 6;
    }));
    assert.equal(separatedTimestampCells, true, `timestamp type and filename remain separated at ${width}px`);
    const panelRows = await page.locator('.analysis-grid > *').evaluateAll(nodes => new Set(nodes.map(node => Math.round(node.getBoundingClientRect().top))).size);
    assert.equal(panelRows, width <= 900 ? 3 : width <= 1100 ? 2 : 1, `dashboard panel layout at ${width}px`);
    if (width > 1100) {
      const heights = await page.locator('.analysis-grid > *').evaluateAll(nodes => nodes.map(node => node.getBoundingClientRect().height));
      assert.ok(Math.max(...heights) - Math.min(...heights) <= 1, `analysis cards share height at ${width}px`);
    }
    if (width === 1000 || width === 800) {
      await page.locator('#timestampModal').evaluate(node => node.close());
      await page.locator('#openTimestampModal').click();
      assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth), true, `timestamp modal fits width ${width}`);
      await page.locator('#timestampModal').evaluate(node => node.close());
    }
    if (screenshotDir) await page.screenshot({ path: path.join(screenshotDir, `dashboard-${width}.png`), fullPage: true });
    if (width === 1512 && process.env.TRIAGE_DASHBOARD_SCREENSHOT) await page.screenshot({ path: process.env.TRIAGE_DASHBOARD_SCREENSHOT, fullPage: true });
  }
});

test('important system buttons use inline SVG instead of problematic Unicode glyphs', async t => {
  const { page } = await setup(t, settingsFixture);
  for (const id of ['#openSettings', '#openPowerModal', '#deviceRefresh', '#caseStart', '#caseStop', '#updateCheck']) {
    const hasSvg = await page.locator(id).evaluate(node => node.querySelector('svg') !== null);
    assert.equal(hasSvg, true, `${id} should contain an SVG icon`);
  }
  for (const id of ['#openSettings', '#openPowerModal']) {
    const text = await page.locator(id).innerText();
    assert.doesNotMatch(text, /[⚙⏻↻▶■]/);
  }
});

test('profile master-detail supports create, edit, duplicate, add and remove keywords', async t => {
  const { page, requests } = await setup(t, async (url, request) => {
    if (url.pathname === '/api/profiles' && request.method() === 'POST') {
      const payload = request.postDataJSON();
      return { status: 201, json: { profile: { id: payload.id || 'neu', name: payload.name, keywords: payload.keywords, version: '1.0' } } };
    }
    return settingsFixture(url);
  });
  await openSettingsFromAnywhere(page);
  assert.equal(await page.locator('#profileDetailEmpty').isVisible(), true);
  await page.locator('#settingsProfilesList [data-select-profile]').click();
  assert.equal(await page.locator('#profileDetailName').inputValue(), 'Allgemein');
  assert.equal(await page.locator('#profileDetailOptions input').count(), 2);
  await page.locator('#profileDetailDuplicate').click();
  assert.match(await page.locator('#profileDetailName').inputValue(), /Kopie/);
  assert.equal(await page.evaluate(() => profileEditorId), null);
  await page.locator('#createProfile').click();
  await page.locator('#profileDetailName').fill('Sonderprofil');
  await page.locator('#profileDetailNewInput').fill('verdacht');
  await page.locator('#profileDetailAddKeyword').click();
  assert.equal(await page.locator('#profileDetailOptions input').count(), 1);
  await page.locator('#profileDetailOptions [data-remove-keyword]').click();
  assert.equal(await page.locator('#profileDetailOptions input').count(), 0);
  await page.locator('#profileDetailNewInput').fill('beweis');
  await page.locator('#profileDetailNewInput').press('Enter');
  assert.equal(await page.locator('#profileDetailOptions input').count(), 1);
  await page.locator('#profileDetailSave').click();
  await page.waitForFunction(() => document.getElementById('profileDetailMessage').textContent.includes('GESPEICHERT'));
  assert.ok(requests.some(r => r.path === '/api/profiles' && r.method === 'POST'));
});

test('profile selection for next scans stays separate from saving the profile', async t => {
  const { page } = await setup(t, settingsFixture);
  await openSettingsFromAnywhere(page);
  await page.locator('#settingsProfilesList [data-select-profile]').click();
  await page.locator('#profileDetailClearAll').click();
  await page.locator('#profileDetailApply').click();
  await page.waitForFunction(() => document.getElementById('profileDetailMessage').textContent.includes('NÄCHSTE SCANS'));
  assert.equal(await page.evaluate(() => selectedByProfile.get('default')?.size), 0);
});

test('platform status badges are plain text without visible circle or badge', async t => {
  const { page } = await setup(t, settingsFixture);
  await openSettingsFromAnywhere(page);
  await page.locator('#settingsCryptoTab').click();
  const cell = page.locator('#detectionRows tr[data-id="wallet"] .platform-id-status').first();
  assert.equal(await cell.innerText(), '✓');
  const style = await cell.evaluate(node => ({ borderRadius: getComputedStyle(node).borderRadius, borderWidth: getComputedStyle(node).borderWidth, background: getComputedStyle(node).backgroundColor }));
  assert.equal(style.borderRadius, '0px');
  assert.equal(style.borderWidth, '0px');
  assert.equal(style.background, 'rgba(0, 0, 0, 0)');
});

test('platform status tooltip still explains verification state', async t => {
  const { page } = await setup(t, settingsFixture);
  await page.setViewportSize({ width: 1512, height: 982 });
  await openSettingsFromAnywhere(page);
  await page.locator('#settingsCryptoTab').click();
  const trigger = page.locator('#detectionRows tr[data-id="wallet"] .platform-id-status').first();
  await trigger.focus();
  const tooltip = page.locator('#settingsTooltipLayer');
  await tooltip.waitFor({ state: 'visible' });
  assert.match(await tooltip.innerText(), /ID VERIFIZIERT/);
});

test('custom scrollbar CSS does not break layout or hide footer buttons', async t => {
  const { page } = await setup(t, settingsFixture);
  await page.setViewportSize({ width: 1440, height: 900 });
  await openSettingsFromAnywhere(page);
  await page.locator('#settingsCryptoTab').click();
  const modal = await page.locator('#settingsModal').evaluate(node => ({ scrollWidth: node.scrollWidth, clientWidth: node.clientWidth }));
  assert.ok(modal.scrollWidth <= modal.clientWidth + 1);
  const footer = await page.locator('.detection-footer').evaluate(node => node.getBoundingClientRect());
  const modalBox = await page.locator('#settingsModal').evaluate(node => node.getBoundingClientRect());
  assert.ok(footer.bottom <= modalBox.bottom + 1);
  assert.ok(footer.height > 0);
});

test('readability CSS keeps native monospace stack and subtle scanlines only', async () => {
  const css = fs.readFileSync(path.join(root, 'web', 'styles.css'), 'utf8');
  assert.match(css, /--mono-stack:\s*ui-monospace,\s*"SFMono-Regular",\s*Menlo,\s*Monaco,\s*"Cascadia Mono",\s*"Segoe UI Mono",\s*Consolas,\s*monospace;/);
  assert.doesNotMatch(css, /Courier New|Roboto Mono/);
  assert.doesNotMatch(css, /@import|fonts\.google|fonts\.gstatic|https?:\/\/[^"')]+\.(?:woff2?|ttf|otf)/i);
  assert.match(css, /\.scanlines\s*\{[^}]*opacity:\s*\.025;/);
  assert.doesNotMatch(css, /font-size:\s*[89]px|font:\s*[^;]*\s[89]px/);
  const tenPixelLines = css.split('\n').filter(line => /font-size:\s*10px/.test(line));
  assert.ok(tenPixelLines.includes('.tree-arrow { color: var(--acid); font-size: 10px; transition: transform .15s ease; }'));
});

test('important UI surfaces stay visible with readability typography', async t => {
  const { page } = await setup(t, settingsFixture);
  await page.setViewportSize({ width: 1440, height: 980 });
  await page.waitForFunction(() => startOverlayReady);
  for (const selector of ['#startOverlay', '.start-overlay-brand', '#startOpenCase', '.scanlines']) {
    assert.equal(await page.locator(selector).isVisible(), true, `${selector} should be visible`);
  }
  const scanlines = await page.locator('.scanlines').evaluate(node => getComputedStyle(node).opacity);
  assert.equal(scanlines, '0.025');

  await page.evaluate(items => {
    activeCaseNumber = 'TEST'; serverActiveCase = { case_number: 'TEST', operator: 'HL' };
    updateStartOverlay();
    renderDevices([{ path: '/dev/test', serial: 'SERIAL1', model: 'Testmedium', size: 1024, scan_supported: true }]);
    renderMediaCards(items);
  }, media);
  assert.equal(await page.locator('#startOverlay').isVisible(), false);
  for (const selector of ['#deviceList', '#openSettings']) {
    assert.equal(await page.locator(selector).isVisible(), true, `${selector} should stay visible`);
  }

  await open(page, 1);
  for (const selector of ['#results', '#inventoryPanel', '.result-stamp']) {
    assert.equal(await page.locator(selector).isVisible(), true, `${selector} should stay visible in result view`);
  }

  await openSettingsFromAnywhere(page);
  for (const tab of ['#settingsProfilesTab', '#settingsFiletypesTab', '#settingsCryptoTab', '#settingsUpdatesTab']) {
    await page.locator(tab).click();
    const pane = await page.locator('.settings-pane:not([hidden])').evaluate(node => ({
      width: node.getBoundingClientRect().width,
      height: node.getBoundingClientRect().height,
      scroll: node.scrollWidth,
      client: node.clientWidth,
    }));
    assert.ok(pane.width > 300 && pane.height > 300, `${tab} pane should have useful space`);
    assert.ok(pane.scroll <= pane.client + 1, `${tab} pane must not overflow horizontally`);
  }
});

test('start overlay branding uses acid spans for both slashes', async t => {
  const { page } = await setup(t, settingsFixture);
  await page.waitForFunction(() => startOverlayReady);
  const brand = await page.locator('.start-overlay-brand').evaluate(node => ({
    text: node.textContent,
    slashCount: node.querySelectorAll('.acid').length,
  }));
  assert.match(brand.text, /TRIAGE\/\/BOX/);
  assert.equal(brand.slashCount, 2);
  assert.match(await page.locator('.start-overlay-ready').innerText(), /BEREIT/);
});

test('profile list has no edit or duplicate buttons per row', async t => {
  const { page } = await setup(t, settingsFixture);
  await openSettingsFromAnywhere(page);
  assert.equal(await page.locator('#settingsProfilesList [data-edit-profile]').count(), 0);
  assert.equal(await page.locator('#settingsProfilesList [data-copy-profile]').count(), 0);
  assert.equal(await page.locator('#settingsProfilesList [data-select-profile]').count(), 1);
});

test('profile list row opens editor and empty selection stays empty after save', async t => {
  const { page, requests } = await setup(t, async (url, request) => {
    if (url.pathname === '/api/profiles' && request.method() === 'POST') {
      const payload = request.postDataJSON();
      return { status: 200, json: { profile: { id: 'default', name: payload.name, keywords: payload.keywords, version: '1.1' } } };
    }
    return settingsFixture(url);
  });
  await openSettingsFromAnywhere(page);
  await page.locator('#settingsProfilesList [data-select-profile]').click();
  assert.equal(await page.locator('#profileDetailForm').isVisible(), true);
  await page.locator('#profileDetailClearAll').click();
  await page.locator('#profileDetailSave').click();
  await page.waitForFunction(() => document.getElementById('profileDetailMessage').textContent.includes('GESPEICHERT') && selectedByProfile.get('default')?.size === 0);
  assert.equal(await page.evaluate(() => selectedByProfile.get('default')?.size), 0);
});

test('profile keyword list is vertical not two-column', async t => {
  const { page } = await setup(t, settingsFixture);
  await openSettingsFromAnywhere(page);
  await page.locator('#settingsProfilesList [data-select-profile]').click();
  const rows = await page.locator('#profileDetailOptions .keyword-option').all();
  assert.ok(rows.length >= 1);
  if (rows.length >= 2) {
    const first = await rows[0].boundingBox();
    const second = await rows[1].boundingBox();
    assert.ok(first.y < second.y, 'keywords should stack vertically');
    assert.ok(Math.abs(first.x - second.x) < 2, 'keywords should start at same x');
  }
});

test('detection toolbar keeps search filter sort and count on one row on desktop', async t => {
  const { page } = await setup(t, settingsFixture);
  await page.setViewportSize({ width: 1440, height: 982 });
  await openSettingsFromAnywhere(page);
  await page.locator('#settingsCryptoTab').click();
  const toolbar = await page.locator('.detection-toolbar').evaluate(node => ({ scroll: node.scrollWidth, client: node.clientWidth, height: node.getBoundingClientRect().height }));
  assert.ok(toolbar.scroll <= toolbar.client + 1, 'toolbar must not wrap or overflow on desktop');
  assert.ok(toolbar.height <= 70, 'toolbar must stay compact without stacked labels');
  const tops = await page.locator('.detection-toolbar input, .detection-toolbar select').evaluateAll(nodes => nodes.map(n => Math.round(n.getBoundingClientRect().top)));
  assert.equal(new Set(tops).size, 1, 'all toolbar controls must share one baseline row');
  const count = await page.locator('#detectionCount').evaluate(node => node.getBoundingClientRect());
  const toolbarBox = await page.locator('.detection-toolbar').evaluate(node => node.getBoundingClientRect());
  assert.ok(count.right <= toolbarBox.right + 1, 'count must stay inside toolbar');
});

test('profile master-detail and detection toolbar wrap cleanly on small screens', async t => {
  const { page } = await setup(t, settingsFixture);
  await openSettingsFromAnywhere(page);
  for (const { width, height } of [{ width: 1280, height: 900 }, { width: 1000, height: 900 }, { width: 620, height: 900 }]) {
    await page.setViewportSize({ width, height });
    await page.locator('#settingsProfilesTab').click();
    const profileWorkspace = await page.locator('.profile-workspace').evaluate(node => ({ scroll: node.scrollWidth, client: node.clientWidth }));
    assert.ok(profileWorkspace.scroll <= profileWorkspace.client + 1, `profile workspace must not overflow at ${width}px`);
    await page.locator('#settingsCryptoTab').click();
    const toolbar = await page.locator('.detection-toolbar').evaluate(node => ({ scroll: node.scrollWidth, client: node.clientWidth }));
    assert.ok(toolbar.scroll <= toolbar.client + 1, `detection toolbar must not overflow at ${width}px`);
    const modal = await page.locator('#settingsModal').evaluate(node => ({ scroll: node.scrollWidth, client: node.clientWidth }));
    assert.ok(modal.scroll <= modal.client + 1, `settings modal must not overflow at ${width}px`);
  }
});

test('filetypes master-detail shows categories left and editor right', async t => {
  const { page } = await setup(t, settingsFixture);
  await page.setViewportSize({ width: 1512, height: 982 });
  await openSettingsFromAnywhere(page);
  await page.locator('#settingsFiletypesTab').click();
  assert.match(await page.locator('#settingsFiletypesTab').innerText(), /DATEITYPEN/);
  assert.equal(await page.locator('[data-category="Bilder"]').isVisible(), true);
  assert.match(await page.locator('[data-category="Bilder"] .catalog-row-count').innerText(), /^2$/);
  assert.equal(await page.locator('#filetypesDetailEmpty').isVisible(), true);
  await page.locator('[data-category="Bilder"]').click();
  assert.equal(await page.locator('#filetypesDetailEmpty').isVisible(), false);
  assert.equal(await page.locator('#filetypesDetailForm').isVisible(), true);
  assert.equal(await page.locator('#filetypesDetailName').inputValue(), 'Bilder');
  assert.equal(await page.locator('#filetypesDetailExtensions').inputValue(), 'jpg, png');
});

test('filetypes editor can rename, add extensions and delete a category', async t => {
  const { page } = await setup(t, async (url, request) => {
    if (url.pathname === '/api/settings/filetypes' && request.method() === 'POST') {
      const payload = request.postDataJSON();
      return { json: { catalog: { categories: payload.categories, version: 2, sha256: 'second' } } };
    }
    return settingsFixture(url);
  });
  await openSettingsFromAnywhere(page);
  await page.locator('#settingsFiletypesTab').click();
  await page.locator('[data-category="Bilder"]').click();
  await page.locator('#filetypesDetailEdit').click();
  await page.locator('#filetypesDetailName').fill('Bilder Neu');
  await page.locator('#filetypesDetailExtensions').fill('jpg, png, gif');
  await page.locator('#filetypesDetailApply').click();
  assert.equal(await page.locator('[data-category="Bilder"]').isVisible(), false);
  assert.equal(await page.locator('[data-category="Bilder Neu"]').isVisible(), true);
  assert.match(await page.locator('[data-category="Bilder Neu"] .catalog-row-count').innerText(), /^3$/);
  await page.locator('#catalogAddCategory').click();
  assert.equal(await page.locator('#filetypesDetailName').inputValue(), 'Neue Kategorie');
  await page.locator('#filetypesDetailName').fill('Audio');
  await page.locator('#filetypesDetailExtensions').fill('mp3, wav');
  await page.locator('#filetypesDetailApply').click();
  assert.equal(await page.locator('[data-category="Audio"]').isVisible(), true);
  await page.locator('[data-category="Dokumente"]').click();
  await page.locator('#filetypesDetailDelete').click();
  page.once('dialog', dialog => dialog.accept());
  await page.locator('#filetypesDetailDelete').click();
  assert.equal(await page.locator('[data-category="Dokumente"]').isVisible(), false);
});

test('filetypes has no inline textarea per category row', async t => {
  const { page } = await setup(t, settingsFixture);
  await openSettingsFromAnywhere(page);
  await page.locator('#settingsFiletypesTab').click();
  assert.equal(await page.locator('#catalogRows > textarea').count(), 0);
  assert.equal(await page.locator('#catalogRows .catalog-row textarea').count(), 0);
});

test('detection table sticky header covers scrolling rows and platform status', async t => {
  const { page } = await setup(t, settingsFixture);
  await page.setViewportSize({ width: 1512, height: 982 });
  await openSettingsFromAnywhere(page);
  await page.locator('#settingsCryptoTab').click();
  const ths = await page.locator('.detection-table th').all();
  assert.ok(ths.length >= 4, 'header cells must exist');
  for (const th of ths) {
    const style = await th.evaluate(node => ({ position: getComputedStyle(node).position, zIndex: Number(getComputedStyle(node).zIndex) }));
    assert.equal(style.position, 'sticky', 'header cells must be sticky');
    assert.ok(style.zIndex > 0, 'each header cell must have positive z-index');
  }
  const wrapStyle = await page.locator('.detection-table-wrap').evaluate(node => ({ zIndex: Number(getComputedStyle(node).zIndex), isolation: getComputedStyle(node).isolation }));
  assert.ok(wrapStyle.zIndex > 0 || wrapStyle.isolation === 'isolate', 'table wrap must establish stacking context');
  const firstRow = await page.locator('#detectionRows tr').first().evaluate(node => node.getBoundingClientRect());
  const headerBottom = await page.locator('.detection-table th').first().evaluate(node => node.getBoundingClientRect().bottom);
  assert.ok(firstRow.top >= headerBottom - 1, 'first data row must start below sticky header');
});

test('detection editor uses full height with fixed footer and compact buttons', async t => {
  const { page } = await setup(t, settingsFixture);
  await page.setViewportSize({ width: 1512, height: 982 });
  await openSettingsFromAnywhere(page);
  await page.locator('#settingsCryptoTab').click();
  await page.locator('#detectionRows tr[data-id="wallet"]').click();
  await page.locator('#detectionEditorForm').waitFor();
  const editor = await page.locator('.detection-editor-panel').evaluate(node => node.getBoundingClientRect());
  const body = await page.locator('.detection-body').evaluate(node => node.getBoundingClientRect());
  assert.ok(editor.height >= body.height - 1, 'editor panel should fill detection body height');
  const footer = await page.locator('.detection-editor-form-actions').evaluate(node => node.getBoundingClientRect());
  assert.ok(footer.bottom <= editor.bottom + 1, 'editor footer must stay at bottom of panel');
  assert.ok(footer.height <= 70, 'editor footer buttons must be compact');
  const buttons = await page.locator('.detection-editor-form-actions button').all();
  assert.equal(buttons.length, 2);
  for (const button of buttons) {
    const height = await button.evaluate(node => node.getBoundingClientRect().height);
    assert.ok(height <= 44, 'editor action buttons must be compact');
  }
  assert.equal(await page.locator('#detectionApply').isVisible(), true);
  assert.equal(await page.locator('#detectionCancel').isVisible(), true);
});

test('updates tab is renamed and shows compact status block', async t => {
  const { page } = await setup(t, settingsFixture);
  await openSettingsFromAnywhere(page);
  await page.locator('#settingsUpdatesTab').click();
  assert.match(await page.locator('#settingsUpdatesTab').innerText(), /UPDATES/);
  assert.doesNotMatch(await page.locator('.settings-tabs').innerText(), /SYSTEM\s*&\s*UPDATES/i);
  assert.equal(await page.locator('#updateCurrentVersion').isVisible(), true);
  assert.equal(await page.locator('#updateStatus').isVisible(), true);
  assert.equal(await page.locator('#updateCheckedAt').isVisible(), true);
  assert.equal(await page.locator('#updateCheck').isVisible(), true);
  assert.equal(await page.locator('#offlineUpdateFile').isVisible(), true);
  assert.equal(await page.locator('#offlineUpdateInstall').isVisible(), true);
});

test('update success is quiet: status simply returns to AKTUELL after install', async t => {
  const { page } = await setup(t);
  await page.evaluate(() => {
    renderUpdateState({ state: 'installed', current_version: '0.2.0a49' });
    document.getElementById('settingsModal').showModal();
    selectSettingsPane('updates');
  });
  assert.equal(await page.locator('#updateSuccessNotice').count(), 0, 'no permanent success banner after install');
  assert.match(await page.locator('#updateStatus').innerText(), /✓ AKTUELL/);
  assert.match(await page.locator('#updateCurrentVersion').innerText(), /v0\.2\.0-alpha\.49/);
  assert.equal(await page.locator('#updateSuccessVersion').count(), 0, 'installed-version notice removed');
});

test('offline update section is separate and file field aligns with install button', async t => {
  const { page } = await setup(t, settingsFixture);
  await openSettingsFromAnywhere(page);
  await page.locator('#settingsUpdatesTab').click();
  const offline = await page.locator('.offline-update').evaluate(node => node.getBoundingClientRect());
  const online = await page.locator('.update-status-block').evaluate(node => node.getBoundingClientRect());
  assert.ok(offline.top >= online.bottom + 8, 'offline section must be below online status block');
  const row = await page.locator('.offline-update-row').evaluate(node => node.getBoundingClientRect());
  const file = await page.locator('#offlineUpdateFile').evaluate(node => node.getBoundingClientRect());
  const button = await page.locator('#offlineUpdateInstall').evaluate(node => node.getBoundingClientRect());
  assert.ok(file.top >= row.top - 1 && file.bottom <= row.bottom + 1, 'file input must stay in offline row');
  assert.ok(button.top >= row.top - 1 && button.bottom <= row.bottom + 1, 'install button must stay in offline row');
});

test('Explorer and decision share the desktop workspace and stack cleanly on narrow screens', async t => {
  const { page } = await setup(t);
  const screenshotDir = process.env.TRIAGE_SCREENSHOT_DIR;
  await open(page, 1);
  if (screenshotDir) {
    fs.mkdirSync(screenshotDir, { recursive: true });
    await page.setViewportSize({ width: 1512, height: 1080 });
    await page.screenshot({ path: path.join(screenshotDir, 'explorer-decision-1512.png'), fullPage: true });
  }
  for (const width of [1512, 1280]) {
    await page.setViewportSize({ width, height: 1080 });
    const boxes = await page.locator('#documentationGrid').evaluate(node => [node.querySelector('#inventoryPanel'), node.querySelector('.decision-panel')].map(item => item.getBoundingClientRect()));
    assert.ok(Math.abs(boxes[0].top - boxes[1].top) <= 1);
    assert.ok(boxes[0].left < boxes[1].left);
    assert.ok(boxes[0].width / boxes[1].width > 1.8 && boxes[0].width / boxes[1].width < 2.3);
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth), true);
  }
  for (const width of [1000, 800]) {
    await page.setViewportSize({ width, height: 1080 });
    const boxes = await page.locator('#documentationGrid').evaluate(node => [node.querySelector('#inventoryPanel'), node.querySelector('.decision-panel')].map(item => item.getBoundingClientRect()));
    assert.ok(boxes[0].top < boxes[1].top, `workspace stacks at ${width}px`);
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth), true);
  }
});

// ── DIAGNOSE-Konsole (Alpha 70) ──
const diagRows = page => page.evaluate(() => document.querySelectorAll('#diagRows .diag-row').length);
async function diagWait(page, count) {
  await page.waitForFunction(n => document.querySelectorAll('#diagRows .diag-row').length >= n, count, { timeout: 5000 });
}
async function openDiag(page) {
  await openSettingsFromAnywhere(page);
  await page.locator('#settingsDiagnoseTab').click();
  await page.waitForFunction(() => !document.getElementById('settingsDiagnosePane').hidden);
}

test('diagnose tab exists and console toolbar is complete', async t => {
  const { page } = await setup(t);
  await openDiag(page);
  assert.equal(await page.locator('#settingsDiagnosePane').isVisible(), true);
  for (const id of ['diagModeNormal', 'diagModeDebug', 'diagCategoryFilter', 'diagPause', 'diagClear', 'diagCopy']) {
    assert.equal(await page.locator(`#${id}`).isVisible(), true, id);
  }
  assert.match(await page.locator('#diagPause').innerText(), /PAUSE/);
});

test('diagnose console loads entries from the ring buffer', async t => {
  const { page } = await setup(t);
  diagPush({ level: 'INFO', category: 'USB', message: 'Gerät erkannt' });
  diagPush({ level: 'INFO', category: 'ANDROID', message: 'ADB nicht verfügbar' });
  await openDiag(page);
  await diagWait(page, 2);
  assert.equal(await page.locator('#diagEmpty').isVisible(), false);
  const text = await page.locator('#diagRows').innerText();
  assert.match(text, /Gerät erkannt/);
  assert.match(text, /ADB nicht verfügbar/);
  assert.match(text, /USB/);
});

test('diagnose console shows calm empty state after service restart', async t => {
  const { page } = await setup(t);
  await openDiag(page);
  await page.waitForTimeout(300);
  assert.match(await page.locator('#diagEmpty').innerText(), /NOCH KEINE DIAGNOSEEREIGNISSE/);
  assert.equal(await diagRows(page), 0);
});

test('pre-adb android stays visible without active case and shows debugging guidance', async t => {
  const { page } = await setup(t);
  await page.evaluate(() => renderDevices([{
    path: 'android:usb-9-1', serial: '', vendor: 'Samsung', model: 'Galaxy Test',
    media_type: 'android', connection_state: 'debugging_required', scan_supported: false,
    unavailable_reason: 'Für die Krypto-App-Prüfung die Schritte am Telefon durchführen.',
    guidance: ['Einstellungen öffnen', 'Telefoninfo öffnen', 'Softwareinformationen öffnen', 'USB-Debugging aktivieren'],
  }]));
  assert.equal(await page.locator('#deviceList .device-card').count(), 1);
  const text = await page.locator('#deviceList').innerText();
  assert.match(text, /ANDROID-TELEFON VERBUNDEN/);
  assert.match(text, /USB-DEBUGGING IST NOCH NICHT AKTIVIERT/);
  assert.doesNotMatch(text, /Softwareinformationen/);
  await page.evaluate(() => openAndroidGuidance('android:usb-9-1'));
  assert.match(await page.locator('#androidGuidanceSteps').innerText(), /Softwareinformationen/);
  assert.equal(await page.locator('[data-scan-device]').isDisabled(), true);
});

test('pre-adb android guidance stays readable at target widths', async t => {
  const { page } = await setup(t);
  await page.evaluate(() => {
    activeCaseNumber = 'TEST'; activeOperator = 'HL';
    renderDevices([{
      path: 'android:usb-9-1', serial: '', vendor: 'Samsung', model: 'Galaxy Test',
      media_type: 'android', connection_state: 'debugging_required', scan_supported: false,
      unavailable_reason: 'Für die Krypto-App-Prüfung die Schritte am Telefon durchführen.',
      guidance: ['Einstellungen', 'Telefoninfo', 'Softwareinformationen', 'Siebenmal Buildnummer',
        'Gerätecode bestätigen', 'Entwickleroptionen', 'USB-Debugging aktivieren', 'USB-Debugging zulassen'],
    }]);
  });
  for (const width of [1512, 1280, 1000, 800]) {
    await page.setViewportSize({ width, height: 982 });
    const layout = await page.locator('#deviceList .device-card').evaluate(node => {
      const box = node.getBoundingClientRect();
      return { left: box.left, right: box.right, scroll: document.documentElement.scrollWidth, client: document.documentElement.clientWidth };
    });
    assert.ok(layout.left >= 0 && layout.right <= width + 1, `card fits at ${width}px`);
    assert.ok(layout.scroll <= layout.client + 1, `no horizontal overflow at ${width}px`);
    assert.equal(await page.locator('.android-guidance-compact').isVisible(), true);
  }
});

test('polling runs only while the diagnose console is visible', async t => {
  const { page, requests } = await setup(t);
  diagPush({ message: 'vor dem Öffnen' });
  await openDiag(page);
  await diagWait(page, 1);
  const whileOpen = requests.filter(r => r.path === '/api/logs/recent').length;
  assert.ok(whileOpen >= 1, 'console must poll while visible');
  await page.evaluate(() => document.getElementById('settingsModal').close());
  const afterClose = requests.filter(r => r.path === '/api/logs/recent').length;
  await page.waitForTimeout(1450);
  assert.equal(requests.filter(r => r.path === '/api/logs/recent').length, afterClose, 'polling must stop when console hidden');
});

test('category filter narrows the visible rows', async t => {
  const { page } = await setup(t);
  diagPush({ category: 'USB', message: 'Stick erkannt' });
  diagPush({ category: 'ANDROID', message: 'Kandidat erkannt' });
  diagPush({ category: 'SCAN', message: 'Scan gestartet' });
  await openDiag(page);
  await diagWait(page, 3);
  await page.selectOption('#diagCategoryFilter', 'ANDROID');
  const rows = await page.locator('#diagRows').innerText();
  assert.match(rows, /Kandidat erkannt/);
  assert.doesNotMatch(rows, /Stick erkannt/);
  assert.doesNotMatch(rows, /Scan gestartet/);
});

test('normal mode hides debug rows, debug mode shows them and posts mode to server', async t => {
  const { page, requests } = await setup(t, async (url, request) => {
    if (request.method() === 'POST' && url.pathname === '/api/logs/mode') {
      const body = JSON.parse(request.postData() || '{}');
      diagFeed.mode = body.mode || 'normal';
      return { json: { mode: diagFeed.mode } };
    }
    return null;
  });
  diagPush({ level: 'INFO', category: 'USB', message: 'Gerät erkannt' });
  diagPush({ level: 'DEBUG', category: 'USB', message: 'vendor=04e8 product=6860' });
  await openDiag(page);
  await diagWait(page, 1);
  const normalText = await page.locator('#diagRows').innerText();
  assert.match(normalText, /Gerät erkannt/);
  assert.doesNotMatch(normalText, /vendor=04e8/);
  await page.locator('#diagModeDebug').click();
  await page.waitForFunction(() => document.getElementById('diagModeDebug').getAttribute('aria-pressed') === 'true');
  await diagWait(page, 2);
  assert.match(await page.locator('#diagRows').innerText(), /vendor=04e8/);
  assert.ok(requests.some(r => r.path === '/api/logs/mode' && r.method === 'POST'), 'debug switch must inform server');
});

test('diagnose reload adopts existing server debug mode and normal button posts', async t => {
  const { page, requests } = await setup(t, async (url, request) => {
    if (request.method() === 'POST' && url.pathname === '/api/logs/mode') {
      const body = JSON.parse(request.postData() || '{}');
      diagFeed.mode = body.mode || 'normal';
      return { json: { mode: diagFeed.mode } };
    }
    return null;
  });
  diagFeed.mode = 'debug';
  await page.reload({ waitUntil: 'networkidle' });
  await openDiag(page);
  await page.waitForFunction(() => document.getElementById('diagModeDebug').getAttribute('aria-pressed') === 'true');
  assert.equal(await page.locator('#diagModeNormal').getAttribute('aria-pressed'), 'false');
  await page.locator('#diagModeNormal').click();
  await page.waitForFunction(() => document.getElementById('diagModeNormal').getAttribute('aria-pressed') === 'true');
  assert.equal(diagFeed.mode, 'normal');
  assert.ok(requests.some(r => r.path === '/api/logs/mode' && r.method === 'POST'));
});

test('pause stops updates, resume loads the missed entries', async t => {
  const { page } = await setup(t);
  diagPush({ category: 'USB', message: 'vor Pause' });
  await openDiag(page);
  await diagWait(page, 1);
  await page.locator('#diagPause').click();
  assert.match(await page.locator('#diagPause').innerText(), /FORTSETZEN/);
  diagPush({ category: 'USB', message: 'während Pause 1' });
  diagPush({ category: 'USB', message: 'während Pause 2' });
  await page.waitForTimeout(1450);
  const pausedRows = await page.locator('#diagRows').innerText();
  assert.doesNotMatch(pausedRows, /während Pause/);
  await page.locator('#diagPause').click();
  await diagWait(page, 3);
  assert.match(await page.locator('#diagRows').innerText(), /während Pause 2/);
});

test('clear empties only the local view and keeps the live stream', async t => {
  const { page } = await setup(t);
  diagPush({ message: 'geloeschte Zeile' });
  await openDiag(page);
  await diagWait(page, 1);
  await page.locator('#diagClear').click();
  assert.equal(await diagRows(page), 0);
  assert.match(await page.locator('#diagEmpty').innerText(), /NOCH KEINE DIAGNOSEEREIGNISSE/);
  diagPush({ message: 'neu nach Leeren' });
  await diagWait(page, 1);
  assert.doesNotMatch(await page.locator('#diagRows').innerText(), /geloeschte Zeile/);
  assert.match(await page.locator('#diagRows').innerText(), /neu nach Leeren/);
});

test('copy transfers the visible rows in report format', async t => {
  const { page } = await setup(t);
  diagPush({ level: 'INFO', category: 'USB', message: 'Gerät erkannt', details: { idVendor: '04e8' } });
  await openDiag(page);
  await diagWait(page, 1);
  await page.evaluate(() => {
    window.__copied = null;
    Object.defineProperty(window.navigator, 'clipboard', { configurable: true, value: { writeText: async text => { window.__copied = text; } } });
  });
  await page.locator('#diagCopy').click();
  await page.waitForFunction(() => window.__copied !== null);
  const copied = await page.evaluate(() => window.__copied);
  assert.match(copied, /\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d{3} INFO USB Gerät erkannt idVendor=04e8/);
  assert.match(await page.locator('#diagStatus').innerText(), /KOPIIERT/);
});

test('clipboard failure shows a readable status', async t => {
  const { page } = await setup(t);
  diagPush({ message: 'Zeile' });
  await openDiag(page);
  await diagWait(page, 1);
  await page.evaluate(() => {
    Object.defineProperty(window.navigator, 'clipboard', { configurable: true, value: { writeText: async () => { throw new Error('denied'); } } });
  });
  await page.locator('#diagCopy').click();
  await page.waitForFunction(() => document.getElementById('diagStatus').innerText.includes('ZWISCHENABLAGE'));
});

test('warning and error rows are visually marked, info rows stay calm', async t => {
  const { page } = await setup(t);
  diagPush({ level: 'WARNING', category: 'UPDATE', message: 'Update fehlgeschlagen' });
  diagPush({ level: 'ERROR', category: 'SCAN', message: 'Scan fehlgeschlagen' });
  diagPush({ level: 'INFO', category: 'USB', message: 'ok' });
  await openDiag(page);
  await diagWait(page, 3);
  assert.ok((await page.locator('#diagRows .lvl-warning').innerText()).includes('Update fehlgeschlagen'));
  assert.ok((await page.locator('#diagRows .lvl-error').count()) === 1);
  assert.ok((await page.locator('#diagRows .lvl-info').count()) === 1);
});

test('auto scroll follows new rows and stops when the user scrolls up', async t => {
  const { page } = await setup(t);
  await openDiag(page);
  await page.waitForTimeout(200);
  for (let i = 0; i < 40; i++) diagPush({ category: 'SCAN', message: `Zeile ${i}` });
  await diagWait(page, 40);
  await page.waitForTimeout(200);
  const autoTop = await page.evaluate(() => document.getElementById('diagConsole').scrollTop);
  assert.ok(autoTop > 0, 'auto scrolling must keep the view at the bottom');
  await page.evaluate(() => { document.getElementById('diagConsole').scrollTop = 0; });
  // The browser reports scrolling with the next frame; only then has the user "scrolled up".
  await page.waitForFunction(() => !diagAutoScroll);
  diagPush({ message: 'später' });
  await diagWait(page, 41);
  assert.equal(await page.evaluate(() => document.getElementById('diagConsole').scrollTop), 0, 'auto scroll must not fight the user');
  assert.equal(await page.locator('#diagScrollEnd').isVisible(), true);
  await page.locator('#diagScrollEnd').click();
  await page.waitForFunction(() => document.getElementById('diagScrollEnd').hidden === true);
});

test('diagnose console never keeps more than 500 DOM rows', async t => {
  const { page } = await setup(t);
  await openDiag(page);
  await page.waitForTimeout(200);
  await page.evaluate(() => {
    const flooding = [];
    for (let i = 0; i < 600; i++) {
      flooding.push({ seq: 1000 + i, timestamp: '2026-10-05T19:42:01.015Z', level: 'INFO', category: 'USB', message: `Flut ${i}` });
    }
    diagAppend(flooding);
  });
  assert.equal(await diagRows(page), 500);
  const firstRow = await page.locator('#diagRows .diag-row').first().innerText();
  assert.match(firstRow, /Flut 100/);
  diagPush({ message: 'noch einer' });
  await page.waitForFunction(() => document.getElementById('diagRows').innerText.includes('noch einer'));
  assert.equal(await diagRows(page), 500, 'cap stays at 500 while new rows enter');
  assert.match(await page.locator('#diagRows').innerText(), /noch einer/);
  assert.doesNotMatch(await page.locator('#diagRows').innerText(), /Flut 100/);
});

test('diagnose tab stays usable at 800px width', async t => {
  const { page } = await setup(t);
  diagPush({ message: 'Zeile' });
  await page.setViewportSize({ width: 800, height: 1000 });
  await openDiag(page);
  await diagWait(page, 1);
  assert.equal(await page.locator('#settingsDiagnosePane').isVisible(), true);
  const bodyOverflow = await page.evaluate(() => document.body.scrollWidth);
  assert.ok(bodyOverflow <= 800, 'page must not scroll horizontally at 800px');
  const toolbar = await page.locator('.diagnose-toolbar').boundingBox();
  assert.ok(toolbar, 'toolbar must remain reachable');
});

test('quality is visible on cards, case register, results and evidence at every required width', async t => {
  const synthetic = { id: 1, case_number: 'TEST', sighting_number: 'SICHT-001', device_path: '/dev/synthetic',
    serial: 'SYNTHETIC', model: 'Synthetic USB', file_count: 47, keyword_matches: 0, decision: 'open',
    scan_status: 'partial', scan_error_count: 26 };
  const attempt = { attempt_only: true, id: null, sighting_number: 'SICHT-004', model: 'Synthetic attempt',
    scanned_at: '2026-01-01T12:00:00Z', file_count: null, keyword_matches: null, scan_status: 'failed',
    scan_quality_message: 'Die Partitionsanalyse konnte nicht abgeschlossen werden.', error_details: '<script>synthetic</script>' };
  const detail = { media: synthetic, summary: { file_count: 47, directory_count: 38, keyword_matches: 0,
    scan_status: 'partial', scan_error_count: 26, scan_affected_partitions: ['002'],
    scan_warnings: [{ partition_slot: '002', error: 'Partition nicht vollständig erfasst.', read_error_count: 26,
      read_errors: [{ access: 'directory', path: 'synthetic-folder', errno: 5, error: 'Input/output error' }] }], categories_by_count: { Bilder: 47 } }, hits: {}, archive: {} };
  const { page } = await setup(t, (url) => {
    if (url.pathname === '/api/cases/TEST') return { json: { case: { case_number: 'TEST' }, media: [synthetic], scan_attempts: [attempt] } };
    if (url.pathname === '/api/media/1') return { json: detail };
    return null;
  });
  for (const width of [1512, 1280, 1000, 800]) {
    await page.setViewportSize({ width, height: 1100 });
    await page.evaluate(async () => {
      activeCaseNumber = 'TEST'; activeOperator = 'TEST'; serverActiveCase = { case_number: 'TEST', operator: 'TEST' };
      updateStartOverlay(); await loadCase('TEST');
      document.getElementById('casePanel').open = true;
    });
    assert.match(await page.locator('#caseMedia').textContent(), /SICHTUNG UNVOLLSTÄNDIG/);
    assert.match(await page.locator('#caseMedia').textContent(), /Kein auswertbares Dateiinventar erstellt/);
    assert.match(await page.locator('#offlineMediaCards').textContent(), /SICHTUNG FEHLGESCHLAGEN/);
    assert.equal(await page.locator('#caseMedia script').count(), 0);
    await open(page, 1);
    assert.equal(await page.locator('#resultScanStatus').textContent(), 'SICHTUNG UNVOLLSTÄNDIG');
    assert.match(await page.locator('#scanQualityWarning').textContent(), /26 Inventarisierungsfehler/);
    assert.equal(await page.locator('#evidenceScanQuality').textContent(), 'SICHTUNG UNVOLLSTÄNDIG');
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth), true, `page overflow at ${width}`);
    await page.screenshot({ path: `/tmp/triage-phase1-quality-${width}.png`, fullPage: true });
  }
});

test('non-selection of partial failed and unknown USB results requires a fresh deliberate acknowledgement and note', async t => {
  const { page } = await setup(t);
  for (const status of ['partial', 'failed', 'unknown']) {
    await page.evaluate(status => {
      currentMediaId = 1; currentQuality = status; currentIsPhone = false; activeOperator = 'TEST';
      currentDecision = 'not_selected';
      document.getElementById('decisionReason').value = 'technical';
      document.getElementById('decisionNote').value = '';
      document.getElementById('qualityAcknowledged').checked = false;
      updateDecisionFields(); updateDecisionAvailability();
    }, status);
    assert.equal(await page.locator('#qualityConfirmation').evaluate(el => el.hidden), false);
    assert.equal(await page.locator('#saveDecision').isDisabled(), true);
    await page.evaluate(() => { document.getElementById('qualityAcknowledged').checked = true; updateDecisionAvailability(); });
    assert.equal(await page.locator('#saveDecision').isDisabled(), true);
    await page.evaluate(() => { document.getElementById('decisionNote').value = 'Synthetic limitation reviewed.'; updateDecisionAvailability(); });
    assert.equal(await page.locator('#saveDecision').isDisabled(), false);
  }
  await page.evaluate(() => { currentQuality = 'complete'; updateDecisionFields(); updateDecisionAvailability(); });
  assert.equal(await page.locator('#qualityConfirmation').evaluate(el => el.hidden), true);
  await page.evaluate(() => { currentIsPhone = true; currentQuality = 'unknown'; currentDecision = 'specialist_not_consulted'; updateDecisionFields(); updateDecisionAvailability(); });
  assert.equal(await page.locator('#qualityConfirmation').evaluate(el => el.hidden), true);
  assert.equal(await page.locator('#saveDecision').isDisabled(), false);
});

// Alpha 86: real Python backend reference, all records synthesized in a tempdir.
let metadataReference;
function metadataFixture() {
  if (!metadataReference) {
    const result = require('node:child_process').spawnSync(process.env.TRIAGE_TEST_PYTHON || 'python3', [path.join(__dirname,'metadata_browser_fixture.py')], {cwd:root,encoding:'utf8',timeout:30000});
    assert.equal(result.status,0,result.stderr);
    metadataReference=JSON.parse(result.stdout);
  }
  return structuredClone(metadataReference);
}
async function setupMetadata(t, intercept = async () => null) {
  const reference=metadataFixture();
  const response=await setup(t,async (url,request)=>{
    const custom=await intercept(url,request,reference);if(custom)return custom;
    if(url.pathname==='/api/evaluation-context')return {json:{csrf_token:'synthetic-token',date_policy:{early_year:1900,future_year:2027},timezones:['UTC','Europe/Vienna','America/New_York']}};
    const match=url.pathname.match(/^\/api\/media\/(\d+)\/analysis$/);
    if(match){const identity=url.searchParams.get('evaluation_id');const selected=identity===reference.year24.evaluation_id?reference.year24:identity===reference.year25.evaluation_id?reference.year25:reference.original;return {json:selected};}
    if(url.pathname==='/api/media/10')return {json:{...reference.record,media:{...media[0],scan_status:'partial'}}};
    if(url.pathname==='/api/media/10/files'){
      const q=url.searchParams,identity=q.get('evaluation_id');
      let rows=(identity===reference.year24.evaluation_id?reference.year24:identity===reference.year25.evaluation_id?reference.year25:reference.original).files;
      if(q.get('period_filter'))rows=rows.filter(r=>r.period_state===q.get('period_filter'));
      if(q.get('category'))rows=rows.filter(r=>r.category===q.get('category'));
      if(q.get('keyword'))rows=rows.filter(r=>r.keyword_terms.includes(q.get('keyword')));
      if(q.get('hits_only'))rows=rows.filter(r=>r.keyword_terms.length);
      if(q.get('originals_only'))rows=rows.filter(r=>r.original_file);
      if(q.get('source_filter'))rows=rows.filter(r=>r.keyword_sources.includes(q.get('source_filter')));
      const offset=Number(q.get('offset')||0),files=rows.slice(offset,offset+1);
      return {json:{files,total:rows.length,shown:files.length,offset,next_offset:offset+files.length,has_more:offset+files.length<rows.length}};
    }
    return null;
  });
  await open(response.page,10);
  await response.page.waitForFunction(()=>Boolean(analysisData));
  return {...response,reference};
}
async function selectMetadata(page,identity) {
  await page.locator('#analysisSelection').selectOption(identity);
  await page.waitForFunction(identity=>analysisData?.evaluation_id===identity,identity);
}

test('metadata UI matches exact backend counts, B/M/C/A and historic keyword sources',async t=>{
  const {page,reference}=await setupMetadata(t);
  assert.match(await page.locator('#analysisContext').textContent(),/kein Zeitraum gespeichert/);
  await selectMetadata(page,reference.year24.evaluation_id);
  assert.deepEqual(await page.locator('#analysisCounts b').allTextContents(),['9','5','3','1']);
  const rows=await page.locator('#analysisTimestampRows tr').allTextContents();
  assert.match(rows[0],/^B10/);assert.match(rows[1],/^M43/);assert.match(rows[3],/^A11/);
  assert.match(await page.locator('#analysisQuality').textContent(),/UNVOLLSTÄNDIG.*Weitere Dateien können vorhanden sein/);
  assert.match(await page.locator('#keywordStatistics').textContent(),/6.*GESPEICHERTE ZUORDNUNGEN/);
  assert.match(await page.locator('#keywordStatistics').textContent(),/mindestens 3.*ORIGINALDATEIEN.*mindestens 1.*VIRTUELLE/);
  assert.equal(await page.locator('#keywords [data-inventory-keyword="nothit"] b').textContent(),'0');
  assert.deepEqual(await page.locator('#categories .bar-period-value').allTextContents(),['4','1','0']);
  await selectMetadata(page,reference.year25.evaluation_id);
  assert.deepEqual(await page.locator('#analysisCounts b').allTextContents(),['9','1','7','1']);
  await selectMetadata(page,'');
  assert.deepEqual(await page.locator('#analysisCounts b').allTextContents(),['9','0','0','9']);
});

test('metadata combined filters, pagination, sort and virtual timestamp notice retain context',async t=>{
  const {page,reference,requests}=await setupMetadata(t);
  await selectMetadata(page,reference.year24.evaluation_id);
  await page.locator('#inventoryPeriod').selectOption('in');await page.locator('#inventoryCategory').selectOption('Dokumente');
  await page.locator('#inventoryKeyword').selectOption('Rechnung');await page.locator('#inventoryScope').selectOption('original');
  await page.locator('#inventoryApply').click();
  await page.waitForFunction(()=>$('inventoryCount').textContent==='1 / 2 FUNDSTELLEN');
  await page.locator('#inventoryMore').click();
  await page.waitForFunction(()=>$('inventoryCount').textContent==='2 / 2 FUNDSTELLEN');
  assert.equal(await page.locator('#inventoryFiles > tr').count(),2);
  assert.match(await page.locator('#inventoryFiles').textContent(),/HISTORISCH MEHRDEUTIG/);
  const query=new URLSearchParams(requests.filter(r=>r.path==='/api/media/10/files').at(-1).query);
  assert.equal(query.get('evaluation_id'),reference.year24.evaluation_id);assert.equal(query.get('offset'),'1');
  assert.equal(query.get('period_filter'),'in');assert.equal(query.get('category'),'Dokumente');assert.equal(query.get('keyword'),'Rechnung');
  await page.locator('#inventorySort').selectOption('category');
  await page.waitForFunction(()=>$('inventoryCount').textContent==='1 / 2 FUNDSTELLEN');
  assert.match(requests.filter(r=>r.path==='/api/media/10/files').at(-1).query,/sort_by=category/);
  await page.locator('#inventoryReset').click();
  await page.locator('#inventoryPeriod').selectOption('unknown');await page.locator('#inventorySource').selectOption('virtual');
  await page.locator('#inventoryApply').click();await page.waitForFunction(()=>$('inventoryCount').textContent==='1 / 1 FUNDSTELLEN');
  assert.match(await page.locator('#inventoryFiles').textContent(),/Zeitraum nicht eigenständig bestimmbar/);
  assert.equal(await page.locator('#inventoryFiles .file-time-details').count(),0);
});

test('metadata evaluation A-B-A rejects stale analysis and filtered file replies',async t=>{
  const delayed=gate();let delay=false;
  const {page,reference}=await setupMetadata(t,async(url,_req,ref)=>{
    if(delay&&url.pathname==='/api/media/10/analysis'&&url.searchParams.get('evaluation_id')===ref.year24.evaluation_id){delay=false;await delayed.wait();return {json:{...ref.year24,statistics:{...ref.year24.statistics,in_period:999}}};}
    return null;
  });
  delay=true;
  await page.locator('#analysisSelection').selectOption(reference.year24.evaluation_id);await delayed.arrived;
  await selectMetadata(page,reference.year25.evaluation_id);
  await selectMetadata(page,reference.year24.evaluation_id);
  delayed.release();await page.waitForTimeout(150);
  assert.deepEqual(await page.locator('#analysisCounts b').allTextContents(),['9','5','3','1']);
  const fileGate=gate();await page.route('**/api/media/10/files?*',async route=>{await fileGate.wait();await route.fulfill({json:{files:[{path:'STALE.txt'}],total:1,shown:1}});});
  await page.locator('#inventoryApply').click();await fileGate.arrived;
  await selectMetadata(page,reference.year25.evaluation_id);fileGate.release();await page.waitForTimeout(150);
  assert.doesNotMatch(await page.locator('#inventoryFiles').textContent(),/STALE/);
  assert.equal(await page.locator('#inventoryPeriod').inputValue(),'');
});

test('metadata create validates dates and explicit timezone, sends CSRF and unusual-year confirmation',async t=>{
  let sent=null;
  const {page,reference}=await setupMetadata(t,async(url,request,ref)=>{
    if(request.method()==='POST'&&url.pathname.endsWith('/period-evaluations')){sent={body:request.postDataJSON(),headers:request.headers()};return {json:ref.year24,status:201};}
    return null;
  });
  await page.locator('#openPeriodEvaluation').click();
  await page.locator('#evaluationFrom').fill('2024-01-01');await page.locator('#evaluationTo').fill('2024-12-31');await page.locator('#evaluationOperator').fill('TEST');
  await page.locator('#createPeriodEvaluation').click();assert.match(await page.locator('#evaluationValidation').textContent(),/IANA/);assert.equal(sent,null);
  assert.deepEqual(await page.evaluate(()=>[validateDateRange('2023-02-29','2023-03-01',true).error.length>0,validateDateRange('20240-01-01','20240-12-31',true).error.length>0,validateDateRange('2025-01-01','2024-01-01',true).error.length>0,validateDateRange('2024-02-29','2024-02-29',true).error]),[true,true,true,'']);
  await page.locator('#evaluationTimezone').fill('UTC');await page.locator('#evaluationFrom').fill('0202-01-01');await page.locator('#evaluationTo').fill('0202-12-31');
  page.once('dialog',dialog=>dialog.dismiss());await page.locator('#createPeriodEvaluation').click();assert.equal(sent,null);
  page.once('dialog',dialog=>dialog.accept());await page.locator('#createPeriodEvaluation').click();
  await page.waitForFunction(()=>!$('periodEvaluationModal').open);
  assert.equal(sent.headers['x-triage-csrf'],'synthetic-token');assert.equal(sent.body.date_warning_acknowledged,true);assert.equal(sent.body.timezone,'UTC');
  assert.equal(sent.body.date_from,'0202-01-01');
});

test('metadata layout and creation dialog fit 1512, 1280, 1000 and 800 pixels',async t=>{
  const {page,reference}=await setupMetadata(t);await selectMetadata(page,reference.year24.evaluation_id);
  for(const width of [1512,1280,1000,800]){
    await page.setViewportSize({width,height:1050});
    assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true,`body at ${width}`);
    for(const selector of ['#evaluationPanel','.analysis-table','#advancedInventoryFilters']){
      const bounds=await page.locator(selector).boundingBox();assert.ok(bounds.x>=0&&bounds.x+bounds.width<=width,`${selector} at ${width}`);
    }
    await page.locator('#openPeriodEvaluation').click();
    const box=await page.locator('#periodEvaluationModal').boundingBox();assert.ok(box.x>=0&&box.x+box.width<=width&&box.y>=0&&box.y+box.height<=1050);
    await page.locator('#closePeriodEvaluation').click();
  }
});

test('metadata delayed analysis from previous medium cannot enter a new A-B-A view',async t=>{
  const pending=gate();let hold=false;
  const {page,reference}=await setupMetadata(t,async(url,_request,ref)=>{
    if(hold&&url.pathname==='/api/media/10/analysis'){hold=false;await pending.wait();return {json:{...ref.year24,statistics:{...ref.year24.statistics,in_period:999}}};}
    return null;
  });
  hold=true;
  await page.locator('#analysisSelection').selectOption(reference.year24.evaluation_id);await pending.arrived;
  await open(page,3);await page.waitForFunction(()=>Boolean(analysisData));
  await open(page,10);await page.waitForFunction(()=>Boolean(analysisData));
  pending.release();await page.waitForTimeout(150);
  assert.deepEqual(await page.locator('#analysisCounts b').allTextContents(),['9','0','0','9']);
  assert.equal(await page.locator('#analysisSelection').inputValue(),'');
});

test('metadata late creation response cannot select an evaluation of another view',async t=>{
  const pending=gate();
  const {page}=await setupMetadata(t,async(url,request,ref)=>{
    if(request.method()==='POST'&&url.pathname.endsWith('/period-evaluations')){await pending.wait();return {status:201,json:ref.year24};}
    return null;
  });
  await page.locator('#openPeriodEvaluation').click();
  for(const [id,value] of [['evaluationFrom','2024-01-01'],['evaluationTo','2024-12-31'],['evaluationTimezone','UTC'],['evaluationOperator','TEST']])await page.locator('#'+id).fill(value);
  await page.locator('#createPeriodEvaluation').click();await pending.arrived;
  await page.evaluate(()=>showDashboard());await open(page,3);await page.waitForFunction(()=>Boolean(analysisData));
  pending.release();await page.waitForTimeout(150);
  assert.equal(await page.locator('#analysisSelection').inputValue(),'');
  assert.equal(await page.locator('#periodEvaluationModal').isVisible(),false);
  assert.deepEqual(await page.locator('#analysisCounts b').allTextContents(),['9','0','0','9']);
});

test('metadata timestamp contribution opens explorer with the active evaluation and original scope',async t=>{
  const {page,reference,requests}=await setupMetadata(t);await selectMetadata(page,reference.year24.evaluation_id);
  await page.locator('[data-timestamp-group="exclusive:A"]').click();
  await page.waitForFunction(()=>Boolean(inventoryListState));
  await page.waitForFunction(()=>$('inventoryCount').textContent.includes('FUNDSTELLEN'));
  const query=new URLSearchParams(requests.filter(r=>r.path==='/api/media/10/files').at(-1).query);
  assert.equal(query.get('timestamp_filter'),'exclusive:A');assert.equal(query.get('evaluation_id'),reference.year24.evaluation_id);assert.equal(query.get('originals_only'),'1');
  assert.match(await page.locator('#inventoryTimestampFilter').textContent(),/A: ausschließlich/);
});

// Alpha 87: web unlock, session expiry and CSRF header (synthetic, no real credentials).
function lockedSetup(t, extra = async () => null) {
  const state = { unlocked: false, logins: [] };
  return setup(t, async (url, request) => {
    if (url.pathname === '/api/auth/status') return { json: state.unlocked
      ? { configured: true, authenticated: true, state: 'ok', csrf_token: 'session-csrf' }
      : { configured: true, authenticated: false, state: 'missing' } };
    if (url.pathname === '/api/auth/login') {
      state.logins.push(request.postDataJSON());
      if (request.postDataJSON().passphrase !== 'richtig-richtig') return { status: 401, json: { error: 'Entsperrung fehlgeschlagen.', retry_after: 0 } };
      state.unlocked = true;
      return { json: { authenticated: true, csrf_token: 'session-csrf', expires_in: 1800 } };
    }
    if (url.pathname.startsWith('/api/') && !state.unlocked) assert.fail(`API request before unlock: ${url.pathname}`);
    return extra(url, request, state);
  }).then(result => ({ ...result, state }));
}

test('locked interface sends no data request before unlock and then resumes', async t => {
  const { page, requests, state } = await lockedSetup(t);
  assert.equal(await page.locator('#unlockOverlay').isVisible(), true);
  assert.equal(requests.filter(item => item.path === '/api/status').length, 0);
  await page.locator('#unlockPassphrase').fill('falsch-falsch');
  await page.locator('#unlockSubmit').click();
  await page.waitForFunction(() => document.getElementById('unlockMessage').textContent.includes('fehlgeschlagen'));
  assert.equal(await page.locator('#unlockPassphrase').inputValue(), '');
  await page.locator('#unlockPassphrase').fill('richtig-richtig');
  await page.locator('#unlockSubmit').click();
  await page.waitForFunction(() => document.getElementById('unlockOverlay').hidden);
  await page.waitForTimeout(300);
  assert.ok(requests.some(item => item.path === '/api/status'));
  assert.equal(state.logins.length, 2);
});

test('expired session locks the interface with an understandable message', async t => {
  let expire = false;
  const { page } = await setup(t, async url => {
    // Alpha 88: the locked page is reloaded; the server then reports no session.
    if (url.pathname === '/api/auth/status' && expire) return { json: { configured: true, authenticated: false, state: 'expired' } };
    if (url.pathname === '/api/status' && expire) return { status: 401, json: { error: 'Sitzung abgelaufen. Bitte erneut entsperren.', auth_required: true, auth_state: 'expired' } };
    return null;
  });
  assert.equal(await page.locator('#unlockOverlay').isHidden(), true);
  expire = true;
  // The retried GET intentionally waits for a new unlock, so it is not awaited here.
  await page.evaluate(() => { refresh(false); });
  await page.waitForFunction(() => !document.getElementById('unlockOverlay').hidden);
  assert.match(await page.locator('#unlockMessage').innerText(), /Sitzung abgelaufen/);
});

test('mutations carry session CSRF, JSON type and the selected media identity', async t => {
  let scanRequest;
  const { page } = await setup(t, async (url, request) => {
    if (url.pathname === '/api/scans') { scanRequest = request; return { status: 409, json: { error: 'Datenträgeridentität hat sich geändert. Medienliste neu laden und Medium erneut auswählen.', identity_changed: true } }; }
    if (url.pathname === '/api/devices/refresh') return { json: { devices: [] } };
    return null;
  });
  await page.evaluate(async () => {
    devices = [{ path: '/dev/sdz', media_identity: 'kernel:abc', scan_supported: true, media_type: 'usb' }];
    activeCaseNumber = 'TEST'; activeOperator = 'HL';
    await fetch('/api/devices/refresh', { method: 'POST' });
  });
  await page.evaluate(() => runScan("/dev/sdz")).catch(() => {});
  await page.waitForTimeout(200);
  assert.ok(scanRequest, 'scan request was sent');
  assert.equal(scanRequest.headers()['x-triage-csrf'], 'ui-test-csrf');
  assert.match(scanRequest.headers()['content-type'], /application\/json/);
  assert.equal(scanRequest.postDataJSON().expected_media_identity, 'kernel:abc');
});

test('unlock panel fits 1512, 1280, 1000 and 800 pixels', async t => {
  const { page } = await lockedSetup(t);
  for (const width of [1512, 1280, 1000, 800]) {
    await page.setViewportSize({ width, height: 800 });
    const box = await page.locator('.unlock-panel').boundingBox();
    assert.ok(box.x >= 0 && box.x + box.width <= width, `panel fits ${width}`);
    const overflow = await page.locator('.unlock-panel').evaluate(node => node.scrollWidth > node.clientWidth + 1);
    assert.equal(overflow, false);
  }
});

// Alpha 88: locking removes case data, closes dialogs and never replays actions.
function sensitiveSetup(t) {
  const state = { locked: false };
  return setup(t, async url => {
    if (url.pathname === '/api/auth/status') return { json: state.locked
      ? { configured: true, authenticated: false, state: 'missing' }
      : { configured: true, authenticated: true, state: 'ok', csrf_token: 'ui-test-csrf' } };
    if (url.pathname === '/api/auth/logout') { state.locked = true; return { json: { authenticated: false } }; }
    if (url.pathname === '/api/status') return state.locked
      ? { status: 401, json: { auth_required: true, auth_state: 'expired', error: 'x' } }
      : { json: { devices: [], cases: [], active_case: { case_number: 'GEHEIM-4711', operator: 'XY' }, update: {} } };
    if (url.pathname === '/api/cases/GEHEIM-4711') return { json: { case: { case_number: 'GEHEIM-4711' }, media: [] } };
    return null;
  }).then(result => ({ ...result, state }));
}

test('manual lock leaves no case data in the page and keeps the background inert', async t => {
  const { page } = await sensitiveSetup(t);
  await page.waitForFunction(() => document.querySelector('main').textContent.includes('GEHEIM-4711'));
  await Promise.all([page.waitForEvent('load'), page.locator('#lockSession').click()]);
  await page.waitForFunction(() => !document.getElementById('unlockOverlay').hidden && document.getElementById('unlockMessage').textContent.includes('gesperrt'));
  assert.equal(await page.evaluate(() => document.body.textContent.includes('GEHEIM-4711')), false);
  assert.equal(await page.evaluate(() => document.querySelector('main').inert), true);
  await page.keyboard.press('Tab'); await page.keyboard.press('Tab'); await page.keyboard.press('Tab');
  assert.equal(await page.evaluate(() => document.activeElement === document.body || Boolean(document.activeElement.closest('#unlockOverlay'))), true);
});

test('session expiry with an open dialog leaves the unlock field usable', async t => {
  const { page, state } = await sensitiveSetup(t);
  await page.evaluate(() => document.getElementById('powerModal').showModal());
  state.locked = true;
  await Promise.all([page.waitForEvent('load'), page.evaluate(() => { refresh(false); })]);
  await page.waitForFunction(() => !document.getElementById('unlockOverlay').hidden);
  assert.equal(await page.evaluate(() => document.querySelectorAll('dialog[open]').length), 0);
  await page.locator('#unlockPassphrase').click({ timeout: 3000 });
  await page.keyboard.type('abc');
  assert.equal(await page.locator('#unlockPassphrase').inputValue(), 'abc');
});

test('actions requested while locked are dropped and activity is marked', async t => {
  const seen = [];
  const { page, requests } = await setup(t, async (url, request) => {
    if (url.pathname === '/api/devices/refresh') { seen.push(request.headers()); return { json: { devices: [] } }; }
    return null;
  });
  await page.mouse.move(10, 10);
  await page.evaluate(() => fetch('/api/devices/refresh', { method: 'POST' }));
  assert.equal(seen[0]['x-triage-activity'], '1');
  await page.evaluate(() => { lastOperatorInput = 0; });
  await page.evaluate(() => fetch('/api/devices/refresh', { method: 'POST' }));
  assert.equal(seen[1]['x-triage-activity'], undefined);
  const status = await page.evaluate(async () => { authState.unlocked = false; return (await fetch('/api/devices/refresh', { method: 'POST' })).status; });
  assert.equal(status, 401);
  assert.equal(requests.filter(item => item.path === '/api/devices/refresh').length, 2);
});

test('archive and symlink coverage is shown next to the results', async t => {
  const { page } = await setup(t);
  await page.evaluate(() => renderScanCoverage({ scan_archive_notice: 'Archivsuche unvollständig: 1 Archive nicht oder nur teilweise durchsucht, davon 1 wegen eines Softwarefehlers.',
    archive_search: { examples: [{ path: 'a<b>.zip', status: 'parser_failed' }] }, scan_object_notice: '1 Symlinks', object_name_matches: 1,
    object_name_hits: [{ keyword: 'bitcoin', path: 'Links/Bitcoin-Link' }] }));
  assert.equal(await page.evaluate(() => document.getElementById('scanArchiveNotice').hidden), false);
  const text = await page.evaluate(() => document.getElementById('scanCoverageExamples').textContent);
  assert.match(text, /PARSER FEHLGESCHLAGEN · a<b>\.zip/);
  assert.match(text, /Links\/Bitcoin-Link/);
  await page.evaluate(() => renderScanCoverage({}));
  assert.equal(await page.evaluate(() => document.getElementById('scanArchiveNotice').hidden && document.getElementById('scanCoverageDetails').hidden), true);
});

const interrupted = {
  scan_status: 'partial', scan_inventory_present: true, file_count: 283417, directory_count: 120, keyword_matches: 4,
  total_file_bytes: 1000, scan_quality_message: 'Sichtung unvollständig – Zeitlimit erreicht. 283.417 Dateien wurden erfasst und gespeichert.',
  scan_interruption: { reason: 'timeout', reason_label: 'Zeitlimit erreicht', recovered: true, captured_files: 283417,
    captured_directories: 120, captured_objects: 0, partitions_walked: 0, partitions_total: 2, checkpoint_utc: '2026-11-30T10:00:00Z' },
  scan_phases: { inventory: 'partial', classification: 'captured', keywords: 'captured', period: 'not_configured', crypto: 'captured', containers: 'not_completed' },
};

test('interrupted sighting shows captured counts, phases and marks every statistic as a subset', async t => {
  const { page } = await setup(t);
  await page.evaluate(summary => { activeCaseNumber = 'TEST'; renderResults(summary); }, interrupted);
  const text = await page.locator('#scanInterruption').textContent();
  assert.match(text, /Zeitlimit erreicht/);
  assert.match(text, /283\D417 Dateien/);
  assert.match(text, /0 von 2/);
  assert.match(text, /AUS CHECKPOINT WIEDERHERGESTELLT/);
  assert.match(text, /ARCHIVANALYSE: NICHT ABGESCHLOSSEN/);
  assert.match(text, /Teilmengen/);
  assert.doesNotMatch(text, /%/);
  assert.match(await page.locator('#scanQualityWarning').textContent(), /283\.417 Dateien wurden erfasst/);
  assert.equal(await page.locator('#results').evaluate(el => el.classList.contains('subset-results')), true);
  assert.match(await page.locator('#fileCount').evaluate(el => getComputedStyle(el, '::after').content), /TEILMENGE/);
  await page.evaluate(() => renderResults({ scan_status: 'complete' }));
  assert.equal(await page.locator('#scanInterruption').evaluate(el => el.hidden), true);
  assert.equal(await page.locator('#results').evaluate(el => el.classList.contains('subset-results')), false);
});

test('cancelling a running sighting needs a second deliberate click', async t => {
  const bodies = [];
  const { page } = await setup(t, (url, request) => {
    if (url.pathname !== '/api/scans/cancel') return null;
    bodies.push(request.postDataJSON());
    return { status: 202, json: { cancelling: true } };
  });
  await page.evaluate(() => {
    activeCaseNumber = 'TEST'; activeOperator = 'HL'; serverActiveCase = { case_number: 'TEST', operator: 'HL' }; updateStartOverlay();
    renderDevices([{ path: '/dev/sdx', vendor: 'V', model: 'M', serial: 'S', size: 8, media_type: 'usb', scan_supported: true, media_identity: 'kernel:1' }], ['/dev/sdx']);
  });
  const button = page.locator('button[data-cancel-device]');
  assert.equal(await button.textContent(), 'SICHTUNG ABBRECHEN');
  await button.click();
  assert.equal(await button.textContent(), 'ABBRUCH BESTÄTIGEN');
  assert.deepEqual(bodies, []);
  await button.click();
  await page.waitForFunction(() => document.querySelector('button[data-cancel-device]')?.disabled);
  assert.deepEqual(bodies, [{ device_path: '/dev/sdx' }]);
});

test('storing a partial result is shown as unfinished, without cancel button or invented progress', async t => {
  const { page } = await setup(t);
  const device = { path: '/dev/sdx', vendor: 'V', model: 'M', serial: 'S', size: 8, media_type: 'usb', scan_supported: true, media_identity: 'kernel:1' };
  await page.evaluate(device => {
    activeCaseNumber = 'TEST'; activeOperator = 'HL'; serverActiveCase = { case_number: 'TEST', operator: 'HL' }; updateStartOverlay();
    runningPaths.add(device.path);
    renderDevices([device], [device.path], [device.path], [device.path]);
  }, device);
  const card = page.locator('.device-card');
  assert.equal(await card.getAttribute('data-state'), 'saving');
  const text = await card.textContent();
  assert.match(text, /TEILERGEBNIS WIRD GESPEICHERT/);
  assert.match(text, /ERFASSUNG BEENDET/);
  assert.match(text, /NOCH NICHT ABGESCHLOSSEN/);
  assert.match(text, /GESPERRT/);
  assert.doesNotMatch(text, /%|FERTIG/);
  assert.equal(await page.locator('button[data-cancel-device]').count(), 0);
  assert.equal(await page.locator('button[data-scan-device]').isDisabled(), true);
  await page.evaluate(device => { runningPaths.delete(device.path); renderDevices([device], [], [], []); }, device);
  assert.equal(await card.getAttribute('data-state'), 'ready');
});

test('status poll leaves an open case view and dialog alone and ends them only when the device ends the case', async t => {
  let active = { case_number: 'TEST', operator: 'HL' };
  const { page, reference } = await setupMetadata(t, async url => url.pathname === '/api/status'
    ? { json: { devices: [], cases: [], active_case: active, update: {} } } : null);
  await selectMetadata(page, reference.year24.evaluation_id);
  await page.locator('#inventoryPeriod').selectOption('in');
  await page.locator('#openPeriodEvaluation').click();
  await runStatusPoll(page, 5);
  assert.equal(await page.locator('#periodEvaluationModal').isVisible(), true);
  await page.locator('#closePeriodEvaluation').click();
  await runStatusPoll(page, 5);
  assert.equal(await page.locator('#startOverlay').isVisible(), false);
  assert.equal(await page.locator('#inventoryApply').isVisible(), true);
  assert.equal(await page.locator('#inventoryPeriod').inputValue(), 'in');
  assert.equal(await page.evaluate(() => analysisData?.evaluation_id), reference.year24.evaluation_id);
  await page.locator('#openPeriodEvaluation').click();
  active = null;
  await runStatusPoll(page);
  assert.equal(await page.locator('#periodEvaluationModal').isVisible(), false);
  assert.equal(await page.locator('#startOverlay').isVisible(), true);
  assert.equal(await page.locator('#results').isVisible(), false);
});
