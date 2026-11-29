import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import AxeBuilder from '@axe-core/playwright';
import { chromium } from 'playwright';
import { preview } from 'vite';
import { responses, url } from './fixtures.mjs';

const locales = {};
for (const language of ['en', 'ar']) {
  locales[language] = JSON.parse(await readFile(new URL(`../../src/i18n/locales/${language}.json`, import.meta.url)));
}

async function audit(page, description) {
  await page.evaluate(() => document.fonts.ready);
  await page.evaluate(() => Promise.all(document.getAnimations()
    .filter(animation => animation.effect?.getComputedTiming().iterations !== Infinity)
    .map(animation => animation.finished.catch(() => {}))));
  const { violations } = await new AxeBuilder({ page }).analyze();
  const nodes = violations.reduce((count, rule) => count + rule.nodes.length, 0);
  console.log(`${description}: ${violations.length} rules, ${nodes} nodes`);
  for (const rule of violations) {
    for (const node of rule.nodes) console.log(`  ${rule.id} ${node.target} — ${node.failureSummary}`);
  }
  if (violations.length) process.exitCode = 1;
}

async function auditRoute(page, route, language, mode, base) {
  const t = locales[language];
  await page.goto(`${base}/${route}`);
  if (language === 'en') await page.getByRole('button', { name: locales.ar.app.switchLanguage, exact: true }).click();
  await page.locator(`html[lang="${language}"][dir="${language === 'ar' ? 'rtl' : 'ltr'}"]`).waitFor();
  assert.equal(await page.locator('html').evaluate(el => getComputedStyle(el).colorScheme), mode);
  await page.getByRole('heading', { level: 1, name: t.nav[route], exact: true }).waitFor();
  const main = page.getByRole('main');
  const row = main.locator('tbody tr').first();
  const technique = main.getByRole('button', { name: /TEST-1/ });
  const ready = {
    scan: main.getByText(t.extensionPairing.statusUnpaired, { exact: true }),
    stats: main.getByRole('heading', { name: t.stats.bySourceHeading }),
    attack: technique,
  };
  await (ready[route] ?? row).waitFor();
  await page.waitForLoadState('networkidle');
  const label = `${language} ${mode} /${route}`;
  await audit(page, `${label} initial`);

  let detail;
  switch (route) {
    case 'scan':
      await main.getByLabel(t.scan.textLabel, { exact: true }).fill('Invented audit message');
      await main.getByRole('button', { name: t.scan.submit }).click();
      detail = main.getByRole('heading', { name: t.advice.heading });
      break;
    case 'indicators':
      await main.getByLabel(t.indicators.value, { exact: true }).fill(url);
      await main.getByRole('button', { name: t.indicators.search }).click();
      detail = main.getByText(t.indicators.firstSeen, { exact: false }).first();
      break;
    case 'attack':
      await technique.click();
      detail = main.getByRole('heading', { name: /TEST-1/ });
      break;
    case 'incidents':
    case 'files':
    case 'network':
    case 'devices': {
      await row.click();
      const marker = {
        incidents: t.incidents.startInvestigating, files: t.files.noIncident,
        network: t.network.noIncident, devices: t.devices.noneCounted,
      };
      detail = main.getByText(marker[route], { exact: true });
      break;
    }
    default:
      return;
  }
  await detail.waitFor();
  await audit(page, `${label} detail`);
}

async function auditMode(browser, base, language, mode) {
  const context = await browser.newContext({
    viewport: { width: 1366, height: 900 }, colorScheme: mode, reducedMotion: 'reduce', serviceWorkers: 'block',
  });
  try {
    const errors = [];
    await context.route('**/*', async route => {
      const target = new URL(route.request().url());
      if (target.origin !== base) return route.abort();
      if (!target.pathname.startsWith('/api/')) return route.continue();
      const path = target.pathname.slice(4);
      if (Object.hasOwn(responses, path)) return route.fulfill({ json: responses[path] });
      errors.push('Missing fixture for ' + path);
      return route.abort();
    });
    const page = await context.newPage();
    page.on('pageerror', error => errors.push(error.message));
    for (const route of Object.keys(locales[language].nav)) {
      await auditRoute(page, route, language, mode, base);
      assert.deepEqual(errors, [], `${language} ${mode} /${route}: ${errors.join(', ')}`);
    }
  } finally {
    await context.close();
  }
}

// Serve the production build, with no Vite API proxy or backend.
const server = await preview({ configFile: false, preview: { host: '127.0.0.1', port: 0 } });
try {
  const base = `http://127.0.0.1:${server.httpServer.address().port}`;
  const browser = await chromium.launch();
  try {
    console.log(`Chromium ${browser.version()}`);
    for (const language of ['en', 'ar']) {
      await Promise.all(['light', 'dark'].map(mode => auditMode(browser, base, language, mode)));
    }
  } finally {
    await browser.close();
  }
} finally {
  await server.close();
}
