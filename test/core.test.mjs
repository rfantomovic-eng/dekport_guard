/**
 * Тесты ядра: движок, конфиг, ключ, аудит.
 *
 * Детекторы подменяются заглушкой, чтобы проверять механику движка отдельно.
 */
import assert from 'node:assert/strict';
import { mkdtemp, readFile, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { createAudit } from '../src/audit.mjs';
import { normalizeConfig, resolveDataDir } from '../src/config.mjs';
import { createEngine } from '../src/engine.mjs';
import { keyFingerprint, loadKey } from '../src/key.mjs';

let passed = 0;
const failures = [];

async function test(name, fn) {
  try {
    await fn();
    passed += 1;
    console.log(`ok  ${name}`);
  } catch (error) {
    failures.push({ name, error });
    console.error(`FAIL ${name}: ${error.message}`);
  }
}

function innChecksum(digits) {
  const weights = [2, 4, 10, 3, 5, 9, 4, 6, 8];
  const sum = digits.slice(0, 9).reduce((acc, d, i) => acc + d * weights[i], 0);
  return (sum % 11) % 10 === digits[9];
}

const stubDetectors = {
  detect(text) {
    const found = [];
    for (const match of text.matchAll(/\b\d{10}\b/g)) {
      if (innChecksum([...match[0]].map(Number))) {
        found.push({ start: match.index, end: match.index + 10, category: 'INN', value: match[0], rule: 'inn10-checksum' });
      }
    }
    for (const match of text.matchAll(/\b\d{3}-\d{3}-\d{3} \d{2}\b/g)) {
      found.push({ start: match.index, end: match.index + match[0].length, category: 'SNILS', value: match[0], rule: 'snils-checksum' });
    }
    return found;
  },
};

const key = Buffer.alloc(32, 7);
const baseConfig = normalizeConfig({});

await test('maskText маскирует и не теряет текст', () => {
  const engine = createEngine({ key, detectorSet: stubDetectors, config: baseConfig });
  const result = engine.maskText('ИНН 7707083893 и СНИЛС 112-233-445 95');
  assert.equal(result.masked.includes('7707083893'), false);
  assert.match(result.masked, /\[\[INN_[0-9a-f]{8,16}\]\]/);
  assert.match(result.masked, /\[\[SNILS_[0-9a-f]{8,16}\]\]/);
  assert.equal(result.stats.length, 2);
});

await test('restoreText возвращает оригинал байт-в-байт', () => {
  const engine = createEngine({ key, detectorSet: stubDetectors, config: baseConfig });
  const text = 'ИНН 7707083893, тел. +7 999 123-45-67';
  const result = engine.maskText(text);
  assert.equal(engine.restoreText(result.masked, result.map), text);
});

await test('плейсхолдеры детерминированы в пределах запроса', () => {
  const engine = createEngine({ key, detectorSet: stubDetectors, config: baseConfig });
  const body = { a: 'ИНН 7707083893', b: ['снова 7707083893'] };
  const result = engine.maskBody(body);
  const tokens = new Set(result.stats.map((s) => s.placeholder));
  assert.equal(tokens.size, 1);
  assert.equal(result.stats[0].occurrences, 2);
});

await test('maskBody не трогает ключи объектов', () => {
  const engine = createEngine({ key, detectorSet: stubDetectors, config: baseConfig });
  const result = engine.maskBody({ '7707083893': 'ИНН 7707083893' });
  assert.ok(Object.keys(result.body).includes('7707083893'));
  assert.equal(result.body['7707083893'].includes('7707083893'), false);
});

await test('reasoning-блоки не маскируются', () => {
  const engine = createEngine({ key, detectorSet: stubDetectors, config: baseConfig });
  const body = {
    messages: [{
      role: 'assistant',
      content: [
        { type: 'thinking', thinking: 'проверяю ИНН 7707083893', signature: 'sig-abc' },
        { type: 'text', text: 'ИНН 7707083893' },
      ],
    }],
  };
  const result = engine.maskBody(body);
  const blocks = result.body.messages[0].content;
  assert.equal(blocks[0].thinking, 'проверяю ИНН 7707083893', 'thinking не должен меняться');
  assert.equal(blocks[0].signature, 'sig-abc', 'подпись не должна меняться');
  assert.equal(blocks[1].text.includes('7707083893'), false, 'обычный текст маскируется');
});

await test('allowlist.values запрещает маскирование', () => {
  const config = normalizeConfig({ allowlist: { values: ['7707083893'], patterns: [] } });
  const engine = createEngine({ key, detectorSet: stubDetectors, config });
  const result = engine.maskText('ИНН 7707083893');
  assert.equal(result.masked, 'ИНН 7707083893');
  assert.equal(result.stats.length, 0);
});

await test('allowlist.patterns запрещает маскирование по regex', () => {
  const config = normalizeConfig({ allowlist: { values: [], patterns: ['/^7707/'] } });
  const engine = createEngine({ key, detectorSet: stubDetectors, config });
  const result = engine.maskText('ИНН 7707083893');
  assert.equal(result.stats.length, 0);
});

await test('конфиг: дефолты и нормализация мусора', () => {
  const config = normalizeConfig({ mode: 'hack', failClosed: 'yes', dir: 42, pii: { inn: false } });
  assert.equal(config.mode, 'enforce');
  assert.equal(config.failClosed, true);
  assert.equal(config.dir, '');
  assert.equal(config.pii.inn, false);
  assert.equal(config.pii.snils, true);
  assert.equal(config.secrets.cookies, false);
});

await test('resolveDataDir учитывает DSH_HOME', () => {
  const dir = resolveDataDir(normalizeConfig({}), { DSH_HOME: '/tmp/dsh-home' });
  assert.equal(dir, '/tmp/dsh-home/dekport-guard');
});

await test('loadKey создаёт ключ 0600 и переиспользует его', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'dekport-key-'));
  const first = await loadKey({ dir, env: {} });
  assert.equal(first.source, 'file');
  assert.equal(first.key.length, 32);
  const info = await stat(join(dir, 'dekport-guard.key'));
  assert.equal(info.mode & 0o777, 0o600);
  const second = await loadKey({ dir, env: {} });
  assert.deepEqual(second.key, first.key);
});

await test('loadKey: env имеет приоритет, битый env — ошибка', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'dekport-key-'));
  const hex = '11'.repeat(32);
  const fromEnv = await loadKey({ dir, env: { DEKPORT_GUARD_KEY: hex } });
  assert.equal(fromEnv.source, 'env');
  assert.equal(fromEnv.key.toString('hex'), hex);
  await assert.rejects(() => loadKey({ dir, env: { DEKPORT_GUARD_KEY: 'short' } }));
});

await test('fingerprint стабилен и короткий', () => {
  const print = keyFingerprint(key);
  assert.equal(print.length, 12);
  assert.equal(print, keyFingerprint(Buffer.from(key)));
  assert.notEqual(print, keyFingerprint(Buffer.alloc(32, 8)));
});

await test('аудит не пишет оригиналы и считает статистику', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'dekport-audit-'));
  const audit = createAudit({ dir, retentionDays: 90, key });
  await audit.record({ direction: 'request', host: 'api.example', model: 'm', category: 'INN', placeholder: '[[INN_abcd1234]]', rule: 'inn10-checksum', value: '7707083893' });
  await audit.close();
  const day = new Date().toISOString().slice(0, 10);
  const content = await readFile(join(dir, `${day}.jsonl`), 'utf8');
  assert.equal(content.includes('7707083893'), false);
  assert.equal(content.includes('valueFp'), true);
  assert.equal(audit.stats.total, 1);
  assert.equal(audit.stats.byCategory.INN, 1);
});

await test('аудит удаляет старые файлы по retention', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'dekport-audit-'));
  await writeFile(join(dir, '2020-01-01.jsonl'), '{}\n');
  const audit = createAudit({ dir, retentionDays: 30, key });
  const result = await audit.cleanup();
  assert.equal(result.removed, 1);
  await audit.close();
});

console.log(`\n${passed} passed, ${failures.length} failed`);
if (failures.length > 0) process.exit(1);
