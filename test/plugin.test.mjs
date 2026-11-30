/**
 * Тест хост-плагина: монтирование через apply(), инструменты, снятие.
 *
 * Контекст DSH подменяется заглушкой: logger, tools и effect.
 */
import assert from 'node:assert/strict';
import { mkdtemp, readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import * as undici from 'undici';

import { apply } from '../index.mjs';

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

function createContext() {
  const registered = [];
  const cleanups = [];
  const logs = [];
  const logger = {
    info: (message) => logs.push(['info', message]),
    warn: (message) => logs.push(['warn', message]),
    error: (message) => logs.push(['error', message]),
    debug: () => {},
  };
  const tools = { register: (definition) => registered.push(definition) };
  const ctx = {
    logger,
    get: (name) => (name === 'tools' ? tools : undefined),
    effect: (factory) => {
      const disposer = factory();
      if (typeof disposer === 'function') cleanups.push(disposer);
    },
  };
  return { ctx, registered, cleanups, logs };
}

const originalDispatcher = undici.getGlobalDispatcher();

await test('apply монтирует диспетчер и регистрирует два инструмента', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'dekport-plugin-'));
  const { ctx, registered, cleanups } = createContext();
  await apply(ctx, { dir, mode: 'enforce', audit: { enabled: false } });
  try {
    assert.equal(registered.length, 2);
    assert.deepEqual(registered.map((tool) => tool.name).sort(), ['dekport_guard_preview', 'dekport_guard_status']);
    assert.notEqual(undici.getGlobalDispatcher(), originalDispatcher, 'диспетчер должен быть подменён');

    const key = await readFile(join(dir, 'dekport-guard.key'), 'utf8');
    assert.match(key, /^[0-9a-f]{64}\n$/);
  } finally {
    for (const dispose of cleanups) await dispose();
  }
  assert.equal(undici.getGlobalDispatcher(), originalDispatcher, 'после dispose диспетчер исходный');
});

await test('инструмент статуса отдаёт режим и не отдаёт ключ', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'dekport-plugin-'));
  const { ctx, registered, cleanups } = createContext();
  await apply(ctx, { dir, mode: 'audit', audit: { enabled: false } });
  try {
    const status = registered.find((tool) => tool.name === 'dekport_guard_status');
    const value = await status.execute();
    assert.equal(value.mode, 'audit');
    assert.equal(value.key.source, 'file');
    assert.equal(typeof value.key.fingerprint, 'string');
    assert.equal(value.key.key, undefined, 'сам ключ наружу не отдаётся');
    const rendered = status.output.render({}, value);
    assert.match(rendered[0].text, /Dekport Guard/);
  } finally {
    for (const dispose of cleanups) await dispose();
  }
});

await test('инструмент превью маскирует ИНН', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'dekport-plugin-'));
  const { ctx, registered, cleanups } = createContext();
  await apply(ctx, { dir, mode: 'enforce', audit: { enabled: false } });
  try {
    const preview = registered.find((tool) => tool.name === 'dekport_guard_preview');
    const value = await preview.execute({ text: 'ИНН 7707083893' });
    assert.equal(value.masked.includes('7707083893'), false);
    assert.match(value.masked, /\[\[INN_[0-9a-f]{8,16}\]\]/);
    assert.equal(value.placeholders[0].category, 'INN');
  } finally {
    for (const dispose of cleanups) await dispose();
  }
});

await test('mode off не монтирует ничего и не создаёт ключ', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'dekport-plugin-'));
  const { ctx, registered, cleanups } = createContext();
  await apply(ctx, { dir, mode: 'off' });
  try {
    assert.equal(registered.length, 0);
    assert.equal(undici.getGlobalDispatcher(), originalDispatcher);
    await assert.rejects(() => readFile(join(dir, 'dekport-guard.key'), 'utf8'));
  } finally {
    for (const dispose of cleanups) await dispose();
  }
});

await test('битый ключ в env не роняет хост, а логирует ошибку', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'dekport-plugin-'));
  const { ctx, registered, logs } = createContext();
  const previous = process.env.DEKPORT_GUARD_KEY;
  process.env.DEKPORT_GUARD_KEY = 'broken';
  try {
    await apply(ctx, { dir, mode: 'enforce', audit: { enabled: false } });
    assert.equal(registered.length, 0);
    assert.ok(logs.some(([level, message]) => level === 'error' && /НЕ маскируются/.test(message)));
    assert.equal(undici.getGlobalDispatcher(), originalDispatcher);
  } finally {
    if (previous === undefined) delete process.env.DEKPORT_GUARD_KEY;
    else process.env.DEKPORT_GUARD_KEY = previous;
  }
});

console.log(`\n${passed} passed, ${failures.length} failed`);
if (failures.length > 0) process.exit(1);
