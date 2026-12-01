/**
 * Тесты страницы настроек: маршрут, чтение состояния, сохранение через
 * configEditor и фильтрация полей.
 */
import assert from 'node:assert/strict';
import { mkdtemp } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { apply } from '../index.mjs';
import { createSettingsHandler, pickEditableConfig } from '../src/settings-api.mjs';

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

function makeRequest({ method = 'GET', url = '/dekport-guard/api/state', headers = {}, body } = {}) {
  const chunks = body === undefined ? [] : [Buffer.from(JSON.stringify(body))];
  return {
    method,
    url,
    headers,
    async *[Symbol.asyncIterator]() {
      for (const chunk of chunks) yield chunk;
    },
  };
}

function makeResponse() {
  const result = { status: 0, headers: {}, body: '' };
  return {
    result,
    writeHead(status, headers) {
      result.status = status;
      result.headers = headers ?? {};
    },
    end(payload) {
      result.body = payload ?? '';
    },
  };
}

const deps = () => ({
  getState: async () => ({ version: '0.1.0', config: { mode: 'enforce' } }),
  saveConfig: async (patch) => ({ restarting: true, patch }),
  preview: async (text) => ({ masked: text.replace('42', 'XX'), placeholders: [] }),
});

await test('GET /state отдаёт состояние', async () => {
  const handler = createSettingsHandler({ ...deps() });
  const res = makeResponse();
  await handler(makeRequest(), res);
  assert.equal(res.result.status, 200);
  const body = JSON.parse(res.result.body);
  assert.equal(body.ok, true);
  assert.equal(body.version, '0.1.0');
});

await test('межсайтовый Origin отклоняется', async () => {
  const handler = createSettingsHandler({ ...deps() });
  const res = makeResponse();
  await handler(makeRequest({ headers: { origin: 'https://evil.example', host: 'local' } }), res);
  assert.equal(res.result.status, 403);
});

await test('POST /config передаёт патч в сохранение', async () => {
  const handler = createSettingsHandler({ ...deps() });
  const res = makeResponse();
  await handler(makeRequest({
    method: 'POST',
    url: '/dekport-guard/api/config',
    headers: { host: 'local', 'content-type': 'application/json' },
    body: { config: { mode: 'audit', pii: { inn: false }, allowlistValues: ['7707083893'] } },
  }), res);
  const body = JSON.parse(res.result.body);
  assert.equal(body.ok, true);
  assert.equal(body.patch.mode, 'audit');
  assert.equal(body.patch.pii.inn, false);
  assert.deepEqual(body.patch.allowlist.values, ['7707083893']);
});

await test('пустой патч отклоняется', async () => {
  const handler = createSettingsHandler({ ...deps() });
  const res = makeResponse();
  await handler(makeRequest({
    method: 'POST',
    url: '/dekport-guard/api/config',
    headers: { host: 'local' },
    body: { config: { mode: 'hack', unknown: 1 } },
  }), res);
  assert.equal(res.result.status, 400);
});

await test('POST /preview возвращает маску', async () => {
  const handler = createSettingsHandler({ ...deps() });
  const res = makeResponse();
  await handler(makeRequest({
    method: 'POST',
    url: '/dekport-guard/api/preview',
    headers: { host: 'local' },
    body: { text: 'ИНН 42' },
  }), res);
  const body = JSON.parse(res.result.body);
  assert.equal(body.masked, 'ИНН XX');
});

await test('pickEditableConfig отбрасывает мусор', () => {
  const patch = pickEditableConfig({
    mode: 'off', enabled: 'yes', failClosed: false,
    pii: { inn: true, nope: true },
    secrets: { cookies: true },
    allowlistValues: ['a', '', 42],
    dictionary: ['Проект', null],
    excludeHosts: [' Local.Relay ', '', 42],
    __proto__: { polluted: true },
  });
  assert.equal(patch.mode, 'off');
  assert.equal(patch.enabled, undefined);
  assert.equal(patch.failClosed, false);
  assert.deepEqual(patch.pii, { inn: true });
  assert.deepEqual(patch.secrets, { cookies: true });
  assert.deepEqual(patch.allowlist.values, ['a']);
  assert.deepEqual(patch.dictionary, ['Проект']);
  assert.deepEqual(patch.excludeHosts, ['local.relay']);
});

await test('apply регистрирует маршрут и сохраняет через configEditor', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'dekport-ui-'));
  const registered = [];
  const edits = [];
  const cleanups = [];
  const ctx = {
    logger: { info() {}, warn() {}, error() {}, debug() {} },
    get: (name) => {
      if (name === 'webserver') return { register: (route) => { registered.push(route); return () => {}; } };
      if (name === 'configEditor') return { edit: async (entry, update) => { edits.push(update({ mode: 'enforce', pii: { inn: true } })); } };
      if (name === 'tools') return { register: () => {} };
      return undefined;
    },
    fiber: { entry: { id: 'dekport-guard' } },
    effect: (factory) => { const dispose = factory(); if (typeof dispose === 'function') cleanups.push(dispose); },
  };

  await apply(ctx, { dir, mode: 'enforce', audit: { enabled: false } });
  try {
    assert.equal(registered.length, 1, 'маршрут должен быть зарегистрирован');
    assert.equal(registered[0].path, '/dekport-guard/api');

    const res = makeResponse();
    const { createServer } = await import('node:http');
    void createServer;
    // Вызываем обработчик напрямую: GET состояния.
    await registered[0].handler(makeRequest({ headers: { host: 'local' } }), res);
    const state = JSON.parse(res.result.body);
    assert.equal(state.ok, true);
    assert.equal(state.config.mode, 'enforce');
    assert.ok(state.categories.length > 15);

    const saveRes = makeResponse();
    await registered[0].handler(makeRequest({
      method: 'POST',
      url: '/dekport-guard/api/config',
      headers: { host: 'local' },
      body: { config: { mode: 'audit' } },
    }), saveRes);
    assert.equal(edits.length, 1);
    assert.equal(edits[0].mode, 'audit');
    assert.equal(edits[0].pii.inn, true, 'непереданные поля сохраняются');
  } finally {
    for (const dispose of cleanups) await dispose();
  }
});

console.log(`\n${passed} passed, ${failures.length} failed`);
if (failures.length > 0) process.exit(1);
