/**
 * Полностековый тест: реальные детекторы + движок + транспорт + undici.
 *
 * Поднимает локальный HTTP-сервер, который играет роль провайдера модели,
 * и проверяет, что провайдер получает плейсхолдеры, а клиент — оригиналы.
 */
import assert from 'node:assert/strict';
import http from 'node:http';
import { createGzip } from 'node:zlib';

import * as undici from 'undici';

import { normalizeConfig } from '../src/config.mjs';
import { createDetectorSet } from '../src/detect/index.mjs';
import { createEngine } from '../src/engine.mjs';
import { installDispatcher } from '../src/transport.mjs';

const key = Buffer.alloc(32, 0x21);
const config = normalizeConfig({});

const INN = '7707083893';
const PLACEHOLDER_RE = /\[\[INN_[0-9a-f]{8,16}\]\]/;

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

function engine() {
  return createEngine({ key, detectorSet: createDetectorSet(config), config });
}

function startServer(handler) {
  return new Promise((resolve) => {
    const server = http.createServer(handler);
    server.listen(0, '127.0.0.1', () => resolve({ server, port: server.address().port }));
  });
}

const readBody = (req) => new Promise((resolve) => {
  let data = '';
  req.setEncoding('utf8');
  req.on('data', (chunk) => { data += chunk; });
  req.on('end', () => resolve(data));
});

async function withGuard(options, fn) {
  const inst = await installDispatcher({ engine: engine(), options: { mode: 'enforce', failClosed: true, restore: true, promptHint: false, ...options }, undici });
  try {
    return await fn();
  } finally {
    await inst.uninstall();
  }
}

await test('провайдер получает плейсхолдеры, клиент — оригинал (JSON)', async () => {
  let received = '';
  const { server, port } = await startServer(async (req, res) => {
    received = await readBody(req);
    const parsed = JSON.parse(received);
    const token = PLACEHOLDER_RE.exec(parsed.messages.at(-1).content)[0];
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ content: `Подтверждаю: ${token}` }));
  });
  try {
    await withGuard({}, async () => {
      const response = await fetch(`http://127.0.0.1:${port}/v1/messages`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ model: 'deepseek-flash', messages: [{ role: 'user', content: `ИНН ${INN}` }] }),
      });
      const body = await response.json();
      assert.equal(received.includes(INN), false, 'провайдер не должен видеть ИНН');
      assert.match(received, PLACEHOLDER_RE);
      assert.equal(body.content, `Подтверждаю: ${INN}`, 'клиент должен получить оригинал');
    });
  } finally {
    server.close();
  }
});

await test('ответ SSE восстанавливается, даже если токен разрезан', async () => {
  const { server, port } = await startServer(async (req, res) => {
    const body = await readBody(req);
    const token = PLACEHOLDER_RE.exec(body)[0];
    const cut = Math.floor(token.length / 2);
    res.writeHead(200, { 'content-type': 'text/event-stream' });
    res.write(`data: {"delta":"ИНН ${token.slice(0, cut)}`);
    setTimeout(() => {
      res.write(`${token.slice(cut)}"}\n\n`);
      res.end('data: [DONE]\n\n');
    }, 20);
  });
  try {
    await withGuard({}, async () => {
      const response = await fetch(`http://127.0.0.1:${port}/v1/messages`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ messages: [{ role: 'user', content: `ИНН ${INN}` }] }),
      });
      const text = await response.text();
      assert.ok(text.includes(`ИНН ${INN}`), `SSE не восстановлен: ${text}`);
    });
  } finally {
    server.close();
  }
});

await test('gzip-ответ восстанавливается', async () => {
  const { server, port } = await startServer(async (req, res) => {
    const body = JSON.parse(await readBody(req));
    const token = PLACEHOLDER_RE.exec(JSON.stringify(body))[0];
    res.writeHead(200, { 'content-type': 'application/json', 'content-encoding': 'gzip' });
    const gzip = createGzip();
    gzip.pipe(res);
    gzip.end(JSON.stringify({ content: `ИНН ${token}` }));
  });
  try {
    await withGuard({}, async () => {
      const response = await fetch(`http://127.0.0.1:${port}/v1/messages`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ messages: [{ role: 'user', content: `ИНН ${INN}` }] }),
      });
      const body = await response.json();
      assert.equal(body.content, `ИНН ${INN}`, 'gzip-ответ должен вернуться с оригиналом');
    });
  } finally {
    server.close();
  }
});

await test('mode audit: провайдер видит оригинал, аудит вызван', async () => {
  let received = '';
  const audit = [];
  const { server, port } = await startServer(async (req, res) => {
    received = await readBody(req);
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ ok: true }));
  });
  try {
    await withGuard({ mode: 'audit', onAudit: (entry) => audit.push(entry) }, async () => {
      await fetch(`http://127.0.0.1:${port}/v1/messages`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ messages: [{ role: 'user', content: `ИНН ${INN}` }] }),
      });
      assert.equal(received.includes(INN), true, 'в audit-режиме оригинал уходит на провод');
      assert.ok(audit.some((entry) => entry.category === 'INN'), 'аудит должен увидеть ИНН');
      const inn = audit.find((entry) => entry.category === 'INN');
      assert.match(inn.valueFp, /^[0-9a-f]{16}$/, 'аудит получает HMAC-отпечаток, а не оригинал');
      assert.equal(JSON.stringify(inn).includes(INN), false, 'оригинала в записи быть не должно');
    });
  } finally {
    server.close();
  }
});

await test('promptHint дописывается в system, а не в messages', async () => {
  let received = '';
  const { server, port } = await startServer(async (req, res) => {
    received = await readBody(req);
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end('{}');
  });
  try {
    await withGuard({ promptHint: true }, async () => {
      await fetch(`http://127.0.0.1:${port}/v1/messages`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          model: 'deepseek-flash',
          system: 'Базовый системный промпт.',
          messages: [{ role: 'user', content: 'привет' }],
        }),
      });
      const body = JSON.parse(received);
      assert.match(body.system, /Базовый системный промпт/);
      assert.match(body.system, /CATEGORY_hex|токены вида/i, 'подсказка должна быть в system');
      assert.equal(body.messages[0].role, 'user', 'messages не должны получать system-роль');
    });
  } finally {
    server.close();
  }
});

await test('uninstall возвращает исходное поведение', async () => {
  let received = '';
  const { server, port } = await startServer(async (req, res) => {
    received = await readBody(req);
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end('{}');
  });
  try {
    const inst = await installDispatcher({ engine: engine(), options: { mode: 'enforce', failClosed: true, restore: true, promptHint: false }, undici });
    await inst.uninstall();
    await fetch(`http://127.0.0.1:${port}/v1/messages`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ messages: [{ role: 'user', content: `ИНН ${INN}` }] }),
    });
    assert.equal(received.includes(INN), true, 'после uninstall тело не маскируется');
  } finally {
    server.close();
  }
});

console.log(`\n${passed} passed, ${failures.length} failed`);
if (failures.length > 0) process.exit(1);
