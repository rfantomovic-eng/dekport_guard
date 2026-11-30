// Интеграционные тесты транспортного слоя Dekport Guard.
// Запуск: node test/transport.test.mjs (код выхода 1 при провале).

import assert from 'node:assert/strict';
import http from 'node:http';
import zlib from 'node:zlib';

import * as undici from 'undici';

import { createRestorer } from '../src/stream.mjs';
import { installDispatcher } from '../src/transport.mjs';

const ORIGINAL_DISPATCHER = undici.getGlobalDispatcher();
const INN = '7707083893';
const PLACEHOLDER = '[[INN_test1234]]';
const HINT = 'Не переписывай и не изменяй токены вида [[CATEGORY_hex]] — это защищённые значения.';

const tests = [];
function test(name, fn) {
  tests.push({ name, fn });
}

// --- вспомогательное ------------------------------------------------------

function createEngineStub({ throwOnMask = false } = {}) {
  return {
    maskBody(body) {
      if (throwOnMask) throw new Error('stub engine failure');
      let occurrences = 0;
      const map = new Map();

      const walk = (value) => {
        if (typeof value === 'string') {
          if (!value.includes(INN)) return value;
          occurrences += value.split(INN).length - 1;
          map.set(PLACEHOLDER, INN);
          return value.split(INN).join(PLACEHOLDER);
        }
        if (Array.isArray(value)) return value.map(walk);
        if (value && typeof value === 'object') {
          const out = {};
          for (const [key, child] of Object.entries(value)) out[key] = walk(child);
          return out;
        }
        return value;
      };

      const masked = walk(body);
      const stats = occurrences > 0
        ? [{ category: 'INN', placeholder: PLACEHOLDER, rule: 'stub-inn', occurrences }]
        : [];
      return { body: masked, map, stats };
    },
    restoreText(text) {
      return text.split(PLACEHOLDER).join(INN);
    },
  };
}

function startServer(onRequest) {
  return new Promise((resolve, reject) => {
    const server = http.createServer((req, res) => {
      const chunks = [];
      req.on('data', (chunk) => chunks.push(chunk));
      req.on('error', (err) => res.destroy(err));
      req.on('end', () => {
        Promise.resolve()
          .then(() => onRequest(req, res, Buffer.concat(chunks).toString('utf8')))
          .catch((err) => {
            if (!res.headersSent) res.writeHead(500, { 'content-type': 'application/json' });
            res.end(JSON.stringify({ error: String(err && err.message) }));
          });
      });
    });
    server.on('error', reject);
    server.listen(0, '127.0.0.1', () => resolve(server));
  });
}

async function stopServer(server) {
  await new Promise((resolve) => {
    server.close(() => resolve());
    server.closeAllConnections?.();
  });
}

function urlFor(server, path) {
  return `http://127.0.0.1:${server.address().port}${path}`;
}

function postJson(url, payload) {
  return fetch(url, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

async function withGuard(run, { options = {}, engine = createEngineStub() } = {}) {
  const guard = await installDispatcher({ engine, options, undici });
  try {
    return await run();
  } finally {
    guard.uninstall();
    assert.equal(undici.getGlobalDispatcher(), ORIGINAL_DISPATCHER, 'uninstall должен вернуть исходный диспетчер');
  }
}

// --- 1. маскирование запроса ---------------------------------------------

test('1. запрос с messages уходит замаскированным', async () => {
  const requests = [];
  const audit = [];
  const server = await startServer((req, res, body) => {
    requests.push({ body, headers: req.headers });
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ ok: true }));
  });

  try {
    await withGuard(async () => {
      const res = await postJson(urlFor(server, '/v1/chat/completions'), {
        model: 'stub-model',
        messages: [{ role: 'user', content: `ИНН ${INN}` }],
      });
      assert.equal(res.status, 200);
      await res.text();
    }, { options: { onAudit: (entry) => audit.push(entry) } });
  } finally {
    await stopServer(server);
  }

  assert.equal(requests.length, 1);
  const wire = requests[0];
  assert.ok(!wire.body.includes(INN), 'оригинал не должен уходить на провод');
  assert.ok(wire.body.includes(PLACEHOLDER), 'на проводе должен быть плейсхолдер');
  assert.equal(Number(wire.headers['content-length']), Buffer.byteLength(wire.body), 'content-length обновлён');
  assert.doesNotThrow(() => JSON.parse(wire.body));

  // onAudit работает и в enforce-режиме, без оригиналов.
  assert.equal(audit.length, 1);
  assert.equal(audit[0].direction, 'request');
  assert.equal(audit[0].category, 'INN');
  assert.equal(audit[0].placeholder, PLACEHOLDER);
  assert.equal(audit[0].model, 'stub-model');
  assert.equal(audit[0].rule, 'stub-inn');
  assert.equal(audit[0].occurrences, 1);
  assert.ok(!JSON.stringify(audit).includes(INN));
});

// --- 2. восстановление JSON ----------------------------------------------

test('2. JSON-ответ восстанавливается на клиенте', async () => {
  const requests = [];
  const server = await startServer((req, res, body) => {
    requests.push(body);
    res.writeHead(200, { 'content-type': 'application/json; charset=utf-8' });
    res.end(JSON.stringify({ reply: `клиент ${PLACEHOLDER}` }));
  });

  try {
    await withGuard(async () => {
      const res = await postJson(urlFor(server, '/v1/chat'), {
        model: 'stub-model',
        messages: [{ role: 'user', content: `ИНН ${INN}` }],
      });
      assert.equal(res.status, 200);
      assert.equal(res.headers.get('content-encoding'), null);
      assert.equal(Number(res.headers.get('content-length')), Buffer.byteLength(JSON.stringify({ reply: `клиент ${INN}` })));
      const data = await res.json();
      assert.equal(data.reply, `клиент ${INN}`);
    });
  } finally {
    await stopServer(server);
  }

  assert.equal(requests.length, 1);
  assert.ok(requests[0].includes(PLACEHOLDER));
  assert.ok(!requests[0].includes(INN));
});

// --- 3. потоковый SSE с разорванным плейсхолдером -------------------------

test('3. SSE: плейсхолдер, разорванный между чанками, восстанавливается', async () => {
  const requests = [];
  const server = await startServer((req, res, body) => {
    requests.push(body);
    res.writeHead(200, { 'content-type': 'text/event-stream', 'cache-control': 'no-cache' });
    res.write('data: {"text":"ИНН ');
    setTimeout(() => res.write('[[INN_te'), 20);
    setTimeout(() => {
      res.write('st1234]]"}\r\n\r\n');
      res.end();
    }, 50);
  });

  try {
    await withGuard(async () => {
      const res = await postJson(urlFor(server, '/v1/chat'), {
        model: 'stub-model',
        messages: [{ role: 'user', content: `ИНН ${INN}` }],
      });
      assert.equal(res.status, 200);
      assert.match(res.headers.get('content-type'), /text\/event-stream/);
      assert.equal(res.headers.get('content-length'), null);
      const text = await res.text();
      assert.equal(text, `data: {"text":"ИНН ${INN}"}\r\n\r\n`);
      assert.ok(!text.includes('[[INN_te'));
    });
  } finally {
    await stopServer(server);
  }

  assert.equal(requests.length, 1);
  assert.ok(requests[0].includes(PLACEHOLDER));
});

// --- 4. сжатые ответы -----------------------------------------------------

test('4. gzip/deflate/br ответы распаковываются и восстанавливаются', async () => {
  const encode = {
    gzip: (buf) => zlib.gzipSync(buf),
    deflate: (buf) => zlib.deflateSync(buf),
    br: (buf) => zlib.brotliCompressSync(buf),
  };
  const payload = JSON.stringify({ reply: `номер ${PLACEHOLDER}` });

  const server = await startServer((req, res) => {
    const coding = req.url.slice(1);
    const compressed = encode[coding](Buffer.from(payload, 'utf8'));
    res.writeHead(200, {
      'content-type': 'application/json',
      'content-encoding': coding,
      'content-length': compressed.length,
    });
    res.end(compressed);
  });

  try {
    await withGuard(async () => {
      for (const coding of Object.keys(encode)) {
        const res = await postJson(urlFor(server, `/${coding}`), {
          model: 'stub-model',
          messages: [{ role: 'user', content: `ИНН ${INN}` }],
        });
        assert.equal(res.status, 200, codingsName(coding));
        assert.equal(res.headers.get('content-encoding'), null, codingsName(coding));
        const data = await res.json();
        assert.equal(data.reply, `номер ${INN}`, codingsName(coding));
      }
    });
  } finally {
    await stopServer(server);
  }
});

function codingsName(coding) {
  return `content-encoding: ${coding}`;
}

// --- 5. audit -------------------------------------------------------------

test("5. mode: 'audit' — на провод уходит оригинал, onAudit вызван, ответ не тронут", async () => {
  const requests = [];
  const audit = [];
  const server = await startServer((req, res, body) => {
    requests.push(body);
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ reply: `клиент ${PLACEHOLDER}` }));
  });

  try {
    await withGuard(async () => {
      const res = await postJson(urlFor(server, '/v1/chat'), {
        model: 'stub-model',
        messages: [{ role: 'user', content: `ИНН ${INN}` }],
      });
      const data = await res.json();
      assert.equal(data.reply, `клиент ${PLACEHOLDER}`, 'в audit ответ не восстанавливается');
    }, { options: { mode: 'audit', onAudit: (entry) => audit.push(entry) } });
  } finally {
    await stopServer(server);
  }

  assert.equal(requests.length, 1);
  assert.ok(requests[0].includes(INN), 'в audit оригинал уходит на провод');
  assert.ok(!requests[0].includes(PLACEHOLDER));

  assert.equal(audit.length, 1);
  const entry = audit[0];
  assert.equal(entry.direction, 'request');
  assert.match(entry.host, /^127\.0\.0\.1:\d+$/);
  assert.equal(entry.model, 'stub-model');
  assert.equal(entry.category, 'INN');
  assert.equal(entry.placeholder, PLACEHOLDER);
  assert.equal(entry.rule, 'stub-inn');
  assert.equal(entry.occurrences, 1);
  assert.ok(!JSON.stringify(audit).includes(INN), 'в аудите не должно быть оригиналов');
});

// --- 6. excludeHosts ------------------------------------------------------

test('6. excludeHosts — запрос не маскируется', async () => {
  const requests = [];
  const server = await startServer((req, res, body) => {
    requests.push(body);
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ reply: `клиент ${PLACEHOLDER}` }));
  });

  try {
    await withGuard(async () => {
      const res = await postJson(urlFor(server, '/v1/chat'), {
        model: 'stub-model',
        messages: [{ role: 'user', content: `ИНН ${INN}` }],
      });
      assert.equal((await res.json()).reply, `клиент ${PLACEHOLDER}`);
    }, { options: { excludeHosts: ['127.0.0.1'] } });
  } finally {
    await stopServer(server);
  }

  assert.equal(requests.length, 1);
  assert.ok(requests[0].includes(INN));
  assert.ok(!requests[0].includes(PLACEHOLDER));
});

// --- 7. failClosed --------------------------------------------------------

test('7. failClosed: true и падающий engine — запрос не доходит до сервера', async () => {
  let hits = 0;
  const server = await startServer((req, res) => {
    hits += 1;
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end('{}');
  });

  try {
    await withGuard(async () => {
      await assert.rejects(
        () => postJson(urlFor(server, '/v1/chat'), {
          model: 'stub-model',
          messages: [{ role: 'user', content: `ИНН ${INN}` }],
        }),
        'fetch должен отклониться при fail-closed',
      );
    }, { options: { failClosed: true }, engine: createEngineStub({ throwOnMask: true }) });
  } finally {
    await stopServer(server);
  }

  assert.equal(hits, 0, 'сервер не должен был получить запрос');
});

// --- 8. uninstall ---------------------------------------------------------

test('8. uninstall() возвращает исходный диспетчер и снимает маскирование', async () => {
  const requests = [];
  const server = await startServer((req, res, body) => {
    requests.push(body);
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end('{"ok":true}');
  });

  const guard = await installDispatcher({
    engine: createEngineStub(),
    options: { failClosed: true },
    undici,
  });

  try {
    assert.notEqual(undici.getGlobalDispatcher(), ORIGINAL_DISPATCHER, 'диспетчер подменён');
    await (await postJson(urlFor(server, '/masked'), {
      model: 'stub-model',
      messages: [{ role: 'user', content: `ИНН ${INN}` }],
    })).text();

    assert.equal(guard.uninstall(), ORIGINAL_DISPATCHER);
    assert.equal(undici.getGlobalDispatcher(), ORIGINAL_DISPATCHER, 'исходный диспетчер восстановлен');

    await (await postJson(urlFor(server, '/plain'), {
      model: 'stub-model',
      messages: [{ role: 'user', content: `ИНН ${INN}` }],
    })).text();
  } finally {
    guard.uninstall();
    await stopServer(server);
    assert.equal(undici.getGlobalDispatcher(), ORIGINAL_DISPATCHER);
  }

  assert.equal(requests.length, 2);
  assert.ok(requests[0].includes(PLACEHOLDER), 'до uninstall запрос маскировался');
  assert.ok(requests[0].includes(INN) === false);
  assert.ok(requests[1].includes(INN), 'после uninstall запрос уходит как есть');
});

// --- 9. тело без ключей модели -------------------------------------------

test('9. тело без ключей модели не маскируется и не ломается', async () => {
  const requests = [];
  const server = await startServer((req, res, body) => {
    requests.push({ body, headers: req.headers });
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ ok: true }));
  });

  try {
    await withGuard(async () => {
      const res = await postJson(urlFor(server, '/other'), { foo: 1, note: `ИНН ${INN}` });
      assert.equal(res.status, 200);
      assert.deepEqual(await res.json(), { ok: true });
    });
  } finally {
    await stopServer(server);
  }

  assert.equal(requests.length, 1);
  assert.equal(requests[0].body, JSON.stringify({ foo: 1, note: `ИНН ${INN}` }));
  assert.equal(Number(requests[0].headers['content-length']), Buffer.byteLength(requests[0].body));
});

// --- 10. promptHint -------------------------------------------------------

test('10. promptHint добавляет системное сообщение перед маскированием', async () => {
  const requests = [];
  const server = await startServer((req, res, body) => {
    requests.push(body);
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end('{}');
  });

  try {
    await withGuard(async () => {
      await (await postJson(urlFor(server, '/v1/chat'), {
        model: 'stub-model',
        messages: [{ role: 'user', content: `ИНН ${INN}` }],
      })).text();
    });
  } finally {
    await stopServer(server);
  }

  const parsed = JSON.parse(requests[0]);
  assert.deepEqual(parsed.messages[0], { role: 'system', content: HINT });
  assert.equal(parsed.messages[1].content, `ИНН ${PLACEHOLDER}`);
});

// --- 11. failClosed: false ------------------------------------------------

test('11. failClosed: false — при ошибке engine запрос уходит оригиналом с warn', async () => {
  const requests = [];
  const warnings = [];
  const server = await startServer((req, res, body) => {
    requests.push(body);
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end('{"ok":true}');
  });
  const logger = { warn: (message) => warnings.push(String(message)) };

  try {
    await withGuard(async () => {
      const res = await postJson(urlFor(server, '/v1/chat'), {
        model: 'stub-model',
        messages: [{ role: 'user', content: `ИНН ${INN}` }],
      });
      assert.equal(res.status, 200);
      await res.text();
    }, { options: { failClosed: false, logger }, engine: createEngineStub({ throwOnMask: true }) });
  } finally {
    await stopServer(server);
  }

  assert.equal(requests.length, 1);
  assert.ok(requests[0].includes(INN));
  assert.ok(!requests[0].includes(PLACEHOLDER));
  assert.ok(warnings.some((line) => line.includes('не удалось')), 'должен быть warn в logger');
});

// --- 12. все ключи модели -------------------------------------------------

test('12. перехватываются все ключи модели', async () => {
  const requests = [];
  const server = await startServer((req, res, body) => {
    requests.push(body);
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end('{}');
  });
  const keys = ['messages', 'input', 'contents', 'prompt', 'dsh_session_log'];

  try {
    await withGuard(async () => {
      for (const key of keys) {
        const payload = { model: 'stub-model', [key]: key === 'messages' ? [{ role: 'user', content: `ИНН ${INN}` }] : `ИНН ${INN}` };
        await (await postJson(urlFor(server, `/v1/${key}`), payload)).text();
      }
    });
  } finally {
    await stopServer(server);
  }

  assert.equal(requests.length, keys.length);
  for (const [index, key] of keys.entries()) {
    assert.ok(requests[index].includes(PLACEHOLDER), `ключ ${key} должен маскироваться`);
    assert.ok(!requests[index].includes(INN), `оригинал не должен уходить для ${key}`);
  }
});

// --- 13. restore: false ---------------------------------------------------

test('13. restore: false оставляет плейсхолдеры в ответе', async () => {
  const server = await startServer((req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ reply: `клиент ${PLACEHOLDER}` }));
  });

  try {
    await withGuard(async () => {
      const res = await postJson(urlFor(server, '/v1/chat'), {
        model: 'stub-model',
        messages: [{ role: 'user', content: `ИНН ${INN}` }],
      });
      assert.equal((await res.json()).reply, `клиент ${PLACEHOLDER}`);
    }, { options: { restore: false } });
  } finally {
    await stopServer(server);
  }
});

// --- 14. потоковый восстановитель -----------------------------------------

test('14. createRestorer: разрыв, пробелы, регистр и flush', async () => {
  const restorer = createRestorer(new Map([['[[INN_8f3a1c9d]]', 'X']]));
  assert.equal(restorer.push('a[[INN_8f3'), 'a');
  assert.equal(restorer.push('a1c9d]]b'), 'Xb');
  assert.equal(restorer.flush(), '');

  const withSpaces = createRestorer(new Map([['[[INN_8f3a1c9d]]', 'X']]));
  assert.equal(withSpaces.push('[[ INN _ 8F3A1C9D ]]'), 'X');

  const unfinished = createRestorer(new Map([['[[INN_8f3a1c9d]]', 'X']]));
  assert.equal(unfinished.push('хвост [[INN_8f3'), 'хвост ');
  assert.equal(unfinished.flush(), '[[INN_8f3');

  const unknown = createRestorer(new Map([['[[INN_8f3a1c9d]]', 'X']]));
  assert.equal(unknown.push('[[OTHER_deadbeef]]'), '[[OTHER_deadbeef]]');

  // Заглушка из тестов использует не-hex хвост test1234.
  const stub = createRestorer(new Map([[PLACEHOLDER, INN]]));
  assert.equal(stub.push('a[[INN_te'), 'a');
  assert.equal(stub.push('st1234]]b'), `${INN}b`);
  assert.equal(stub.flush(), '');
});

// --- 15. mode: off --------------------------------------------------------

test("15. mode: 'off' не подменяет диспетчер", async () => {
  const guard = await installDispatcher({
    engine: createEngineStub({ throwOnMask: true }),
    options: { mode: 'off' },
    undici,
  });
  try {
    assert.equal(undici.getGlobalDispatcher(), ORIGINAL_DISPATCHER);
  } finally {
    guard.uninstall();
  }
  assert.equal(undici.getGlobalDispatcher(), ORIGINAL_DISPATCHER);
});

// --- 16. SSE + gzip -------------------------------------------------------

test('16. SSE с content-encoding: gzip восстанавливается потоково', async () => {
  const server = await startServer((req, res) => {
    res.writeHead(200, { 'content-type': 'text/event-stream', 'content-encoding': 'gzip' });
    const gzip = zlib.createGzip();
    gzip.pipe(res);
    gzip.write('data: {"text":"ИНН ');
    setTimeout(() => gzip.write('[[INN_te'), 20);
    setTimeout(() => {
      gzip.write('st1234]]"}\r\n\r\n');
      gzip.end();
    }, 50);
  });

  try {
    await withGuard(async () => {
      const res = await postJson(urlFor(server, '/v1/chat'), {
        model: 'stub-model',
        messages: [{ role: 'user', content: `ИНН ${INN}` }],
      });
      assert.equal(res.status, 200);
      assert.equal(res.headers.get('content-encoding'), null);
      assert.equal(await res.text(), `data: {"text":"ИНН ${INN}"}\r\n\r\n`);
    });
  } finally {
    await stopServer(server);
  }
});

// --- запуск ---------------------------------------------------------------

const failures = [];
let passed = 0;

for (const { name, fn } of tests) {
  try {
    await fn();
    passed += 1;
    console.log(`ok ${passed} - ${name}`);
  } catch (err) {
    failures.push({ name, err });
    console.error(`not ok - ${name}`);
    console.error(err);
  }
}

if (failures.length > 0) {
  console.error(`\n${failures.length} из ${tests.length} тестов провалено`);
  process.exitCode = 1;
} else {
  console.log(`\n${passed} тестов прошло`);
}
