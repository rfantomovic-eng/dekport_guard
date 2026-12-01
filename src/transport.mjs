// Транспортный слой Dekport Guard: маскирует JSON-тела запросов к модели
// и восстанавливает оригиналы в ответах (JSON и SSE, gzip/deflate/br).

import {
  brotliDecompressSync,
  createBrotliDecompress,
  createGunzip,
  createInflate,
  gunzipSync,
  inflateRawSync,
  inflateSync,
} from 'node:zlib';
import { StringDecoder } from 'node:string_decoder';
import { Readable } from 'node:stream';

import { createRestorer } from './stream.mjs';

const MODEL_KEYS = new Set(['messages', 'input', 'contents', 'prompt', 'dsh_session_log']);
const NULL_BODY_STATUSES = new Set([204, 205, 304]);
const MAX_INSPECT_BYTES = 32 * 1024 * 1024;
const FAIL_CLOSED_CODE = 'DEKPORT_GUARD_FAIL_CLOSED';
const SUPPORTED_CODINGS = new Set(['gzip', 'x-gzip', 'deflate', 'br']);
const PROMPT_HINT = 'Не переписывай и не изменяй токены вида [[CATEGORY_hex]] — это защищённые значения.';

// Публичная точка входа: подменяет глобальный диспетчер undici.
export async function installDispatcher({ engine, options, undici } = {}) {
  if (!undici
    || typeof undici.getGlobalDispatcher !== 'function'
    || typeof undici.setGlobalDispatcher !== 'function') {
    throw new TypeError('dekport-guard: нужен undici с setGlobalDispatcher/getGlobalDispatcher');
  }

  const config = normalizeOptions(options);

  // В режиме off слой не вмешивается и диспетчер не подменяет.
  if (config.mode === 'off') {
    return {
      uninstall() {
        return undici.getGlobalDispatcher();
      },
    };
  }

  if (!engine || typeof engine.maskBody !== 'function' || typeof engine.restoreText !== 'function') {
    throw new TypeError('dekport-guard: engine.maskBody и engine.restoreText обязательны');
  }

  const original = undici.getGlobalDispatcher();
  const wrapper = createGuardDispatcher({ engine, config, undici });
  undici.setGlobalDispatcher(wrapper);

  let installed = true;
  return {
    uninstall() {
      if (!installed) return original;
      installed = false;
      // Не затираем чужой диспетчер, если его успели поставить поверх нас.
      if (undici.getGlobalDispatcher() === wrapper) undici.setGlobalDispatcher(original);
      return original;
    },
  };
}

function normalizeOptions(options = {}) {
  const mode = options.mode === 'audit' || options.mode === 'off' ? options.mode : 'enforce';
  return Object.freeze({
    mode,
    failClosed: options.failClosed !== false,
    restore: options.restore !== false,
    promptHint: options.promptHint !== false,
    excludeHosts: Array.isArray(options.excludeHosts)
      ? options.excludeHosts
        .filter((host) => typeof host === 'string' && host.trim() !== '')
        .map((host) => host.trim().toLowerCase())
      : [],
    onAudit: typeof options.onAudit === 'function' ? options.onAudit : null,
    logger: normalizeLogger(options.logger),
  });
}

function normalizeLogger(logger) {
  const noop = () => {};
  return {
    warn: logger && typeof logger.warn === 'function' ? logger.warn.bind(logger) : noop,
    debug: logger && typeof logger.debug === 'function' ? logger.debug.bind(logger) : noop,
  };
}

function createGuardDispatcher({ engine, config, undici }) {
  const Base = typeof undici.Dispatcher === 'function' ? undici.Dispatcher : class {};

  class GuardDispatcher extends Base {
    #inner;
    #engine;
    #config;

    constructor(inner) {
      super();
      this.#inner = inner;
      this.#engine = engine;
      this.#config = config;
    }

    dispatch(opts, handler) {
      return dispatchRequest(this.#inner, this.#engine, this.#config, opts, handler);
    }

    close(...args) {
      return this.#inner.close?.(...args);
    }

    destroy(...args) {
      return this.#inner.destroy?.(...args);
    }
  }

  return new GuardDispatcher(undici.getGlobalDispatcher());
}

function dispatchRequest(inner, engine, config, opts, handler) {
  if (!opts || typeof opts !== 'object' || !handler || typeof handler !== 'object') {
    return inner.dispatch(opts, handler);
  }
  if (String(opts.method ?? '').toUpperCase() !== 'POST') {
    return inner.dispatch(opts, handler);
  }

  const url = parseOrigin(opts.origin);
  if (!url || isExcludedHost(url, config.excludeHosts)) {
    return inner.dispatch(opts, handler);
  }

  switch (classifyBody(opts.body)) {
    case 'none':
      return inner.dispatch(opts, handler);
    case 'bytes':
      return handleBufferedBody(inner, engine, config, opts, handler, url, toBuffer(opts.body), false);
    case 'stream':
      // fetch отдаёт тело запроса потоком — его нужно прочитать до маскирования.
      void handleStreamBody(inner, engine, config, opts, handler, url);
      return true;
    default:
      return handleUninspectableBody(inner, config, opts, handler, url);
  }
}

async function handleStreamBody(inner, engine, config, opts, handler, url) {
  let collected;
  try {
    collected = await collectBody(opts.body);
  } catch (err) {
    config.logger.warn(`[dekport-guard] не удалось прочитать тело запроса к ${url.host}: ${errorMessage(err)}`);
    deliverError(handler, wrapError(err, 'не удалось прочитать тело запроса'));
    return;
  }

  if (collected.oversized) {
    if (config.failClosed) {
      safeReturn(collected.iterator);
      config.logger.warn(`[dekport-guard] тело запроса к ${url.host} больше ${MAX_INSPECT_BYTES} байт — fail-closed`);
      deliverError(handler, wrapError(new Error('тело запроса слишком велико для проверки'), 'запрос заблокирован'));
      return;
    }
    config.logger.warn(`[dekport-guard] тело запроса к ${url.host} слишком велико для проверки — отправлено без маскирования`);
    dispatchOriginal(inner, opts, handler, replayBody(collected));
    return;
  }

  try {
    handleBufferedBody(inner, engine, config, opts, handler, url, collected.buffer, true);
  } catch (err) {
    deliverError(handler, err);
  }
}

function handleBufferedBody(inner, engine, config, opts, handler, url, buffer, buffered) {
  const sendOriginal = () => dispatchOriginal(inner, opts, handler, buffered ? buffer : undefined);

  let parsed;
  try {
    parsed = JSON.parse(buffer.toString('utf8'));
  } catch {
    return sendOriginal(); // не JSON — пропускаем без изменений
  }
  if (!isModelBody(parsed)) return sendOriginal();

  const model = typeof parsed.model === 'string' ? parsed.model : '';
  const host = url.host;

  // audit: оригинал уходит на провод, маска считается только для аудита.
  if (config.mode === 'audit') {
    let masked;
    try {
      masked = normalizeMaskResult(engine.maskBody(parsed));
    } catch (err) {
      return failOrSend(config, handler, url, err, 'маскирование запроса', sendOriginal);
    }
    notifyAudit(config, host, model, masked);
    return sendOriginal();
  }

  let bodyForMask = parsed;
  if (config.promptHint) {
    // Anthropic-совместимый payload держит системный промпт отдельным полем
    // `system`; вставлять role: "system" внутрь messages там нельзя — строгие
    // провайдеры такую форму отклоняют. Поэтому в первую очередь дописываем
    // в system, и только для OpenAI-подобных тел (без system) — сообщением.
    if (typeof parsed.system === 'string' && parsed.system.length > 0) {
      bodyForMask = { ...parsed, system: `${parsed.system}\n\n${PROMPT_HINT}` };
    } else if (Array.isArray(parsed.system)) {
      bodyForMask = { ...parsed, system: [...parsed.system, { type: 'text', text: PROMPT_HINT }] };
    } else if (Object.prototype.hasOwnProperty.call(parsed, 'system')) {
      bodyForMask = { ...parsed, system: PROMPT_HINT };
    } else if (Array.isArray(parsed.messages)) {
      bodyForMask = { ...parsed, messages: [{ role: 'system', content: PROMPT_HINT }, ...parsed.messages] };
    }
  }

  let masked;
  let out;
  try {
    masked = normalizeMaskResult(engine.maskBody(bodyForMask));
    out = Buffer.from(JSON.stringify(masked.body), 'utf8');
  } catch (err) {
    return failOrSend(config, handler, url, err, 'маскирование запроса', sendOriginal);
  }

  notifyAudit(config, host, model, masked);

  const maskedOpts = {
    ...opts,
    body: out,
    headers: setRequestContentLength(opts.headers, out.length),
  };
  const responseHandler = masked.map.size > 0 && config.restore
    ? createResponseTransform(handler, engine, masked.map, config)
    : handler;

  try {
    return inner.dispatch(maskedOpts, responseHandler);
  } catch (err) {
    deliverError(handler, err);
    return false;
  }
}

function handleUninspectableBody(inner, config, opts, handler, url) {
  const type = Object.prototype.toString.call(opts.body);
  if (config.failClosed) {
    config.logger.warn(`[dekport-guard] тело запроса к ${url.host} нельзя проверить (${type}) — fail-closed`);
    deliverError(handler, wrapError(new Error('тело запроса нельзя проверить на ПДн'), 'запрос заблокирован'));
    return false;
  }
  config.logger.warn(`[dekport-guard] тело запроса к ${url.host} нельзя проверить (${type}) — отправлено без маскирования`);
  return inner.dispatch(opts, handler);
}

function failOrSend(config, handler, url, err, what, sendOriginal) {
  if (config.failClosed) {
    config.logger.warn(`[dekport-guard] ${what} для ${url.host} не удалось (${errorMessage(err)}) — запрос заблокирован`);
    deliverError(handler, wrapError(err, `${what} не удалось`));
    return false;
  }
  config.logger.warn(`[dekport-guard] ${what} для ${url.host} не удалось (${errorMessage(err)}) — запрос отправлен без маскирования`);
  return sendOriginal();
}

function dispatchOriginal(inner, opts, handler, buffer) {
  const next = buffer === undefined ? opts : { ...opts, body: buffer };
  try {
    return inner.dispatch(next, handler);
  } catch (err) {
    deliverError(handler, err);
    return false;
  }
}

function wrapError(cause, message) {
  const error = new Error(`dekport-guard: ${message}`);
  error.code = FAIL_CLOSED_CODE;
  error.cause = cause;
  return error;
}

function deliverError(handler, err) {
  if (typeof handler.onError === 'function') handler.onError(err);
  else throw err;
}

// --- разбор тела ---------------------------------------------------------

function classifyBody(body) {
  if (body == null) return 'none';
  if (typeof body === 'string'
    || Buffer.isBuffer(body)
    || ArrayBuffer.isView(body)
    || body instanceof ArrayBuffer
    || body instanceof URLSearchParams) {
    return 'bytes';
  }
  if (isAsyncIterable(body) || isWebReadable(body) || typeof body.arrayBuffer === 'function') {
    return 'stream';
  }
  return 'opaque';
}

function toBuffer(value) {
  if (typeof value === 'string') return Buffer.from(value, 'utf8');
  if (Buffer.isBuffer(value)) return value;
  if (value instanceof URLSearchParams) return Buffer.from(String(value), 'utf8');
  if (ArrayBuffer.isView(value)) return Buffer.from(value.buffer, value.byteOffset, value.byteLength);
  if (value instanceof ArrayBuffer) return Buffer.from(value);
  throw new TypeError('неподдерживаемый тип тела запроса');
}

async function collectBody(body) {
  if (!isAsyncIterable(body) && !isWebReadable(body) && typeof body.arrayBuffer === 'function') {
    return { buffer: Buffer.from(await body.arrayBuffer()) };
  }

  const iterator = toIterator(body);
  const chunks = [];
  let size = 0;
  for (;;) {
    const step = await iterator.next();
    if (step.done) break;
    const chunk = toBuffer(step.value);
    size += chunk.length;
    if (size > MAX_INSPECT_BYTES) return { oversized: true, chunks, iterator };
    chunks.push(chunk);
  }
  return { buffer: Buffer.concat(chunks, size) };
}

function toIterator(body) {
  if (isAsyncIterable(body)) return body[Symbol.asyncIterator]();
  if (isWebReadable(body)) return Readable.fromWeb(body)[Symbol.asyncIterator]();
  throw new TypeError('тело запроса не является потоком');
}

async function* replayBody({ chunks, iterator }) {
  for (const chunk of chunks) yield chunk;
  for (;;) {
    const step = await iterator.next();
    if (step.done) return;
    yield step.value;
  }
}

function safeReturn(iterator) {
  try {
    const pending = iterator?.return?.();
    if (pending && typeof pending.catch === 'function') pending.catch(() => {});
  } catch {
    // поток уже закрыт
  }
}

function isAsyncIterable(value) {
  return value != null && typeof value[Symbol.asyncIterator] === 'function';
}

function isWebReadable(value) {
  return value != null && typeof value.getReader === 'function';
}

function operationObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function isModelBody(value) {
  if (!operationObject(value)) return false;
  for (const key of MODEL_KEYS) {
    if (Object.prototype.hasOwnProperty.call(value, key)) return true;
  }
  return false;
}

function parseOrigin(origin) {
  try {
    return new URL(String(origin));
  } catch {
    return null;
  }
}

function isExcludedHost(url, excludeHosts) {
  if (excludeHosts.length === 0) return false;
  const hostname = url.hostname.toLowerCase();
  const host = url.host.toLowerCase();
  const bare = hostname.replace(/^\[|\]$/g, '');
  return excludeHosts.some((entry) => {
    const bareEntry = entry.replace(/^\[|\]$/g, '');
    return entry === hostname || entry === host || bareEntry === bare;
  });
}

// --- запись результата маскирования --------------------------------------

function normalizeMaskResult(result) {
  if (!result || typeof result !== 'object') {
    throw new Error('engine.maskBody вернул некорректный результат');
  }
  if (!Object.prototype.hasOwnProperty.call(result, 'body')) {
    throw new Error('engine.maskBody не вернул body');
  }
  let map = new Map();
  if (result.map instanceof Map) map = result.map;
  else if (result.map != null && typeof result.map[Symbol.iterator] === 'function') map = new Map(result.map);
  return { body: result.body, map, stats: Array.isArray(result.stats) ? result.stats : [] };
}

function notifyAudit(config, host, model, masked) {
  if (!config.onAudit) return;

  const seen = new Set();
  const records = [];
  const addRecord = (stat, placeholder) => {
    const category = typeof stat?.category === 'string' ? stat.category : '';
    const key = `${category}\u0000${placeholder}`;
    if (seen.has(key)) return;
    seen.add(key);
    records.push({
      direction: 'request',
      host,
      model,
      category,
      placeholder,
      rule: typeof stat?.rule === 'string' ? stat.rule : '',
      occurrences: Number.isFinite(stat?.occurrences) ? stat.occurrences : 1,
      // Движок уже посчитал HMAC-отпечаток значения: аудит пишет только его.
      valueFp: typeof stat?.valueFp === 'string' ? stat.valueFp : undefined,
    });
  };

  for (const stat of masked.stats) {
    if (!stat || typeof stat !== 'object' || typeof stat.placeholder !== 'string') continue;
    addRecord(stat, stat.placeholder);
  }
  if (records.length === 0) {
    // Движок не дал stats — выводим записи из карты, без оригиналов.
    for (const placeholder of masked.map.keys()) {
      addRecord({ category: categoryFromPlaceholder(String(placeholder)), rule: '' }, String(placeholder));
    }
  }

  for (const record of records) {
    try {
      const pending = config.onAudit(record);
      if (pending && typeof pending.then === 'function') {
        pending.then(undefined, (err) => warnAudit(config, err));
      }
    } catch (err) {
      warnAudit(config, err);
    }
  }
}

function warnAudit(config, err) {
  config.logger.warn(`[dekport-guard] запись аудита не удалась: ${errorMessage(err)}`);
}

function categoryFromPlaceholder(placeholder) {
  const match = /^\[\[\s*([A-Za-z]{2,12})\s*[_-]/.exec(placeholder);
  return match ? match[1].toUpperCase() : '';
}

// --- заголовки -----------------------------------------------------------

function tokenToString(token) {
  return Buffer.isBuffer(token) ? token.toString('latin1') : String(token);
}

function headerName(token) {
  return tokenToString(token).toLowerCase();
}

function getRawHeader(rawHeaders, name) {
  const values = [];
  for (let i = 0; i < rawHeaders.length; i += 2) {
    if (headerName(rawHeaders[i]) === name) values.push(tokenToString(rawHeaders[i + 1]));
  }
  return values.length > 0 ? values.join(', ') : undefined;
}

function buildRawHeaders(rawHeaders, { remove, set }) {
  const keepBuffer = Buffer.isBuffer(rawHeaders[0]);
  const removed = new Set(remove);
  const replaced = new Set(Object.keys(set));
  const out = [];
  for (let i = 0; i < rawHeaders.length; i += 2) {
    const name = headerName(rawHeaders[i]);
    if (removed.has(name) || replaced.has(name)) continue;
    out.push(rawHeaders[i], rawHeaders[i + 1]);
  }
  for (const [name, value] of Object.entries(set)) {
    out.push(
      keepBuffer ? Buffer.from(name, 'latin1') : name,
      keepBuffer ? Buffer.from(String(value), 'latin1') : String(value),
    );
  }
  return out;
}

function setRequestContentLength(headers, length) {
  const name = 'content-length';
  const value = String(length);

  if (Array.isArray(headers)) {
    const out = [];
    for (let i = 0; i < headers.length; i += 2) {
      if (headerName(headers[i]) === name) continue;
      out.push(headers[i], headers[i + 1]);
    }
    out.push(name, value);
    return out;
  }

  if (headers && typeof headers === 'object' && typeof headers[Symbol.iterator] === 'function') {
    const out = [];
    for (const pair of headers) {
      const [key, item] = pair;
      if (String(key).toLowerCase() === name) continue;
      out.push(key, item);
    }
    out.push(name, value);
    return out;
  }

  if (headers && typeof headers === 'object') {
    const out = {};
    for (const [key, item] of Object.entries(headers)) {
      if (key.toLowerCase() === name) continue;
      out[key] = item;
    }
    out[name] = value;
    return out;
  }

  return { [name]: value };
}

// --- HTTP-ответ ----------------------------------------------------------

function createResponseTransform(target, engine, map, config) {
  // Новый handler-интерфейс undici не поддерживаем: тело уже замаскировано,
  // но ответ отдаём без преобразования (в fetch используется старый интерфейс).
  if (typeof target.onRequestStart === 'function' && typeof target.onHeaders !== 'function') {
    return target;
  }
  return new ResponseTransform(target, engine, map, config);
}

class ResponseTransform {
  #target;
  #engine;
  #map;
  #config;
  #mode = 'idle';
  #status = 0;
  #statusText = '';
  #headers = null;
  #resume = null;
  #chunks = [];
  #codings = [];
  #restorer = null;
  #stringDecoder = null;
  #decoderIn = null;
  #decoders = [];
  #pendingTrailers = null;
  #finished = false;
  #errorForwarded = false;

  constructor(target, engine, map, config) {
    this.#target = target;
    this.#engine = engine;
    this.#map = map;
    this.#config = config;
  }

  onConnect(abort, context) {
    return this.#target.onConnect?.(abort, context);
  }

  onRequestSent() {
    return this.#target.onRequestSent?.();
  }

  onResponseStarted() {
    return this.#target.onResponseStarted?.();
  }

  onUpgrade(status, headers, socket) {
    return this.#target.onUpgrade?.(status, headers, socket);
  }

  onHeaders(status, rawHeaders, resume, statusText) {
    // 1xx и повторные заголовки просто пробрасываем.
    if (this.#mode !== 'idle' || status < 200) {
      return this.#target.onHeaders?.(status, rawHeaders, resume, statusText);
    }

    const type = mediaType(getRawHeader(rawHeaders, 'content-type'));
    const codings = parseCodings(getRawHeader(rawHeaders, 'content-encoding'));
    const supported = codings !== null
      && !NULL_BODY_STATUSES.has(status)
      && (isJsonType(type) || isSseType(type));

    if (!supported) {
      this.#mode = 'passthrough';
      return this.#target.onHeaders?.(status, rawHeaders, resume, statusText);
    }

    this.#status = status;
    this.#statusText = statusText;
    this.#headers = rawHeaders;
    this.#resume = resume;
    this.#codings = codings;

    if (isSseType(type)) {
      this.#mode = 'sse';
      return this.#startSse();
    }
    this.#mode = 'json';
    return true;
  }

  onData(chunk) {
    if (this.#mode === 'passthrough' || this.#mode === 'idle') {
      return this.#target.onData?.(chunk);
    }
    if (this.#mode === 'json') {
      this.#chunks.push(Buffer.from(chunk));
      return true;
    }

    // SSE: отдаём восстановленный текст по мере поступления.
    if (this.#codings.length > 0) {
      try {
        this.#decoderIn.write(chunk);
      } catch (err) {
        this.#forwardError(err);
        return false;
      }
      return true;
    }
    return this.#emitSseText(this.#stringDecoder.write(chunk));
  }

  onComplete(trailers) {
    if (this.#mode === 'passthrough' || this.#mode === 'idle') {
      return this.#target.onComplete?.(trailers);
    }
    if (this.#mode === 'json') return this.#finishJson(trailers);
    return this.#sseComplete(trailers);
  }

  onError(err) {
    this.#forwardError(err);
  }

  #startSse() {
    this.#restorer = createRestorer(this.#map);
    this.#stringDecoder = new StringDecoder('utf8');
    if (this.#codings.length > 0) this.#startSseDecoders();

    const headers = buildRawHeaders(this.#headers, {
      remove: ['content-encoding', 'content-length', 'transfer-encoding'],
      set: {},
    });
    return this.#target.onHeaders?.(this.#status, headers, this.#resume, this.#statusText);
  }

  #startSseDecoders() {
    const streams = [...this.#codings].reverse().map(createDecompressStream);
    const last = streams[streams.length - 1];
    for (let i = 0; i < streams.length - 1; i += 1) streams[i].pipe(streams[i + 1]);
    last.on('data', (chunk) => this.#emitSseText(this.#stringDecoder.write(chunk)));
    last.on('end', () => this.#finishSse(this.#pendingTrailers));
    for (const stream of streams) stream.on('error', (err) => this.#forwardError(err));
    this.#decoderIn = streams[0];
    this.#decoders = streams;
  }

  #emitSseText(text) {
    const out = this.#restorer.push(text);
    if (!out) return true;
    try {
      return this.#target.onData?.(Buffer.from(out, 'utf8')) ?? true;
    } catch (err) {
      this.#forwardError(err);
      return false;
    }
  }

  #sseComplete(trailers) {
    if (this.#decoders.length > 0) {
      this.#pendingTrailers = trailers;
      try {
        this.#decoderIn.end();
      } catch (err) {
        this.#forwardError(err);
      }
      return undefined;
    }
    this.#finishSse(trailers);
    return undefined;
  }

  #finishSse(trailers) {
    if (this.#finished) return;
    this.#finished = true;
    try {
      const tail = this.#stringDecoder.end();
      const out = (tail ? this.#restorer.push(tail) : '') + this.#restorer.flush();
      if (out) this.#target.onData?.(Buffer.from(out, 'utf8'));
      this.#target.onComplete?.(trailers ?? []);
    } catch (err) {
      this.#forwardError(err);
    }
  }

  #finishJson(trailers) {
    if (this.#finished) return;
    this.#finished = true;

    let raw;
    try {
      raw = decodeBuffer(Buffer.concat(this.#chunks), this.#codings);
    } catch (err) {
      this.#forwardError(err);
      return;
    }

    const text = raw.toString('utf8');
    let restored = text;
    try {
      restored = this.#engine.restoreText(text, this.#map);
    } catch (err) {
      // Ответ ценее, чем восстановление: отдаём как есть, без плейсхолдеров не выйдет.
      this.#config.logger.warn(`[dekport-guard] восстановление ответа не удалось: ${errorMessage(err)}`);
    }
    if (typeof restored !== 'string') restored = text;

    const out = Buffer.from(restored, 'utf8');
    const headers = buildRawHeaders(this.#headers, {
      remove: ['content-encoding', 'transfer-encoding', 'content-length'],
      set: { 'content-length': String(out.length) },
    });

    try {
      this.#target.onHeaders?.(this.#status, headers, this.#resume, this.#statusText);
      if (out.length > 0) this.#target.onData?.(out);
      this.#target.onComplete?.(trailers ?? []);
    } catch (err) {
      this.#forwardError(err);
    }
  }

  #forwardError(err) {
    if (this.#errorForwarded) return;
    this.#errorForwarded = true;
    this.#destroyDecoders();
    try {
      this.#target.onError?.(err);
    } catch {
      // обработчик уже сломан — молча завершаем
    }
  }

  #destroyDecoders() {
    for (const stream of this.#decoders) {
      try {
        stream.destroy();
      } catch {
        // поток уже уничтожен
      }
    }
  }
}

function mediaType(value) {
  if (value == null) return '';
  return String(value).split(';', 1)[0].trim().toLowerCase();
}

function isJsonType(type) {
  return type === 'application/json' || type.endsWith('+json');
}

function isSseType(type) {
  return type === 'text/event-stream';
}

function parseCodings(value) {
  if (value == null || value === '') return [];
  const parts = String(value)
    .split(',')
    .map((part) => part.trim().toLowerCase())
    .filter((part) => part !== '' && part !== 'identity');
  if (parts.some((part) => !SUPPORTED_CODINGS.has(part))) return null;
  return parts;
}

function decodeBuffer(raw, codings) {
  let out = raw;
  for (const coding of [...codings].reverse()) {
    if (out.length === 0) break;
    if (coding === 'gzip' || coding === 'x-gzip') out = gunzipSync(out);
    else if (coding === 'deflate') {
      try {
        out = inflateSync(out);
      } catch {
        out = inflateRawSync(out);
      }
    } else if (coding === 'br') out = brotliDecompressSync(out);
  }
  return out;
}

function createDecompressStream(coding) {
  if (coding === 'gzip' || coding === 'x-gzip') return createGunzip();
  if (coding === 'deflate') return createInflate();
  return createBrotliDecompress();
}

function errorMessage(err) {
  return err && typeof err.message === 'string' ? err.message : String(err);
}
