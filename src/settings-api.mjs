/**
 * HTTP-поверхность настроек Dekport Guard для страницы в DSH.
 *
 * Страница в браузере — отдельный слой: она не правит YAML руками, а читает
 * состояние у плагина и сохраняет изменения через штатный configEditor DSH.
 * После записи строка профиля обновляется, плагин перезапускается, и новая
 * конфигурация начинает действовать без перезапуска всего DSH.
 */
import { PII_KEYS, SECRET_KEYS, normalizeConfig } from './config.mjs';
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';

const ROUTE_PATH = '/dekport-guard/api';

function json(res, status, value) {
  const body = JSON.stringify(value);
  res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' });
  res.end(body);
}

async function readJsonBody(req, limit = 256 * 1024) {
  const chunks = [];
  let total = 0;
  for await (const chunk of req) {
    total += chunk.length;
    if (total > limit) throw new Error('тело запроса слишком большое');
    chunks.push(chunk);
  }
  if (chunks.length === 0) return {};
  return JSON.parse(Buffer.concat(chunks).toString('utf8'));
}

/** Отсекает межсайтовые запросы: браузер присылает Origin только на POST. */
function sameOrigin(req) {
  const origin = req.headers.origin;
  if (!origin) return true;
  try {
    return new URL(origin).host === req.headers.host;
  } catch {
    return false;
  }
}

/** Оставляет только те поля, которые страница имеет право менять. */
export function pickEditableConfig(input) {
  const source = input && typeof input === 'object' ? input : {};
  const out = {};

  if (['enforce', 'audit', 'off'].includes(source.mode)) out.mode = source.mode;
  if (typeof source.enabled === 'boolean') out.enabled = source.enabled;
  if (typeof source.failClosed === 'boolean') out.failClosed = source.failClosed;
  if (typeof source.restore === 'boolean') out.restore = source.restore;
  if (typeof source.promptHint === 'boolean') out.promptHint = source.promptHint;

  if (source.pii && typeof source.pii === 'object') {
    out.pii = {};
    for (const key of PII_KEYS) if (typeof source.pii[key] === 'boolean') out.pii[key] = source.pii[key];
  }
  if (source.secrets && typeof source.secrets === 'object') {
    out.secrets = {};
    for (const key of SECRET_KEYS) if (typeof source.secrets[key] === 'boolean') out.secrets[key] = source.secrets[key];
  }
  if (Array.isArray(source.allowlistValues)) {
    out.allowlist = { values: source.allowlistValues.filter((item) => typeof item === 'string' && item.trim() !== '').slice(0, 500) };
  }
  if (Array.isArray(source.dictionary)) {
    out.dictionary = source.dictionary.filter((item) => typeof item === 'string' && item.trim() !== '').slice(0, 500);
  }
  if (Array.isArray(source.excludeHosts)) {
    out.excludeHosts = source.excludeHosts
      .filter((item) => typeof item === 'string' && item.trim() !== '')
      .map((item) => item.trim().toLowerCase())
      .slice(0, 200);
  }
  return out;
}

/**
 * Возвращает обработчик for node:http.
 * @param {{ getState: Function, saveConfig: Function, preview: Function, logger?: object }} deps
 */
export function createSettingsHandler({ getState, saveConfig, preview, logger }) {
  return async function handler(req, res) {
    const url = new URL(req.url ?? ROUTE_PATH, 'http://local');
    const action = url.pathname.slice(ROUTE_PATH.length).replace(/^\//, '');

    if (!sameOrigin(req)) {
      json(res, 403, { ok: false, error: 'cross-origin' });
      return;
    }

    try {
      if (req.method === 'GET' && (action === 'state' || action === '')) {
        json(res, 200, { ok: true, ...(await getState()) });
        return;
      }
      if (req.method === 'POST' && action === 'config') {
        const body = await readJsonBody(req);
        const patch = pickEditableConfig(body.config);
        if (Object.keys(patch).length === 0) {
          json(res, 400, { ok: false, error: 'nothing-to-save' });
          return;
        }
        const result = await saveConfig(patch);
        json(res, 200, { ok: true, ...result });
        return;
      }
      if (req.method === 'POST' && action === 'preview') {
        const body = await readJsonBody(req);
        const text = typeof body.text === 'string' ? body.text : '';
        json(res, 200, { ok: true, ...(await preview(text)) });
        return;
      }
      json(res, 404, { ok: false, error: 'not-found' });
    } catch (error) {
      logger?.warn?.(`dekport-guard: страница настроек: ${error?.message ?? error}`);
      json(res, 400, { ok: false, error: String(error?.message ?? error) });
    }
  };
}

/**
 * Регистрирует маршрут в webserver DSH; возвращает disposer (или null, если
 * в этой композиции webserver недоступен — тогда страница покажет ошибку).
 */
export function registerSettingsRoute(ctx, handler, logger) {
  let webserver;
  try {
    // В композиции Web сервис зовётся webServer; старое имя оставлено как запасное.
    webserver = typeof ctx?.get === 'function'
      ? (ctx.get('webServer') ?? ctx.get('webserver'))
      : undefined;
  } catch {
    webserver = undefined;
  }
  if (!webserver || typeof webserver.register !== 'function') {
    logger?.warn?.('dekport-guard: webserver недоступен, страница настроек выключена');
    return null;
  }
  const dispose = webserver.register({ kind: 'prefix', path: ROUTE_PATH, handler });
  if (typeof ctx.effect === 'function') ctx.effect(() => dispose);
  return dispose;
}

/** Последние записи журнала аудита (без оригиналов). */
export async function readRecentAudit(dir, limit = 20) {
  try {
    const day = new Date().toISOString().slice(0, 10);
    const text = await readFile(join(dir, `${day}.jsonl`), 'utf8');
    const lines = text.trim().split('\n').filter(Boolean).slice(-limit);
    return lines.map((line) => {
      try {
        const entry = JSON.parse(line);
        return {
          time: entry.ts,
          category: entry.category,
          placeholder: entry.placeholder,
          rule: entry.rule,
          direction: entry.direction,
        };
      } catch {
        return null;
      }
    }).filter(Boolean).reverse();
  } catch {
    return [];
  }
}

/** Плоский список категорий для страницы: ключ, подпись, включено. */
export function describeCategories(config) {
  const normalized = normalizeConfig(config);
  const pii = PII_KEYS.map((key) => ({ key, group: 'pii', enabled: normalized.pii[key] }));
  const secrets = SECRET_KEYS.map((key) => ({ key, group: 'secrets', enabled: normalized.secrets[key] }));
  return [...pii, ...secrets];
}

export { ROUTE_PATH };
