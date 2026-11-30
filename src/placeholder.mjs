/**
 * Плейсхолдеры Dekport Guard.
 *
 * Значение превращается в токен [[CATEGORY_hash]], где hash — HMAC-SHA256
 * от ключа, категории и значения. Токен детерминирован: один и тот же
 * оригинал в пределах запроса даёт один и тот же токен, поэтому prompt-cache
 * не рвётся, а повторное маскирование не портит текст.
 */
import { createHmac } from 'node:crypto';

/** Токен целиком: [[CATEGORY_8..16 hex]]. */
export const PLACEHOLDER_RE = /\[\[([A-Z]{2,12})_([0-9a-f]{8,16})\]\]/g;

/** Толерантный вариант для восстановления: пробелы, дефис, регистр. */
export const TOLERANT_PLACEHOLDER_RE = /\[\[\s*([A-Za-z]{2,12})\s*[_-]\s*([0-9a-fA-F]{8,16})\s*\]\]/g;

/** Максимальная длина токена — для буфера удержания в потоковом восстановлении. */
export const PLACEHOLDER_MAX_LEN = '[[PRIVATEKEY_0123456789abcdef]]'.length;

/** Длина хвоста, который нельзя отдавать клиенту: вдруг токен разрезан. */
export const STREAM_HOLD_LEN = PLACEHOLDER_MAX_LEN + 8;

export function valueHash(key, category, value, hexLength = 8) {
  return createHmac('sha256', key)
    .update(category)
    .update('\u0000')
    .update(value, 'utf8')
    .digest('hex')
    .slice(0, hexLength);
}

export function makePlaceholder(key, category, value, hexLength = 8) {
  return `[[${category}_${valueHash(key, category, value, hexLength)}]]`;
}

/** Отпечаток значения для аудита: 16 hex, необратим, домен отдельный. */
export function auditFingerprint(key, value) {
  if (typeof value !== 'string') return undefined;
  return createHmac('sha256', key).update('audit\u0000').update(value, 'utf8').digest('hex').slice(0, 16);
}

export function findPlaceholders(text) {
  const found = [];
  PLACEHOLDER_RE.lastIndex = 0;
  for (let m = PLACEHOLDER_RE.exec(text); m !== null; m = PLACEHOLDER_RE.exec(text)) {
    found.push({ placeholder: m[0], category: m[1], hex: m[2], start: m.index, end: m.index + m[0].length });
  }
  return found;
}

/** Нормализованный ключ для поиска в карте: категория + hex в нижнем регистре. */
export function placeholderKey(category, hex) {
  return `${String(category).toUpperCase()}_${String(hex).toLowerCase()}`;
}
