/**
 * Ядро маскирования Dekport Guard.
 *
 * Движок получает кандидатов от детекторов, разрешает пересечения, строит
 * детерминированные плейсхолдеры и умеет возвращать оригиналы в ответе.
 * Карта «плейсхолдер → оригинал» живёт только в памяти одного запроса.
 */
import { compileAllowlistPatterns } from './config.mjs';
import { TOLERANT_PLACEHOLDER_RE, auditFingerprint, placeholderKey, valueHash } from './placeholder.mjs';

export class MaskError extends Error {
  constructor(message) {
    super(message);
    this.name = 'MaskError';
    this.code = 'DEKPORT_GUARD_MASK_FAILED';
  }
}

const HEX_LENGTHS = [8, 10, 12, 16];

// Поля reasoning-блоков: провайдер проверяет подпись, поэтому их текст
// и подпись не трогаем — иначе запрос может быть отклонён.
const SKIP_KEYS = new Set([
  'thinking', 'signature', 'redacted_thinking', 'reasoning',
  'reasoning_content', 'encrypted_content',
]);
const PLACEHOLDER_PARTS = /^\[\[([A-Z]{2,12})_([0-9a-f]{8,16})\]\]$/;

/** Разрешение пересечений: длиннее → левее → раньше в списке. */
function resolveOverlaps(matches) {
  const sorted = [...matches].sort((a, b) => {
    if (a.start !== b.start) return a.start - b.start;
    return b.end - a.end;
  });
  const picked = [];
  let cursor = -1;
  for (const match of sorted) {
    if (match.start < cursor) continue;
    picked.push(match);
    cursor = match.end;
  }
  return picked;
}

function collectStrings(value, out) {
  if (typeof value === 'string') {
    out.push(value);
    return;
  }
  if (Array.isArray(value)) {
    for (const item of value) collectStrings(item, out);
    return;
  }
  if (value && typeof value === 'object') {
    for (const item of Object.values(value)) collectStrings(item, out);
  }
}

function mapStrings(value, transform) {
  if (typeof value === 'string') return transform(value);
  if (Array.isArray(value)) return value.map((item) => mapStrings(item, transform));
  if (value && typeof value === 'object') {
    const next = {};
    for (const [key, item] of Object.entries(value)) {
      next[key] = SKIP_KEYS.has(key) ? item : mapStrings(item, transform);
    }
    return next;
  }
  return value;
}

/**
 * @param {{ key: Buffer, detectorSet: { detect(text: string): Array }, config: object, logger?: object }} options
 */
export function createEngine({ key, detectorSet, config, logger }) {
  if (!Buffer.isBuffer(key) || key.length !== 32) throw new MaskError('engine: нужен 32-байтный ключ');
  if (!detectorSet || typeof detectorSet.detect !== 'function') throw new MaskError('engine: нужен набор детекторов');

  const allowedValues = new Set(config?.allowlist?.values ?? []);
  const allowedPatterns = compileAllowlistPatterns(config ?? { allowlist: { patterns: [] } }, logger);

  function allowed(value) {
    if (allowedValues.has(value)) return true;
    for (const pattern of allowedPatterns) {
      if (pattern.test(value)) return true;
    }
    return false;
  }

  /** Состояние одного запроса: кэш значений и карта плейсхолдеров. */
  function createState() {
    return { map: new Map(), byValue: new Map(), stats: new Map() };
  }

  function placeholderFor(state, category, value) {
    const cacheKey = `${category}\u0000${value}`;
    const cached = state.byValue.get(cacheKey);
    if (cached) return cached;

    for (const hexLength of HEX_LENGTHS) {
      const candidate = `[[${category}_${valueHash(key, category, value, hexLength)}]]`;
      const taken = state.map.get(candidate);
      if (taken === undefined || taken === value) {
        state.map.set(candidate, value);
        state.byValue.set(cacheKey, candidate);
        return candidate;
      }
    }

    // Экстремальный случай: коллизия на 16 hex. Солим значение счётчиком.
    for (let salt = 2; salt < 1024; salt += 1) {
      const candidate = `[[${category}_${valueHash(key, category, `${value}#${salt}`, 16)}]]`;
      if (!state.map.has(candidate)) {
        state.map.set(candidate, value);
        state.byValue.set(cacheKey, candidate);
        return candidate;
      }
    }
    throw new MaskError(`engine: не удалось построить уникальный плейсхолдер для категории ${category}`);
  }

  function recordStat(state, category, placeholder, rule, value) {
    const existing = state.stats.get(placeholder);
    if (existing) {
      existing.occurrences += 1;
      return;
    }
    state.stats.set(placeholder, { category, placeholder, rule, occurrences: 1, valueFp: auditFingerprint(key, value) });
  }

  function maskOne(text, state) {
    const candidates = detectorSet.detect(text);
    if (!Array.isArray(candidates) || candidates.length === 0) return text;

    const cleaned = candidates
      .filter((item) => item && typeof item.value === 'string' && item.value.length > 0)
      .filter((item) => item.start >= 0 && item.end <= text.length && item.end > item.start)
      .filter((item) => text.slice(item.start, item.end) === item.value)
      .filter((item) => !allowed(item.value));

    const picked = resolveOverlaps(cleaned);
    if (picked.length === 0) return text;

    let result = text;
    for (let index = picked.length - 1; index >= 0; index -= 1) {
      const item = picked[index];
      const placeholder = placeholderFor(state, item.category, item.value);
      recordStat(state, item.category, placeholder, item.rule, item.value);
      result = result.slice(0, item.start) + placeholder + result.slice(item.end);
    }
    return result;
  }

  function maskText(text) {
    if (typeof text !== 'string') throw new MaskError('maskText: ожидается строка');
    const state = createState();
    const masked = maskOne(text, state);
    return { masked, map: state.map, stats: [...state.stats.values()] };
  }

  function maskBody(body) {
    const state = createState();
    const next = mapStrings(body, (text) => maskOne(text, state));
    return { body: next, map: state.map, stats: [...state.stats.values()] };
  }

  function restoreText(text, map) {
    if (typeof text !== 'string') throw new MaskError('restoreText: ожидается строка');
    if (!(map instanceof Map) || map.size === 0) return text;

    const lookup = new Map();
    for (const [placeholder, value] of map) {
      const parts = PLACEHOLDER_PARTS.exec(placeholder);
      if (parts) lookup.set(placeholderKey(parts[1], parts[2]), value);
    }
    if (lookup.size === 0) return text;

    TOLERANT_PLACEHOLDER_RE.lastIndex = 0;
    return text.replace(TOLERANT_PLACEHOLDER_RE, (whole, category, hex) => {
      const value = lookup.get(placeholderKey(category, hex));
      return value === undefined ? whole : value;
    });
  }

  function restoreBody(body, map) {
    if (!(map instanceof Map) || map.size === 0) return body;
    return mapStrings(body, (text) => restoreText(text, map));
  }

  return { maskText, restoreText, maskBody, restoreBody };
}

export { collectStrings };
