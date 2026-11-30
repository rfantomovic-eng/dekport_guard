// Потоковый восстановитель плейсхолдеров: не буферизует весь поток,
// а придерживает только «хвост», в котором может оказаться разорванный токен.

const MAX_TAIL = 64;

// Плейсхолдер с допусками: пробелы внутри скобок, регистр, дефис вместо «_».
// Хвост вида _2 допускаем для движка, который разрешает коллизии суффиксом.
const PLACEHOLDER_SCAN_RE = /\[\[\s*([A-Za-z]{2,12})\s*[_-]\s*([0-9A-Za-z]{8,16})(?:\s*[_-]\s*(\d+))?\s*\]\]/g;
const PLACEHOLDER_FULL_RE = /^\[\[\s*([A-Za-z]{2,12})\s*[_-]\s*([0-9A-Za-z]{8,16})(?:\s*[_-]\s*(\d+))?\s*\]\]$/;
// Возможное начало незавершённого плейсхолдера (часть после «[[»).
const PARTIAL_TAIL_RE = /^\s*[A-Za-z]{0,12}\s*(?:[_-]\s*[0-9A-Za-z]{0,16}(?:\s*[_-]\s*\d{0,})?\s*\]{0,2})?$/;

function normalizeKey(category, token, suffix) {
  const base = `${category.toUpperCase()}_${token.toLowerCase()}`;
  return suffix ? `${base}_${suffix}` : base;
}

// Хвост может быть началом плейсхолдера, но ещё не полным токеном.
function isPartialPlaceholder(suffix) {
  if (suffix === '[') return true;
  if (!suffix.startsWith('[[')) return false;
  if (PLACEHOLDER_FULL_RE.test(suffix)) return false;
  return PARTIAL_TAIL_RE.test(suffix.slice(2));
}

function findHoldStart(text) {
  const from = Math.max(0, text.length - MAX_TAIL);
  for (let i = text.indexOf('[', from); i !== -1; i = text.indexOf('[', i + 1)) {
    if (isPartialPlaceholder(text.slice(i))) return i;
  }
  return text.length;
}

export function createRestorer(map) {
  const table = new Map();
  for (const [placeholder, original] of map ?? []) {
    const match = PLACEHOLDER_FULL_RE.exec(String(placeholder));
    if (match) table.set(normalizeKey(match[1], match[2], match[3]), original);
  }

  let tail = '';

  const replaceKnown = (text) => text.replace(
    PLACEHOLDER_SCAN_RE,
    (match, category, token, suffix) => {
      const key = normalizeKey(category, token, suffix);
      return table.has(key) ? table.get(key) : match;
    },
  );

  return {
    push(chunk) {
      if (typeof chunk !== 'string' || chunk.length === 0) return '';
      tail += chunk;
      const holdStart = findHoldStart(tail);
      const ready = tail.slice(0, holdStart);
      tail = tail.slice(holdStart);
      return replaceKnown(ready);
    },

    flush() {
      const rest = replaceKnown(tail);
      tail = '';
      return rest;
    },
  };
}
