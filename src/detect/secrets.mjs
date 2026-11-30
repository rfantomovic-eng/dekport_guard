// Детекторы секретов: API-ключи, токены, пароли, приватные ключи, cookies.
//
// Маскируется само значение секрета (без имени параметра), чтобы подстановка
// плейсхолдера не ломала структуру текста. Каждый детектор — (text, hits).

import { addHit } from './ru.mjs';

const DEFAULT_MIN_SECRET_LENGTH = 8;

// Значение, похожее на уже готовый плейсхолдер, повторно не маскируем.
const PLACEHOLDER_VALUE = /^\[\[[A-Z]{2,12}_[0-9a-f]{8,16}\]\]$/;

const QUOTES = new Set(['"', "'", '`']);
const TRAILING_PUNCTUATION = /[.,;:)\]}]+$/;

// ---------------------------------------------------------------------------
// Вспомогательное: чтение значения после «ключ=» / «ключ:»
// ---------------------------------------------------------------------------

/**
 * Прочитать значение присваивания начиная с позиции from.
 * Поддерживает кавычки, обрезает завершающую пунктуацию и не переходит
 * через пробел или «&» (query-строка).
 * -> { start, end } | null
 */
function readAssignedValue(text, from) {
  let index = from;
  while (index < text.length && (text[index] === ' ' || text[index] === '\t')) index += 1;
  if (index >= text.length) return null;

  if (QUOTES.has(text[index])) {
    const quote = text[index];
    const close = text.indexOf(quote, index + 1);
    if (close <= index + 1) return null;
    return { start: index + 1, end: close };
  }

  const match = /^[^\s&]+/.exec(text.slice(index));
  if (!match) return null;
  const raw = match[0];
  // У плейсхолдера закрывающие скобки — часть токена, а не пунктуация.
  const value = raw.startsWith('[[') ? raw : raw.replace(TRAILING_PUNCTUATION, '');
  if (value.length === 0) return null;
  return { start: index, end: index + value.length };
}

/** Похоже ли значение на готовый плейсхолдер. */
function isPlaceholderValue(value) {
  return PLACEHOLDER_VALUE.test(value);
}

// ---------------------------------------------------------------------------
// API-ключи
// ---------------------------------------------------------------------------

// Порядок важен: частные шаблоны идут раньше общего sk-, иначе они получат
// менее точное правило (дедупликация в index.mjs оставляет первое попадание).
const API_KEY_PATTERNS = [
  {
    rule: 'apikey-openai-project',
    re: /(?<![A-Za-z0-9_-])sk-proj-[A-Za-z0-9_-]{8,}(?![A-Za-z0-9_-])/g,
  },
  {
    rule: 'apikey-anthropic',
    re: /(?<![A-Za-z0-9_-])sk-ant-[A-Za-z0-9_-]{8,}(?![A-Za-z0-9_-])/g,
  },
  {
    rule: 'apikey-openrouter',
    re: /(?<![A-Za-z0-9_-])sk-or-v1-[A-Za-z0-9_-]{8,}(?![A-Za-z0-9_-])/g,
  },
  {
    rule: 'apikey-openai',
    re: /(?<![A-Za-z0-9_-])sk-[A-Za-z0-9_-]{8,}(?![A-Za-z0-9_-])/g,
  },
  {
    rule: 'apikey-github',
    re: /(?<![A-Za-z0-9_])(?:gh[pousr]_[A-Za-z0-9]{12,}|github_pat_[A-Za-z0-9_]{12,})(?![A-Za-z0-9_])/g,
  },
  {
    rule: 'apikey-gitlab',
    re: /(?<![A-Za-z0-9_-])glpat-[A-Za-z0-9_-]{12,}(?![A-Za-z0-9_-])/g,
  },
  {
    rule: 'apikey-aws',
    re: /(?<![A-Za-z0-9])AKIA[0-9A-Z]{16}(?![A-Za-z0-9])/g,
  },
  {
    rule: 'apikey-google',
    re: /(?<![A-Za-z0-9_-])AIza[0-9A-Za-z_-]{35}(?![0-9A-Za-z_-])/g,
  },
  {
    rule: 'apikey-slack',
    re: /(?<![A-Za-z0-9_-])xox[baprs]-[0-9A-Za-z-]{8,}(?![0-9A-Za-z-])/g,
  },
  {
    rule: 'apikey-stripe',
    re: /(?<![A-Za-z0-9_])(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{8,}(?![A-Za-z0-9])/g,
  },
  {
    rule: 'apikey-telegram',
    re: /(?<!\d)\d{8,10}:[A-Za-z0-9_-]{35}(?![A-Za-z0-9_-])/g,
  },
  {
    rule: 'apikey-huggingface',
    re: /(?<![A-Za-z0-9_])hf_[A-Za-z0-9]{8,}(?![A-Za-z0-9])/g,
  },
  {
    rule: 'apikey-npm',
    re: /(?<![A-Za-z0-9_])npm_[A-Za-z0-9]{8,}(?![A-Za-z0-9])/g,
  },
  {
    rule: 'apikey-pypi',
    re: /(?<![A-Za-z0-9_])pypi-[A-Za-z0-9_-]{8,}(?![A-Za-z0-9_-])/g,
  },
];

function detectApiKeys(text, hits) {
  for (const { rule, re } of API_KEY_PATTERNS) {
    for (const match of text.matchAll(re)) {
      addHit(hits, text, match.index, match.index + match[0].length, 'APIKEY', rule);
    }
  }
}

// ---------------------------------------------------------------------------
// Токены
// ---------------------------------------------------------------------------

// JWT: три base64url-сегмента, заголовок всегда начинается с eyJ.
const JWT_RE = /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+(?![A-Za-z0-9_-])/g;

// Bearer: маскируется только токен, слово Bearer остаётся в тексте.
// Минимум 16 символов, чтобы не задевать обычные английские слова.
const BEARER_RE = /(?<![\p{L}\p{N}_])Bearer[ \t]+([A-Za-z0-9._~+/=-]{16,})(?![A-Za-z0-9._~+/=-])/dgiu;

function detectTokens(text, hits) {
  for (const match of text.matchAll(JWT_RE)) {
    addHit(hits, text, match.index, match.index + match[0].length, 'TOKEN', 'jwt-token');
  }
  for (const match of text.matchAll(BEARER_RE)) {
    const [start, end] = match.indices[1];
    addHit(hits, text, start, end, 'TOKEN', 'bearer-token');
  }
}

// ---------------------------------------------------------------------------
// Пароли
// ---------------------------------------------------------------------------

// Ключевые слова паролей; значения маскируются отдельно.
const PASSWORD_ASSIGN_RE = /(?<![\p{L}\p{N}_])(?:PGPASSWORD|password|passwd|pwd|пароль)["'`]?[ \t]*(?:=|:)/dgiu;

function detectPasswords(text, hits) {
  for (const match of text.matchAll(PASSWORD_ASSIGN_RE)) {
    const value = readAssignedValue(text, match.index + match[0].length);
    if (!value) continue;
    if (isPlaceholderValue(text.slice(value.start, value.end))) continue;
    addHit(hits, text, value.start, value.end, 'PASSWORD', 'password-assignment');
  }
}

// ---------------------------------------------------------------------------
// Приватные ключи
// ---------------------------------------------------------------------------

const PEM_BEGIN_RE = /-----BEGIN [A-Z ]*PRIVATE KEY-----/g;
const PEM_END_RE = /-----END [A-Z ]*PRIVATE KEY-----/;

function detectPrivateKeys(text, hits) {
  for (const begin of text.matchAll(PEM_BEGIN_RE)) {
    const start = begin.index;
    const afterBegin = start + begin[0].length;
    const endMatch = PEM_END_RE.exec(text.slice(afterBegin));
    const end = endMatch
      ? afterBegin + endMatch.index + endMatch[0].length
      // Без END: закрываем блок, но не длиннее 300 символов.
      : Math.min(text.length, start + 300);
    addHit(hits, text, start, end, 'PRIVATEKEY', 'private-key-pem');
  }
}

// ---------------------------------------------------------------------------
// Generic-секреты
// ---------------------------------------------------------------------------

const SECRET_ASSIGN_RE = /(?<![\p{L}\p{N}_])(?:client[_-]?secret|api[_-]?key|apikey|secret[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|secret|token)["'`]?[ \t]*[:=]/dgiu;

function detectGenericSecrets(text, hits, minSecretLength) {
  for (const match of text.matchAll(SECRET_ASSIGN_RE)) {
    const value = readAssignedValue(text, match.index + match[0].length);
    if (!value) continue;
    if (value.end - value.start < minSecretLength) continue;
    if (isPlaceholderValue(text.slice(value.start, value.end))) continue;
    addHit(hits, text, value.start, value.end, 'SECRET', 'generic-secret-assignment');
  }
}

// ---------------------------------------------------------------------------
// Cookie / Set-Cookie
// ---------------------------------------------------------------------------

// Заголовок целиком, маскируется только значение после двоеточия.
const COOKIE_HEADER_RE = /^[ \t]*(?:set-cookie|cookie)[ \t]*:[ \t]*([^\r\n]+)/dgim;

function detectCookies(text, hits) {
  for (const match of text.matchAll(COOKIE_HEADER_RE)) {
    let [start, end] = match.indices[1];
    while (start < end && (text[start] === ' ' || text[start] === '\t')) start += 1;
    while (end > start && (text[end - 1] === ' ' || text[end - 1] === '\t')) end -= 1;
    if (end <= start) continue;
    addHit(hits, text, start, end, 'COOKIE', 'cookie-header');
  }
}

// ---------------------------------------------------------------------------
// Фабрика
// ---------------------------------------------------------------------------

/**
 * Собрать включённые детекторы секретов.
 * Категория выключена, только если в config.secrets её флаг строго равен false;
 * cookies по умолчанию выключены (включаются только при true).
 */
export function createSecretDetectors({ secrets, minSecretLength } = {}) {
  const flags = secrets && typeof secrets === 'object' ? secrets : {};
  const enabled = (key) => flags[key] !== false;
  const minLength = Number.isInteger(minSecretLength) && minSecretLength >= 0
    ? minSecretLength
    : DEFAULT_MIN_SECRET_LENGTH;

  const detectors = [];
  if (enabled('apiKeys')) detectors.push(detectApiKeys);
  if (enabled('tokens')) detectors.push(detectTokens);
  if (enabled('passwords')) detectors.push(detectPasswords);
  if (enabled('privateKeys')) detectors.push(detectPrivateKeys);
  if (enabled('secrets')) {
    detectors.push((text, hits) => detectGenericSecrets(text, hits, minLength));
  }
  if (flags.cookies === true) detectors.push(detectCookies);

  return detectors;
}
