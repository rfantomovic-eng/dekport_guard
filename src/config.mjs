/**
 * Конфиг Dekport Guard: дефолты, нормализация, каталоги.
 *
 * Нормализация никогда не бросает: мусор в конфиге заменяется дефолтом,
 * чтобы плагин не падал из-за опечатки в профиле.
 */
import { homedir } from 'node:os';
import { join, resolve } from 'node:path';

export const PII_KEYS = Object.freeze([
  'snils', 'inn', 'ogrn', 'ogrnip', 'kpp', 'bik', 'account', 'passport',
  'oms', 'phone', 'email', 'card', 'birthdate', 'address', 'fio',
]);

export const SECRET_KEYS = Object.freeze([
  'apiKeys', 'tokens', 'passwords', 'privateKeys', 'secrets', 'cookies',
]);

export const MODES = Object.freeze(['enforce', 'audit', 'off']);

export function defaults() {
  return {
    enabled: true,
    mode: 'enforce',
    failClosed: true,
    restore: true,
    promptHint: true,
    minSecretLength: 8,
    dir: '',
    pii: Object.fromEntries(PII_KEYS.map((key) => [key, true])),
    secrets: Object.fromEntries(SECRET_KEYS.map((key) => [key, key !== 'cookies'])),
    allowlist: { values: [], patterns: [] },
    dictionary: [],
    excludeHosts: [],
    audit: { enabled: true, retentionDays: 90, dir: '' },
  };
}

const bool = (value, fallback) => (typeof value === 'boolean' ? value : fallback);
const str = (value, fallback = '') => (typeof value === 'string' ? value : fallback);
const strings = (value) => (Array.isArray(value) ? value.filter((item) => typeof item === 'string' && item !== '') : []);

function positiveInt(value, fallback, { min = 0, max = 3650 } = {}) {
  if (typeof value !== 'number' || !Number.isFinite(value)) return fallback;
  return Math.min(max, Math.max(min, Math.trunc(value)));
}

/**
 * @param {object} input сырой конфиг из профиля
 * @returns {object} нормализованный конфиг
 */
export function normalizeConfig(input = {}) {
  const base = defaults();
  const source = input && typeof input === 'object' ? input : {};
  const pii = source.pii && typeof source.pii === 'object' ? source.pii : {};
  const secrets = source.secrets && typeof source.secrets === 'object' ? source.secrets : {};
  const allowlist = source.allowlist && typeof source.allowlist === 'object' ? source.allowlist : {};
  const audit = source.audit && typeof source.audit === 'object' ? source.audit : {};

  return {
    enabled: bool(source.enabled, base.enabled),
    mode: MODES.includes(source.mode) ? source.mode : base.mode,
    failClosed: bool(source.failClosed, base.failClosed),
    restore: bool(source.restore, base.restore),
    promptHint: bool(source.promptHint, base.promptHint),
    minSecretLength: positiveInt(source.minSecretLength, base.minSecretLength, { min: 8, max: 256 }),
    dir: str(source.dir),
    pii: Object.fromEntries(PII_KEYS.map((key) => [key, bool(pii[key], true)])),
    secrets: Object.fromEntries(SECRET_KEYS.map((key) => [key, bool(secrets[key], key !== 'cookies')])),
    allowlist: {
      values: strings(allowlist.values),
      patterns: strings(allowlist.patterns),
    },
    dictionary: strings(source.dictionary),
    excludeHosts: strings(source.excludeHosts).map((host) => host.trim().toLowerCase()).filter(Boolean),
    audit: {
      enabled: bool(audit.enabled, base.audit.enabled),
      retentionDays: positiveInt(audit.retentionDays, base.audit.retentionDays, { min: 0, max: 3650 }),
      dir: str(audit.dir),
    },
  };
}

/** Какие категории включены — для статуса и аудита. */
export function enabledCategories(config) {
  const list = [];
  for (const key of PII_KEYS) if (config.pii[key]) list.push(key.toUpperCase());
  if (config.secrets.apiKeys) list.push('APIKEY');
  if (config.secrets.tokens) list.push('TOKEN');
  if (config.secrets.passwords) list.push('PASSWORD');
  if (config.secrets.privateKeys) list.push('PRIVATEKEY');
  if (config.secrets.secrets) list.push('SECRET');
  if (config.secrets.cookies) list.push('COOKIE');
  if (config.dictionary.length > 0) list.push('TERM');
  return list;
}

/** Компилирует allowlist.patterns; битые выражения отбрасываются. */
export function compileAllowlistPatterns(config, logger) {
  const compiled = [];
  for (const source of config.allowlist.patterns) {
    const match = /^\/(.*)\/([a-z]*)$/s.exec(source.trim());
    try {
      compiled.push(match ? new RegExp(match[1], match[2]) : new RegExp(source));
    } catch (error) {
      logger?.warn?.(`dekport-guard: allowlist pattern ${JSON.stringify(source)} ignored: ${error?.message ?? error}`);
    }
  }
  return compiled;
}

function expandHome(value) {
  if (!value) return value;
  if (value === '~') return homedir();
  if (value.startsWith('~/') || value.startsWith('~\\')) return join(homedir(), value.slice(2));
  return value;
}

export function resolveDshHome(configured, env = process.env) {
  const fromEnv = env?.DSH_HOME;
  const candidate = configured
    || (typeof fromEnv === 'string' && fromEnv.trim() !== '' ? fromEnv.trim() : join(homedir(), '.dsh'));
  return resolve(expandHome(candidate));
}

export function resolveDataDir(config, env = process.env) {
  const configured = typeof config?.dir === 'string' ? config.dir.trim() : '';
  if (configured) return resolve(expandHome(configured));
  return join(resolveDshHome(undefined, env), 'dekport-guard');
}

export function resolveAuditDir(config, env = process.env) {
  const configured = typeof config?.audit?.dir === 'string' ? config.audit.dir.trim() : '';
  if (configured) return resolve(expandHome(configured));
  return join(resolveDataDir(config, env), 'audit');
}
