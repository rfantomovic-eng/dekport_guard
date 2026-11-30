/**
 * HMAC-ключ Dekport Guard.
 *
 * Ключ — 32 случайных байта. Источники по приоритету:
 *   1. DEKPORT_GUARD_KEY (hex 64 символа или base64/base64url 32 байта);
 *   2. файл <dir>/dekport-guard.key с правами 0600, создаётся при отсутствии.
 *
 * Сам ключ не логируется и наружу не отдаётся — только короткий fingerprint.
 */
import { createHash, randomBytes } from 'node:crypto';
import { promises as fs } from 'node:fs';
import { join } from 'node:path';

export const KEY_BYTES = 32;
export const KEY_ENV = 'DEKPORT_GUARD_KEY';
export const KEY_FILE = 'dekport-guard.key';

export class KeyError extends Error {
  constructor(message) {
    super(message);
    this.name = 'KeyError';
  }
}

export function decodeKey(value) {
  if (typeof value !== 'string') return null;
  const text = value.trim();
  if (!text) return null;
  if (/^[0-9a-f]{64}$/i.test(text)) return Buffer.from(text, 'hex');

  const normalized = text.replace(/-/g, '+').replace(/_/g, '/');
  const unpadded = normalized.replace(/=+$/, '');
  try {
    const buffer = Buffer.from(normalized, 'base64');
    if (buffer.length !== KEY_BYTES) return null;
    // Buffer.from(..., 'base64') прощает мусор: сверяем обратное кодирование.
    if (buffer.toString('base64').replace(/=+$/, '') !== unpadded) return null;
    return buffer;
  } catch {
    return null;
  }
}

export function keyFingerprint(key) {
  if (!Buffer.isBuffer(key) || key.length === 0) return '';
  return createHash('sha256')
    .update('dekport-guard/fingerprint\u0000')
    .update(key)
    .digest('hex')
    .slice(0, 12);
}

async function chmodQuiet(path, mode) {
  try {
    await fs.chmod(path, mode);
  } catch {
    // На Windows chmod частично no-op — падать из-за прав нельзя.
  }
}

async function writeKeyFile(filePath, key) {
  const tmp = `${filePath}.tmp-${process.pid}-${randomBytes(4).toString('hex')}`;
  await fs.writeFile(tmp, `${key.toString('hex')}\n`, { mode: 0o600, flag: 'wx' });
  await chmodQuiet(tmp, 0o600);
  await fs.rename(tmp, filePath);
  await chmodQuiet(filePath, 0o600);
}

/**
 * @param {{ dir: string, env?: Record<string, string|undefined> }} options
 * @returns {Promise<{ key: Buffer, source: 'env'|'file', path: string|null, created: boolean }>}
 */
export async function loadKey({ dir, env = process.env }) {
  const fromEnv = env?.[KEY_ENV];
  if (typeof fromEnv === 'string' && fromEnv.trim() !== '') {
    const key = decodeKey(fromEnv);
    if (!key) {
      throw new KeyError(
        `${KEY_ENV} задан, но это не 32-байтный ключ в hex или base64 (нужно 64 hex-символа или 44 base64)`,
      );
    }
    return { key, source: 'env', path: null, created: false };
  }

  if (typeof dir !== 'string' || dir.trim() === '') {
    throw new KeyError('нужен каталог данных для хранения ключа');
  }
  const filePath = join(dir, KEY_FILE);
  await fs.mkdir(dir, { recursive: true, mode: 0o700 });
  await chmodQuiet(dir, 0o700);

  let existing;
  try {
    existing = await fs.readFile(filePath, 'utf8');
  } catch (error) {
    if (error?.code !== 'ENOENT') {
      throw new KeyError(`не читается файл ключа ${filePath}: ${error?.message ?? error}`);
    }
  }

  if (existing !== undefined) {
    const key = decodeKey(existing);
    if (!key) {
      throw new KeyError(
        `файл ключа ${filePath} не содержит 32-байтный hex-ключ; удалите его, чтобы выпустить новый (старые плейсхолдеры перестанут восстанавливаться)`,
      );
    }
    await chmodQuiet(filePath, 0o600);
    return { key, source: 'file', path: filePath, created: false };
  }

  const key = randomBytes(KEY_BYTES);
  await writeKeyFile(filePath, key);
  return { key, source: 'file', path: filePath, created: true };
}
