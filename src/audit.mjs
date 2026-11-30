/**
 * Аудит Dekport Guard.
 *
 * Журнал по дням в JSONL: только категория, плейсхолдер, правило и HMAC-отпечаток
 * значения. Ни оригиналов, ни текста запроса на диске не появляется.
 */
import { createHmac } from 'node:crypto';
import { promises as fs } from 'node:fs';
import { join } from 'node:path';

const DAY_FILE = /^(\d{4})-(\d{2})-(\d{2})\.jsonl$/;

function dayStamp(date = new Date()) {
  return date.toISOString().slice(0, 10);
}

export function createAudit({ dir, retentionDays = 90, key, logger }) {
  let chain = Promise.resolve();
  let closed = false;
  let total = 0;
  const counters = new Map();

  async function ensureDir() {
    await fs.mkdir(dir, { recursive: true, mode: 0o700 });
    try {
      await fs.chmod(dir, 0o700);
    } catch {
      // best-effort: на Windows chmod не всегда применим
    }
  }

  function fingerprint(value) {
    if (typeof value !== 'string' || !Buffer.isBuffer(key)) return undefined;
    return createHmac('sha256', key).update('audit\u0000').update(value, 'utf8').digest('hex').slice(0, 16);
  }

  function normalize(entry) {
    const ts = new Date().toISOString();
    return {
      ts,
      direction: entry?.direction === 'response' ? 'response' : 'request',
      host: typeof entry?.host === 'string' ? entry.host : undefined,
      model: typeof entry?.model === 'string' ? entry.model : undefined,
      category: typeof entry?.category === 'string' ? entry.category : undefined,
      placeholder: typeof entry?.placeholder === 'string' ? entry.placeholder : undefined,
      rule: typeof entry?.rule === 'string' ? entry.rule : undefined,
      valueFp: typeof entry?.valueFp === 'string' ? entry.valueFp : fingerprint(entry?.value),
      occurrences: Number.isFinite(entry?.occurrences) ? entry.occurrences : 1,
    };
  }

  async function write(entry) {
    if (closed) return;
    await ensureDir();
    const file = join(dir, `${dayStamp()}.jsonl`);
    await fs.appendFile(file, `${JSON.stringify(entry)}\n`, { mode: 0o600 });
    try {
      await fs.chmod(file, 0o600);
    } catch {
      // best-effort
    }
  }

  function record(entry) {
    const normalized = normalize(entry);
    total += 1;
    const bucket = normalized.category ?? 'UNKNOWN';
    counters.set(bucket, (counters.get(bucket) ?? 0) + 1);
    chain = chain.then(() => write(normalized)).catch((error) => {
      logger?.warn?.(`dekport-guard audit: запись не удалась: ${error?.message ?? error}`);
    });
    return chain;
  }

  async function cleanup() {
    let removed = 0;
    if (retentionDays <= 0) return { removed };
    try {
      await ensureDir();
      const now = Date.now();
      const limit = retentionDays * 24 * 60 * 60 * 1000;
      const files = await fs.readdir(dir);
      for (const name of files) {
        const match = DAY_FILE.exec(name);
        if (!match) continue;
        const stamp = Date.UTC(Number(match[1]), Number(match[2]) - 1, Number(match[3]));
        if (now - stamp <= limit) continue;
        await fs.rm(join(dir, name), { force: true });
        removed += 1;
      }
    } catch (error) {
      logger?.warn?.(`dekport-guard audit: очистка не удалась: ${error?.message ?? error}`);
    }
    return { removed };
  }

  async function close() {
    closed = true;
    try {
      await chain;
    } catch {
      // цепочка уже логирует свои ошибки
    }
  }

  return {
    record,
    cleanup,
    close,
    get stats() {
      return { total, byCategory: Object.fromEntries(counters) };
    },
    dir,
  };
}
