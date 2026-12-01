/**
 * Dekport Guard — хост-часть плагина DeepSeek Harness.
 *
 * Ставит транспортный слой, который маскирует ПДн РФ и секреты в исходящих
 * запросах к модели и возвращает оригиналы в ответе. Провайдер видит
 * плейсхолдеры, агент, инструменты и журнал сессии — настоящие значения.
 *
 * Ошибка старта не роняет хост: плагин пишет в лог и остаётся выключенным.
 */
import { readFileSync } from 'node:fs';

import { createAudit } from './src/audit.mjs';
import {
  enabledCategories, normalizeConfig, resolveAuditDir, resolveDataDir,
} from './src/config.mjs';
import { createDetectorSet } from './src/detect/index.mjs';
import { createEngine } from './src/engine.mjs';
import { keyFingerprint, loadKey } from './src/key.mjs';
import {
  createSettingsHandler, describeCategories, readRecentAudit, registerSettingsRoute,
} from './src/settings-api.mjs';
import { installDispatcher } from './src/transport.mjs';

const pkg = JSON.parse(readFileSync(new URL('./package.json', import.meta.url), 'utf8'));

/** Имя плагина в композиции cordis. */
export const name = 'dekport-guard';

/** Версия для инструмента статуса. */
export const version = pkg.version;

const STATUS_DESCRIPTION =
  'Показать состояние Dekport Guard: режим, отпечаток ключа (не сам ключ), какие категории ПДн и секретов маскируются, счётчики аудита и пути. Оригиналов не возвращает.';

const PREVIEW_DESCRIPTION =
  'Показать, как Dekport Guard замаскирует текст перед отправкой модели: замаскированный фрагмент, плейсхолдеры и счётчики по категориям. Оригиналы не возвращаются.';

function messageOf(error) {
  if (error && typeof error === 'object' && typeof error.message === 'string') return error.message;
  return String(error);
}

function wrapLogger(base) {
  const make = (level) => (message, ...args) => {
    try {
      const fn = base?.[level];
      if (typeof fn === 'function') fn.call(base, message, ...args);
    } catch {
      // логирование не должно ронять плагин
    }
  };
  return { info: make('info'), warn: make('warn'), error: make('error'), debug: make('debug') };
}

function safeGet(ctx, service) {
  if (!ctx || typeof ctx.get !== 'function') return undefined;
  try {
    return ctx.get(service);
  } catch {
    return undefined;
  }
}

function buildStatus(state) {
  const categories = state.enabledCategories;
  return {
    version,
    mode: state.config.mode,
    failClosed: state.config.failClosed,
    restore: state.config.restore,
    key: { source: state.keyInfo.source, fingerprint: keyFingerprint(state.keyInfo.key) },
    audit: {
      enabled: Boolean(state.audit),
      dir: state.audit?.dir ?? resolveAuditDir(state.config),
      retentionDays: state.config.audit.retentionDays,
      stats: state.audit?.stats ?? { total: 0, byCategory: {} },
    },
    categories: Object.fromEntries(categories.map((category) => [category, true])),
    enabledCategories: categories,
    dataDir: state.dataDir,
  };
}

function renderStatus(_args, value) {
  const lines = [
    `Dekport Guard ${value.version}: mode=${value.mode}, failClosed=${value.failClosed}, restore=${value.restore}`,
    `key: source=${value.key.source}, fingerprint=${value.key.fingerprint}`,
  ];
  if (value.audit.enabled) {
    lines.push(
      `audit: ${value.audit.stats.total} записей за процесс, хранение ${value.audit.retentionDays} дн.`,
      `audit dir: ${value.audit.dir}`,
    );
  } else {
    lines.push('audit: выключен');
  }
  lines.push(`маскируются: ${value.enabledCategories.join(', ') || 'ничего'}`);
  return [{ type: 'text', text: lines.join('\n') }];
}

function renderPreview(_args, value) {
  const lines = [`Замаскировано вхождений: ${value.placeholders.length}`];
  for (const item of value.placeholders) {
    lines.push(`  ${item.category}: ${item.placeholder} (${item.occurrences}×, ${item.rule})`);
  }
  lines.push('', value.masked);
  return [{ type: 'text', text: lines.join('\n') }];
}

function registerTools(ctx, state, logger) {
  const tools = safeGet(ctx, 'tools');
  if (!tools || typeof tools.register !== 'function') return;
  if (typeof ctx.effect !== 'function') return;

  const register = (definition) => {
    try {
      ctx.effect(() => tools.register(definition));
    } catch (error) {
      logger.warn(`dekport-guard: не удалось зарегистрировать инструмент ${definition?.name}: ${messageOf(error)}`);
    }
  };

  register({
    name: 'dekport_guard_status',
    description: STATUS_DESCRIPTION,
    parameters: { type: 'object', properties: {}, additionalProperties: false },
    output: {
      schema: {
        type: 'object',
        properties: {
          version: { type: 'string' },
          mode: { type: 'string' },
          failClosed: { type: 'boolean' },
          restore: { type: 'boolean' },
          key: { type: 'object' },
          audit: { type: 'object' },
          categories: { type: 'object' },
          enabledCategories: { type: 'array' },
          dataDir: { type: 'string' },
        },
        additionalProperties: true,
      },
      render: renderStatus,
    },
    execute: async () => buildStatus(state),
  });

  register({
    name: 'dekport_guard_preview',
    description: PREVIEW_DESCRIPTION,
    parameters: {
      type: 'object',
      properties: {
        text: { type: 'string', description: 'Текст, который нужно прогнать через маскирование.' },
        limit: { type: 'number', description: 'Сколько символов замаскированного текста вернуть (по умолчанию 4000).' },
      },
      required: ['text'],
      additionalProperties: false,
    },
    output: {
      schema: {
        type: 'object',
        properties: {
          masked: { type: 'string' },
          placeholders: { type: 'array' },
        },
        additionalProperties: false,
      },
      render: renderPreview,
    },
    execute: async (args = {}) => {
      const text = typeof args.text === 'string' ? args.text : '';
      const limit = Number.isFinite(args.limit) ? Math.min(20000, Math.max(200, args.limit)) : 4000;
      const result = state.engine.maskText(text);
      return {
        masked: result.masked.length > limit ? `${result.masked.slice(0, limit)}…` : result.masked,
        placeholders: result.stats,
      };
    },
  });
}

async function dispose(state, logger) {
  try {
    await state.installed?.uninstall?.();
  } catch (error) {
    logger.warn(`dekport-guard: диспетчер не снялся: ${messageOf(error)}`);
  }
  state.installed = null;
  try {
    await state.audit?.close?.();
  } catch {
    // аудит уже логирует собственные ошибки
  }
  state.audit = null;
}

/**
 * Точка монтирования плагина.
 * @param {object} ctx контекст cordis
 * @param {object} config сырой конфиг из профиля
 */
export async function apply(ctx, config) {
  const logger = wrapLogger(ctx?.logger);
  const normalized = normalizeConfig(config);

  if (!normalized.enabled || normalized.mode === 'off') {
    logger.info('dekport-guard: выключен конфигурацией');
    return;
  }

  const state = {
    config: normalized,
    dataDir: resolveDataDir(normalized),
    enabledCategories: enabledCategories(normalized),
    engine: null,
    audit: null,
    installed: null,
    keyInfo: null,
  };

  try {
    const keyInfo = await loadKey({ dir: state.dataDir, env: process.env });
    state.keyInfo = keyInfo;
    logger.info(`dekport-guard: ключ загружен (source=${keyInfo.source}, fingerprint=${keyFingerprint(keyInfo.key)})`);

    if (normalized.audit.enabled) {
      state.audit = createAudit({
        dir: resolveAuditDir(normalized),
        retentionDays: normalized.audit.retentionDays,
        key: keyInfo.key,
        logger,
      });
    }

    const detectorSet = createDetectorSet(normalized);
    state.engine = createEngine({ key: keyInfo.key, detectorSet, config: normalized, logger });

    const undici = await import('undici');
    state.installed = await installDispatcher({
      engine: state.engine,
      undici,
      options: {
        mode: normalized.mode,
        failClosed: normalized.failClosed,
        restore: normalized.restore,
        promptHint: normalized.promptHint,
        excludeHosts: [...normalized.excludeHosts],
        logger,
        onAudit: (entry) => {
          try {
            state.audit?.record(entry);
          } catch (error) {
            logger.warn(`dekport-guard audit: ${messageOf(error)}`);
          }
        },
      },
    });

    if (typeof ctx.effect !== 'function') throw new Error('ctx.effect недоступен: диспетчер не привязать к жизненному циклу');
    ctx.effect(() => () => dispose(state, logger));

    if (state.audit) {
      state.audit.cleanup().then((result) => {
        if (result?.removed > 0) logger.info(`dekport-guard audit: удалено ${result.removed} старых файлов`);
      }).catch(() => {});
    }

    state.saveConfig = async (patch) => {
      const editor = typeof ctx.get === 'function' ? ctx.get('configEditor') : undefined;
      const entry = ctx.fiber?.entry;
      if (!editor || typeof editor.edit !== 'function' || entry === undefined) {
        throw new Error('сохранение конфигурации недоступно в этой композиции');
      }
      await editor.edit(entry, (current) => {
        const base = current && typeof current === 'object' ? current : {};
        const next = { ...base, ...patch };
        if (patch.pii) next.pii = { ...(base.pii ?? {}), ...patch.pii };
        if (patch.secrets) next.secrets = { ...(base.secrets ?? {}), ...patch.secrets };
        if (patch.allowlist) next.allowlist = { ...(base.allowlist ?? {}), ...patch.allowlist };
        if (Object.prototype.hasOwnProperty.call(patch, 'dictionary')) next.dictionary = patch.dictionary;
        return next;
      });
      return { restarting: true };
    };

    state.getSettings = async () => ({
      version,
      config: state.config,
      categories: describeCategories(state.config),
      key: { source: state.keyInfo.source, fingerprint: keyFingerprint(state.keyInfo.key) },
      audit: {
        enabled: Boolean(state.audit),
        dir: state.audit?.dir ?? resolveAuditDir(state.config),
        retentionDays: state.config.audit.retentionDays,
        stats: state.audit?.stats ?? { total: 0, byCategory: {} },
        recent: state.audit ? await readRecentAudit(state.audit.dir) : [],
      },
      dataDir: state.dataDir,
    });

    state.preview = async (text) => {
      const result = state.engine.maskText(String(text ?? ''));
      return {
        masked: result.masked.slice(0, 8000),
        placeholders: result.stats.map((item) => ({
          category: item.category, placeholder: item.placeholder, rule: item.rule, occurrences: item.occurrences,
        })),
      };
    };

    const settingsHandler = createSettingsHandler({
      getState: () => state.getSettings(),
      saveConfig: (patch) => state.saveConfig(patch),
      preview: (text) => state.preview(text),
      logger,
    });
    registerSettingsRoute(ctx, settingsHandler, logger);

    registerTools(ctx, state, logger);
    logger.info(`dekport-guard: маскирование включено (mode=${normalized.mode}, failClosed=${normalized.failClosed}, restore=${normalized.restore})`);
  } catch (error) {
    logger.error(`dekport-guard: старт не удался, запросы НЕ маскируются: ${messageOf(error)}`);
    await dispose(state, logger);
  }
}
