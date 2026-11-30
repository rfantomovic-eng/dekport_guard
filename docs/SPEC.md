# Dekport Guard — спецификация

Плагин DeepSeek Harness, который маскирует ПДн РФ и секреты в исходящих запросах
к модели и возвращает оригиналы в ответе. Провайдер видит плейсхолдеры, агент,
инструменты и журнал сессии — настоящие значения.

Реализация пишется с нуля. Ниже — контракты модулей; код должен им соответствовать.

## Термины

- **Плейсхолдер** — токен вида `[[INN_8f3a1c9d]]`, который уходит провайдеру.
- **Карта запроса** — `Map<placeholder, original>`, живёт только в памяти одного запроса.
- **Маскирование** — замена оригинала на плейсхолдер в теле запроса.
- **Восстановление** — обратная замена в теле ответа до того, как его прочитает агент.

## 1. Ключ (`src/key.mjs`)

```js
export async function loadKey({ dir, env = process.env })
// -> { key: Buffer(32), source: 'env'|'file', path: string|null, created: boolean }
```

- Переменная окружения `DEKPORT_GUARD_KEY`: 64 hex-символа или base64 32 байта.
- Иначе файл `<dir>/dekport-guard.key`, права `0600`, создаётся `randomBytes(32)`.
- Каталог создаётся с `0700`.
- Значение ключа никогда не логируется и не возвращается строкой.
- Корректный ключ из env имеет приоритет над файлом; битый ключ в env — ошибка.

```js
export function keyFingerprint(key) // 12 hex, sha256("dekport-guard/fingerprint\0" + key)
```

## 2. Плейсхолдер (`src/placeholder.mjs`)

```js
export function valueHash(key, category, value, hexLength = 8) // hex-строка
export function makePlaceholder(key, category, value, hexLength = 8) // [[CAT_hex]]
export function findPlaceholders(text) // [{ placeholder, category, hex, start, end }]
export const PLACEHOLDER_RE // /\[\[([A-Z]{2,12})_([0-9a-f]{8,16})\]\]/g
```

- `valueHash = HMAC-SHA256(key, category + "\0" + value).slice(0, hexLength)`.
- Формат: `[[<CATEGORY>_<8..16 hex>]]`, только ASCII.
- Категория — `[A-Z]{2,12}`.

## 3. Конфиг (`src/config.mjs`)

```js
export function normalizeConfig(input = {}) // -> config (см. ниже), без исключений на мусор
export function resolveDataDir(config, env = process.env) // config.dir || <DSH_HOME>/dekport-guard
export function resolveAuditDir(config, env = process.env) // config.audit.dir || <dataDir>/audit
```

Дефолты:

```js
{
  enabled: true,
  mode: 'enforce',            // 'enforce' | 'audit' | 'off'
  failClosed: true,
  restore: true,
  promptHint: true,
  minSecretLength: 8,         // значения короче не маскируются как секреты
  dir: '',
  pii: { snils: true, inn: true, ogrn: true, ogrnip: true, kpp: true, bik: true,
         account: true, passport: true, oms: true, phone: true, email: true,
         card: true, birthdate: true, address: true, fio: true },
  secrets: { apiKeys: true, tokens: true, passwords: true, privateKeys: true,
             secrets: true, cookies: false },
  allowlist: { values: [], patterns: [] },  // patterns — JS-regex строки
  dictionary: [],             // свои термины, категория TERM
  excludeHosts: [],           // хосты, чей трафик не трогаем
  audit: { enabled: true, retentionDays: 90, dir: '' },
}
```

Неизвестные поля игнорируются, булевы приводятся строго, массивы фильтруются от мусора.

## 4. Детекторы (`src/detect/`)

```js
// src/detect/index.mjs
export function createDetectorSet(config)
// -> { detect(text): Array<{ start, end, category, value, rule }> }
```

- `start` включительно, `end` исключительно, `value === text.slice(start, end)`.
- Категории и правила — в нижнем/верхнем регистре согласно таблице в `src/detect/ru.mjs`.
- Пересечения допустимы, движок сам разрешает их по правилу: длиннее → левее → специфичнее.
- Контрольные суммы обязательны: битый ИНН/СНИЛС/ОГРН/КПП/БИК/карта не маскируются.

## 5. Движок (`src/engine.mjs`)

```js
export function createEngine({ key, detectorSet })
// -> {
//   maskText(text) -> { masked, map: Map, stats: Stat[] }
//   restoreText(text, map) -> string
//   maskBody(value) -> { body, map, stats }   // рекурсивно по JSON
//   restoreBody(value, map) -> value
// }
```

`Stat = { category, placeholder, rule, occurrences, valueFp }` — без оригиналов;
`valueFp` — HMAC-отпечаток значения для аудита (16 hex).

- Один и тот же оригинал в пределах запроса → один и тот же плейсхолдер.
- Разные оригиналы с одинаковой категорией не должны получать одинаковый плейсхолдер:
  при коллизии hex удлиняется (8 → 10 → 12 → 16), затем суффикс `_2`.
- `restoreText` толерантен к искажениям: допускает пробелы внутри `[[ ]]`, другой
  регистр hex, дефис вместо подчёркивания; нераспознанное оставляет как есть.
- `maskBody` обходит строки рекурсивно (объекты/массивы), не трогая ключи.

## 6. Аудит (`src/audit.mjs`)

```js
export function createAudit({ dir, retentionDays, key, logger })
// -> { record(entry): Promise<void>, cleanup(): Promise<{removed:number}>, close(): Promise<void> }
```

- Файл `<dir>/audit/YYYY-MM-DD.jsonl`, права `0600`, каталог `0700`.
- Запись: `{ ts, direction, host, model, category, placeholder, rule, valueFp, occurrences }`.
- `valueFp = HMAC(key, "audit\0" + value).slice(0,16)`; движок считает его в `stats`,
  транспорт передаёт готовый отпечаток, и оригинал не покидает движок.
  **Оригиналов и текста на диске нет.**
- Ошибки записи не роняют плагин.

## 7. Транспорт (`src/transport.mjs`, `src/stream.mjs`)

```js
export async function installDispatcher({ engine, options, undici })
// options: { mode, failClosed, restore, excludeHosts, promptHint, onAudit, logger }
// -> { uninstall() }
```

- Подменяет `undici.setGlobalDispatcher` на обёртку над текущим диспетчером.
- Перехватывает только `POST` с JSON-телом, где есть ключи модели:
  `messages`, `input`, `contents`, `prompt`, `dsh_session_log`.
- `mode: 'audit'` — считает и пишет аудит, но на провод уходит **оригинал**; ответ не трогает.
- `mode: 'off'` — слой не вмешивается.
- `failClosed: true` — при ошибке маскирования запрос не отправляется.
- Ответы: JSON и `text/event-stream`; поддержка `content-encoding: gzip|deflate|br`.
- `restore: false` — плейсхолдеры остаются в ответе.
- `promptHint: true` — в тело запроса добавляется системная заметка «не переписывай
  токены вида `[[CAT_hex]]`».
- `uninstall()` возвращает исходный диспетчер.

`src/stream.mjs`:

```js
export function createRestorer(map)          // потоковый восстановитель строк
// -> { push(chunk: string): string, flush(): string }
```

- Держит «хвост» до `placeholderMaxLen` символов, чтобы не разорвать плейсхолдер
  между чанками; на `flush()` отдаёт остаток.

## 8. Хост-плагин (`index.mjs`)

- `export const name = 'dekport-guard'`, `export const version = '<package version>'`.
- `export function apply(ctx, config)`:
  - нормализует конфиг, грузит ключ, создаёт движок и аудит;
  - в `mode: 'off'` или `enabled: false` ничего не монтирует;
  - устанавливает диспетчер, вешает снятие на `ctx.effect`;
  - регистрирует инструменты `dekport_guard_status` и `dekport_guard_preview`,
    если доступен `ctx.tools`;
  - не роняет процесс при ошибке: пишет в лог и остаётся выключенным.

## 9. Бандл

- `package.json`: `name: dsh-dekport-guard`, `dsh.bundle.patch: ./cordis.patch.yml`.
- `cordis.patch.yml`: один ряд `dekport-guard` / `dsh-dekport-guard` с дефолтным конфигом.
- `locale/ru.json`, `locale/en.json`, `icon.svg`, `README.md`.

## 10. Приёмка

1. `node test/run-all.mjs` — все проверки зелёные.
2. Интеграционный тест: локальный HTTP-сервер, `globalThis.fetch`, JSON и SSE,
   gzip; проверяется, что провайдер получил плейсхолдеры, а клиент — оригиналы.
3. Установка в тестовый профиль DSH и `--dump-config`: ряд `dekport-guard` на месте.
4. Только после этого — пуш в GitHub.
