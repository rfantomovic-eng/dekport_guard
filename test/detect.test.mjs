// Тесты детекторов Dekport Guard.
// Запуск: node test/detect.test.mjs
// Внешних зависимостей нет: мини-раннер завершает процесс с кодом 1 при провале.

import { createDetectorSet } from '../src/detect/index.mjs';

// ---------------------------------------------------------------------------
// Мини-раннер
// ---------------------------------------------------------------------------

let passed = 0;
const failures = [];

function check(name, fn) {
  try {
    fn();
    passed += 1;
    console.log(`ok ${passed} — ${name}`);
  } catch (error) {
    failures.push({ name, message: error.message });
    console.error(`not ok — ${name}\n       ${error.message}`);
  }
}

function assert(condition, message) {
  if (!condition) throw new Error(message);
}

function assertEqual(actual, expected, message) {
  if (actual !== expected) {
    throw new Error(`${message}: ожидалось ${JSON.stringify(expected)}, получено ${JSON.stringify(actual)}`);
  }
}

function config(overrides = {}) {
  return { minSecretLength: 8, pii: {}, secrets: {}, dictionary: [], ...overrides };
}

function detect(text, overrides = {}) {
  return createDetectorSet(config(overrides)).detect(text);
}

function formatHits(hits) {
  if (hits.length === 0) return 'ничего';
  return hits.map((hit) => `${hit.category}(${hit.start}:${hit.end})«${hit.value}»`).join(', ');
}

function expectHit(text, category, value, overrides = {}) {
  const hits = detect(text, overrides);
  const hit = hits.find((item) => item.category === category && item.value === value);
  if (!hit) throw new Error(`ожидалось ${category} «${value}»; найдено: ${formatHits(hits)}`);
  return hit;
}

function expectNoCategory(text, category, overrides = {}) {
  const hits = detect(text, overrides).filter((item) => item.category === category);
  if (hits.length > 0) throw new Error(`не ожидалось категории ${category}; найдено: ${formatHits(hits)}`);
}

function expectNoValue(text, category, value, overrides = {}) {
  const hits = detect(text, overrides).filter((item) => item.category === category && item.value === value);
  if (hits.length > 0) throw new Error(`не ожидалось ${category} «${value}»; найдено: ${formatHits(hits)}`);
}

// ---------------------------------------------------------------------------
// Фикстуры
// ---------------------------------------------------------------------------

const OPENAI_KEY = `sk-${'a'.repeat(32)}`;
const OPENAI_PROJECT_KEY = `sk-proj-${'b'.repeat(32)}`;
const ANTHROPIC_KEY = `sk-ant-api03-${'c'.repeat(32)}`;
const OPENROUTER_KEY = `sk-or-v1-${'d'.repeat(32)}`;
const GITHUB_KEY = `ghp_${'A1b2C3d4E5'.repeat(3)}`;
const GITLAB_KEY = `glpat-${'e'.repeat(24)}`;
const AWS_KEY = 'AKIAIOSFODNN7EXAMPLE';
const GOOGLE_KEY = `AIza${'f'.repeat(35)}`;
const SLACK_KEY = 'xoxb-1234567890-abcdefghij';
const STRIPE_KEY = `sk_live_${'g'.repeat(24)}`;
const TELEGRAM_KEY = `123456789:${'h'.repeat(35)}`;
const HUGGINGFACE_KEY = `hf_${'i'.repeat(34)}`;
const NPM_KEY = `npm_${'j'.repeat(36)}`;
const PYPI_KEY = `pypi-${'k'.repeat(36)}`;
const JWT = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9'
  + '.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4ifQ'
  + '.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U';
const PEM = `-----BEGIN RSA PRIVATE KEY-----\nMIIEow${'MIIEow'.repeat(4)}\n-----END RSA PRIVATE KEY-----`;

// ---------------------------------------------------------------------------
// ПДн РФ: валидные и невалидные
// ---------------------------------------------------------------------------

check('СНИЛС в формате 123-456-789 00 маскируется', () => {
  expectHit('СНИЛС: 112-233-445 95', 'SNILS', '112-233-445 95');
});

check('СНИЛС без разделителей маскируется', () => {
  expectHit('СНИЛС 11223344595', 'SNILS', '11223344595');
});

check('СНИЛС с битой контрольной суммой не маскируется', () => {
  expectNoCategory('СНИЛС: 112-233-445 96', 'SNILS');
});

check('ИНН из 10 цифр маскируется', () => {
  expectHit('ИНН 7707083893', 'INN', '7707083893');
});

check('ИНН из 10 цифр с битой контрольной цифрой не маскируется', () => {
  expectNoCategory('ИНН 7707083894', 'INN');
});

check('ИНН из 12 цифр маскируется', () => {
  expectHit('ИНН 500100732259', 'INN', '500100732259');
});

check('ИНН из 12 цифр с битой контрольной цифрой не маскируется', () => {
  expectNoCategory('ИНН 500100732258', 'INN');
});

check('ОГРН маскируется', () => {
  expectHit('ОГРН 1027700132195', 'OGRN', '1027700132195');
});

check('ОГРН с битой последней цифрой не маскируется', () => {
  expectNoCategory('ОГРН 1027700132196', 'OGRN');
});

check('ОГРНИП маскируется', () => {
  expectHit('ОГРНИП 304500116000157', 'OGRNIP', '304500116000157');
});

check('ОГРНИП с битой последней цифрой не маскируется', () => {
  expectNoCategory('ОГРНИП 304500116000158', 'OGRNIP');
});

check('КПП маскируется при контексте', () => {
  expectHit('КПП 770701001', 'KPP', '770701001');
});

check('КПП без контекста не маскируется', () => {
  expectNoCategory('770701001', 'KPP');
});

check('БИК маскируется при контексте', () => {
  expectHit('БИК 044525225', 'BIK', '044525225');
});

check('БИК без контекста не маскируется', () => {
  expectNoCategory('044525225', 'BIK');
});

check('расчётный счёт маскируется по контексту «р/с»', () => {
  expectHit('р/с 40702810100000000004', 'ACCOUNT', '40702810100000000004');
});

check('счёт проверяется по контрольной сумме при наличии БИК', () => {
  const hit = expectHit('БИК 044525225, р/с 40702810100000000004', 'ACCOUNT', '40702810100000000004');
  assertEqual(hit.rule, 'account-bik-checksum', 'правило счёта с БИК');
});

check('счёт с битой контрольной суммой рядом с БИК не маскируется', () => {
  expectNoCategory('БИК 044525225, р/с 40702810100000000000', 'ACCOUNT');
});

check('счёт без БИК и без контекста не маскируется', () => {
  expectNoCategory('40702810100000000004', 'ACCOUNT');
});

check('паспорт в формате «45 06 123456» маскируется', () => {
  expectHit('Паспорт: 45 06 123456', 'PASSPORT', '45 06 123456');
});

check('паспорт в формате «4506 123456» маскируется', () => {
  expectHit('Паспорт: 4506 123456', 'PASSPORT', '4506 123456');
});

check('паспорт в формате «45 06 № 123456» маскируется', () => {
  expectHit('Паспорт 45 06 № 123456', 'PASSPORT', '45 06 № 123456');
});

check('паспорт без контекста не маскируется', () => {
  expectNoCategory('45 06 123456', 'PASSPORT');
});

check('полис ОМС маскируется при контексте', () => {
  expectHit('Полис ОМС 1234567890123456', 'OMS', '1234567890123456');
});

check('16 цифр без контекста ОМС не маскируются', () => {
  expectNoCategory('1234567890123456', 'OMS');
});

check('карта с разделителями по Луну маскируется', () => {
  expectHit('Карта 4111 1111 1111 1111', 'CARD', '4111 1111 1111 1111');
});

check('карта без разделителей по Луну маскируется', () => {
  expectHit('Карта 4111111111111111', 'CARD', '4111111111111111');
});

check('карта с битой контрольной цифрой не маскируется', () => {
  expectNoCategory('Карта 4111111111111112', 'CARD');
});

check('карта рядом с контекстом ИНН не маскируется', () => {
  expectNoCategory('ИНН 7707083893, карта 4111111111111111', 'CARD');
});

check('телефон «8 (999) 123-45-67» маскируется', () => {
  expectHit('Телефон: 8 (999) 123-45-67', 'PHONE', '8 (999) 123-45-67');
});

check('телефон «+79991234567» маскируется', () => {
  expectHit('Телефон: +79991234567', 'PHONE', '+79991234567');
});

check('телефон «+7 999 123-45-67» маскируется', () => {
  expectHit('Телефон: +7 999 123-45-67', 'PHONE', '+7 999 123-45-67');
});

check('дата не маскируется как телефон', () => {
  expectNoCategory('Дата 2025-08-12', 'PHONE');
});

check('email маскируется', () => {
  expectHit('Почта: ivan.petrov@example.ru', 'EMAIL', 'ivan.petrov@example.ru');
});

check('дата рождения с контекстом маскируется', () => {
  expectHit('Дата рождения: 15.03.1985', 'BIRTHDATE', '15.03.1985');
});

check('дата рождения в ISO-формате с контекстом born маскируется', () => {
  expectHit('born 1990-01-01', 'BIRTHDATE', '1990-01-01');
});

check('дата без контекста рождения не маскируется', () => {
  expectNoCategory('15.03.1985', 'BIRTHDATE');
});

check('несуществующая дата рождения не маскируется', () => {
  expectNoCategory('Дата рождения: 31.02.1990', 'BIRTHDATE');
});

check('год рождения вне диапазона 1900–2015 не маскируется', () => {
  expectNoCategory('Дата рождения: 01.01.2016', 'BIRTHDATE');
});

check('индекс рядом с улицей маскируется как адрес', () => {
  expectHit('Индекс 125009, ул. Тверская, д. 1', 'ADDRESS', '125009');
});

check('индекс без признаков улицы не маскируется', () => {
  expectNoCategory('125009', 'ADDRESS');
});

check('ФИО из трёх слов маскируется', () => {
  expectHit('Иванов Иван Иванович', 'FIO', 'Иванов Иван Иванович');
});

check('ФИО из двух слов маскируется', () => {
  expectHit('Письмо от Петров Пётр', 'FIO', 'Петров Пётр');
});

check('одиночное слово не маскируется как ФИО', () => {
  expectNoCategory('Иванов', 'FIO');
});

check('стоп-слово не маскируется как ФИО', () => {
  expectNoCategory('Департамент Иванов', 'FIO');
});

check('название улицы не маскируется как ФИО', () => {
  expectNoCategory('Улица Тверская', 'FIO');
});

// ---------------------------------------------------------------------------
// Управление категориями ПДн
// ---------------------------------------------------------------------------

check('config.pii.snils=false отключает СНИЛС, остальные категории живы', () => {
  const text = 'СНИЛС 112-233-445 95, ИНН 7707083893';
  expectNoCategory(text, 'SNILS', { pii: { snils: false } });
  expectHit(text, 'INN', '7707083893', { pii: { snils: false } });
});

check('config.pii.phone=false отключает телефон', () => {
  expectNoCategory('Телефон: 8 (999) 123-45-67', 'PHONE', { pii: { phone: false } });
});

check('config.pii.fio=false отключает ФИО', () => {
  expectNoCategory('Иванов Иван Иванович', 'FIO', { pii: { fio: false } });
});

// ---------------------------------------------------------------------------
// Словарь
// ---------------------------------------------------------------------------

check('термин из dictionary маскируется как TERM', () => {
  expectHit('Договор с Проект Гамма подписан', 'TERM', 'Проект Гамма', {
    dictionary: ['Проект Гамма'],
  });
});

check('dictionary выбирает длиннейшее совпадение', () => {
  const hits = detect('Проект Гамма', { dictionary: ['Проект', 'Проект Гамма'] })
    .filter((hit) => hit.category === 'TERM');
  assertEqual(hits.length, 1, 'одно попадание TERM');
  assertEqual(hits[0].value, 'Проект Гамма', 'значение TERM');
});

check('dictionary регистрозависим', () => {
  expectNoCategory('секрет', 'TERM', { dictionary: ['Секрет'] });
});

check('пустой dictionary не даёт TERM', () => {
  expectNoCategory('Проект Гамма', 'TERM');
});

// ---------------------------------------------------------------------------
// Приоритет при совпадении интервалов
// ---------------------------------------------------------------------------

check('ОМС приоритетнее карты при совпадении интервала', () => {
  const text = 'полис ОМС 4111111111111111';
  const hits = detect(text);
  const oms = hits.find((hit) => hit.category === 'OMS');
  const card = hits.find((hit) => hit.category === 'CARD');
  assert(oms && card, `ожидались OMS и CARD; найдено: ${formatHits(hits)}`);
  assertEqual(oms.start, card.start, 'одинаковый start');
  assertEqual(oms.end, card.end, 'одинаковый end');
  assert(hits.indexOf(oms) < hits.indexOf(card), 'OMS идёт раньше CARD');
});

check('термин словаря приоритетнее ФИО при совпадении интервала', () => {
  const hits = detect('Иванов Иван', { dictionary: ['Иванов Иван'] });
  assertEqual(hits[0].category, 'TERM', 'первым идёт TERM');
  assert(hits.some((hit) => hit.category === 'FIO'), 'ФИО тоже найдено');
});

// ---------------------------------------------------------------------------
// Секреты: API-ключи
// ---------------------------------------------------------------------------

check('OpenAI-ключ маскируется', () => {
  expectHit(`OPENAI_API_KEY=${OPENAI_KEY}`, 'APIKEY', OPENAI_KEY);
});

check('OpenAI project-ключ маскируется с точным правилом', () => {
  const hit = expectHit(`Ключ: ${OPENAI_PROJECT_KEY}`, 'APIKEY', OPENAI_PROJECT_KEY);
  assertEqual(hit.rule, 'apikey-openai-project', 'правило project-ключа');
});

check('Anthropic-ключ маскируется', () => {
  const hit = expectHit(`Ключ: ${ANTHROPIC_KEY}`, 'APIKEY', ANTHROPIC_KEY);
  assertEqual(hit.rule, 'apikey-anthropic', 'правило Anthropic');
});

check('OpenRouter-ключ маскируется', () => {
  expectHit(`Ключ: ${OPENROUTER_KEY}`, 'APIKEY', OPENROUTER_KEY);
});

check('GitHub-токен маскируется', () => {
  expectHit(`Токен ${GITHUB_KEY}`, 'APIKEY', GITHUB_KEY);
});

check('GitLab-токен маскируется', () => {
  expectHit(`Токен ${GITLAB_KEY}`, 'APIKEY', GITLAB_KEY);
});

check('AWS access key маскируется', () => {
  expectHit(`AWS ${AWS_KEY}`, 'APIKEY', AWS_KEY);
});

check('Google API key маскируется', () => {
  expectHit(`Google ${GOOGLE_KEY}`, 'APIKEY', GOOGLE_KEY);
});

check('Slack-токен маскируется', () => {
  expectHit(`Slack ${SLACK_KEY}`, 'APIKEY', SLACK_KEY);
});

check('Stripe-ключ маскируется', () => {
  expectHit(`Stripe ${STRIPE_KEY}`, 'APIKEY', STRIPE_KEY);
});

check('Telegram bot token маскируется', () => {
  expectHit(`bot ${TELEGRAM_KEY}`, 'APIKEY', TELEGRAM_KEY);
});

check('HuggingFace-токен маскируется', () => {
  expectHit(`HF ${HUGGINGFACE_KEY}`, 'APIKEY', HUGGINGFACE_KEY);
});

check('npm-токен маскируется', () => {
  expectHit(`npm ${NPM_KEY}`, 'APIKEY', NPM_KEY);
});

check('PyPI-токен маскируется', () => {
  expectHit(`pypi ${PYPI_KEY}`, 'APIKEY', PYPI_KEY);
});

check('секреты отключаются через config.secrets.apiKeys=false', () => {
  expectNoCategory(`Ключ: ${OPENAI_KEY}`, 'APIKEY', { secrets: { apiKeys: false } });
});

// ---------------------------------------------------------------------------
// Секреты: токены, пароли, PEM, generic, cookies
// ---------------------------------------------------------------------------

check('JWT маскируется целиком', () => {
  expectHit(`jwt: ${JWT}`, 'TOKEN', JWT);
});

check('Bearer: маскируется токен, а не слово Bearer', () => {
  const text = 'Authorization: Bearer abcdef1234567890abcd';
  const hit = expectHit(text, 'TOKEN', 'abcdef1234567890abcd');
  assert(text.slice(0, hit.start).endsWith('Bearer '), 'слово Bearer остаётся вне маски');
  assert(!hit.value.includes('Bearer'), 'значение не содержит Bearer');
});

check('секреты-токены отключаются через config.secrets.tokens=false', () => {
  expectNoCategory(`jwt: ${JWT}`, 'TOKEN', { secrets: { tokens: false } });
});

check('PEM-блок маскируется вместе с BEGIN/END', () => {
  const hit = expectHit(`Ключ:\n${PEM}`, 'PRIVATEKEY', PEM);
  assert(hit.value.startsWith('-----BEGIN RSA PRIVATE KEY-----'), 'начало PEM');
  assert(hit.value.endsWith('-----END RSA PRIVATE KEY-----'), 'конец PEM');
});

check('PEM без END маскируется до конца доступного текста', () => {
  const text = '-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC';
  expectHit(text, 'PRIVATEKEY', text);
});

check('PEM отключается через config.secrets.privateKeys=false', () => {
  expectNoCategory(`Ключ:\n${PEM}`, 'PRIVATEKEY', { secrets: { privateKeys: false } });
});

check('password= маскирует значение', () => {
  expectHit('password=SuperSecret123', 'PASSWORD', 'SuperSecret123');
});

check('пароль: (по-русски) маскирует значение', () => {
  expectHit('пароль: Тайна123', 'PASSWORD', 'Тайна123');
});

check('PGPASSWORD= маскирует значение', () => {
  expectHit('PGPASSWORD=pgpass123', 'PASSWORD', 'pgpass123');
});

check('password в JSON-строке маскирует значение', () => {
  expectHit('{"password": "hunter2hunter2"}', 'PASSWORD', 'hunter2hunter2');
});

check('пароли отключаются через config.secrets.passwords=false', () => {
  expectNoCategory('password=SuperSecret123', 'PASSWORD', { secrets: { passwords: false } });
});

check('generic api_key= маскирует значение', () => {
  const hit = expectHit('api_key=abcdefghijk', 'SECRET', 'abcdefghijk');
  assertEqual(hit.rule, 'generic-secret-assignment', 'правило generic-секрета');
});

check('generic client_secret= маскирует значение', () => {
  expectHit('client_secret=abcdefghijkl', 'SECRET', 'abcdefghijkl');
});

check('generic apiKey в JSON-строке маскирует значение', () => {
  expectHit('{"apiKey": "abcdefghijklmnop"}', 'SECRET', 'abcdefghijklmnop');
});

check('generic-секрет короче minSecretLength не маскируется', () => {
  expectNoCategory('api_key=short', 'SECRET');
});

check('minSecretLength из конфига понижает порог generic-секрета', () => {
  expectHit('api_key=short', 'SECRET', 'short', { minSecretLength: 4 });
});

check('generic-секреты отключаются через config.secrets.secrets=false', () => {
  expectNoCategory('api_key=abcdefghijk', 'SECRET', { secrets: { secrets: false } });
});

check('готовый плейсхолдер повторно не маскируется', () => {
  expectNoCategory('api_key=[[APIKEY_ab12cd34]]', 'SECRET');
  expectNoCategory('password=[[PASSWORD_ab12cd34]]', 'PASSWORD');
});

check('cookies по умолчанию выключены', () => {
  expectNoCategory('Cookie: sessionid=abc123def456', 'COOKIE');
});

check('cookies включаются через config.secrets.cookies=true', () => {
  expectHit('Cookie: sessionid=abc123def456', 'COOKIE', 'sessionid=abc123def456', {
    secrets: { cookies: true },
  });
});

check('Set-Cookie маскируется при включённых cookies', () => {
  expectHit('Set-Cookie: session=abc123; Path=/; HttpOnly', 'COOKIE', 'session=abc123; Path=/; HttpOnly', {
    secrets: { cookies: true },
  });
});

// ---------------------------------------------------------------------------
// Контракт
// ---------------------------------------------------------------------------

check('пустой текст и пустой конфиг не ломают detect', () => {
  assertEqual(createDetectorSet({}).detect('').length, 0, 'пустой текст');
  assertEqual(createDetectorSet().detect('').length, 0, 'конфиг по умолчанию');
  assert(createDetectorSet({}).detect('ИНН 7707083893').length > 0, 'дефолтный конфиг ищет ИНН');
});

check('контракт: границы, value, категория, правило и отсутствие дублей', () => {
  const corpus = [
    'СНИЛС 112-233-445 95, ИНН 7707083893, ОГРН 1027700132195.',
    'Карта 4111 1111 1111 1111, тел. 8 (999) 123-45-67, почта user@example.com.',
    'Паспорт 45 06 123456, полис ОМС 1234567890123456, КПП 770701001, БИК 044525225.',
    `password=SuperSecret123, token=abcdefghijklmnop, ключ ${OPENAI_KEY}`,
    'Иванов Иван Иванович, дата рождения 15.03.1985, индекс 125009, ул. Тверская, д. 1.',
    'Проект Гамма',
  ];
  const detectorSet = createDetectorSet(config({ dictionary: ['Проект Гамма'] }));
  for (const text of corpus) {
    const hits = detectorSet.detect(text);
    const seen = new Set();
    for (const hit of hits) {
      assertEqual(Object.keys(hit).sort().join(','), 'category,end,rule,start,value', 'набор полей попадания');
      assert(Number.isInteger(hit.start) && Number.isInteger(hit.end), 'целые границы');
      assert(hit.start >= 0 && hit.end <= text.length && hit.start < hit.end, 'границы внутри текста');
      assertEqual(hit.value, text.slice(hit.start, hit.end), 'value === text.slice(start, end)');
      assert(/^[A-Z]{2,12}$/.test(hit.category), `категория UPPERCASE: ${hit.category}`);
      assert(/^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(hit.rule), `rule kebab-case: ${hit.rule}`);
      const key = `${hit.start}:${hit.end}:${hit.category}`;
      assert(!seen.has(key), `повтор фрагмента ${key}`);
      seen.add(key);
    }
    assert(hits.length > 0, `ожидались попадания в «${text}»`);
  }
});

check('невалидные значения не дают попаданий в своих категориях', () => {
  const text = 'ИНН 7707083894, СНИЛС 112-233-445 96, ОГРН 1027700132196, карта 4111111111111112.';
  const categories = new Set(detect(text).map((hit) => hit.category));
  for (const category of ['INN', 'SNILS', 'OGRN', 'CARD']) {
    assert(!categories.has(category), `не ожидалось категории ${category}`);
  }
});

// ---------------------------------------------------------------------------
// Итог
// ---------------------------------------------------------------------------

console.log(`\n${passed} проверок пройдено, ${failures.length} провалено`);
if (failures.length > 0) {
  console.error('\nПровалы:');
  for (const failure of failures) console.error(`- ${failure.name}: ${failure.message}`);
  process.exitCode = 1;
}
