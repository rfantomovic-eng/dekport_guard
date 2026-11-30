// Детекторы персональных данных РФ.
//
// Каждый детектор — функция (text, hits): находит кандидатов по шаблону, проверяет
// контрольную сумму и/или обязательный контекст и добавляет точный интервал.
// start — включительно, end — исключительно, value всегда равен text.slice(start, end).

const NON_DIGIT = /\D/g;
const CONTEXT_RADIUS = 40;
const BIK_RADIUS = 200;

// ---------------------------------------------------------------------------
// Общие помощники
// ---------------------------------------------------------------------------

/** Добавить попадание, отбросив заведомо некорректные интервалы. */
export function addHit(hits, text, start, end, category, rule) {
  if (!Number.isInteger(start) || !Number.isInteger(end)) return;
  if (start < 0 || end > text.length || end <= start) return;
  hits.push({ start, end, category, rule, value: text.slice(start, end) });
}

/** Оставить только цифры — удобно для проверки контрольных сумм. */
export function digitsOnly(value) {
  return String(value).replace(NON_DIGIT, '');
}

/** Есть ли шаблон в окне ±radius символов вокруг найденного фрагмента. */
function hasNearbyContext(text, start, end, pattern, radius = CONTEXT_RADIUS) {
  const from = Math.max(0, start - radius);
  const to = Math.min(text.length, end + radius);
  return pattern.test(text.slice(from, to));
}

// ---------------------------------------------------------------------------
// Контрольные суммы и проверки форматов
// ---------------------------------------------------------------------------

/**
 * СНИЛС: 9 цифр, веса 9..1; сумма > 101 берётся по модулю 101,
 * значения 100 и 101 означают 0. Сверяем с последними двумя цифрами.
 */
export function isValidSnils(value) {
  const d = digitsOnly(value);
  if (d.length !== 11) return false;
  let sum = 0;
  for (let i = 0; i < 9; i += 1) sum += Number(d[i]) * (9 - i);
  if (sum > 101) sum %= 101;
  if (sum === 100 || sum === 101) sum = 0;
  return sum === Number(d.slice(9));
}

/** ИНН из 10 цифр: веса [2,4,10,3,5,9,4,6,8], (sum % 11) % 10 — контрольная цифра. */
export function isValidInn10(value) {
  const d = digitsOnly(value);
  if (d.length !== 10) return false;
  const weights = [2, 4, 10, 3, 5, 9, 4, 6, 8];
  let sum = 0;
  for (let i = 0; i < 9; i += 1) sum += Number(d[i]) * weights[i];
  return (sum % 11) % 10 === Number(d[9]);
}

/** ИНН из 12 цифр: две контрольные цифры (позиции 11 и 12). */
export function isValidInn12(value) {
  const d = digitsOnly(value);
  if (d.length !== 12) return false;
  const weights11 = [7, 2, 4, 10, 3, 5, 9, 4, 6, 8];
  const weights12 = [3, 7, 2, 4, 10, 3, 5, 9, 4, 6, 8];
  let sum11 = 0;
  let sum12 = 0;
  for (let i = 0; i < 10; i += 1) sum11 += Number(d[i]) * weights11[i];
  for (let i = 0; i < 11; i += 1) sum12 += Number(d[i]) * weights12[i];
  return (sum11 % 11) % 10 === Number(d[10]) && (sum12 % 11) % 10 === Number(d[11]);
}

/** ОГРН: первые 12 цифр как число, (n % 11) % 10 — 13-я цифра. */
export function isValidOgrn(value) {
  const d = digitsOnly(value);
  if (d.length !== 13) return false;
  return (Number(d.slice(0, 12)) % 11) % 10 === Number(d[12]);
}

/** ОГРНИП: первые 14 цифр как число, (n % 13) % 10 — 15-я цифра. */
export function isValidOgrnip(value) {
  const d = digitsOnly(value);
  if (d.length !== 15) return false;
  return (Number(d.slice(0, 14)) % 13) % 10 === Number(d[14]);
}

/** Алгоритм Луна для номеров карт из 13–19 цифр. */
export function isValidLuhn(value) {
  const d = digitsOnly(value);
  if (d.length < 13 || d.length > 19) return false;
  let sum = 0;
  let double = false;
  for (let i = d.length - 1; i >= 0; i -= 1) {
    let digit = Number(d[i]);
    if (double) {
      digit *= 2;
      if (digit > 9) digit -= 9;
    }
    sum += digit;
    double = !double;
  }
  return sum % 10 === 0;
}

/**
 * Счёт: к последним 3 цифрам БИК приписываются 20 цифр счёта,
 * веса [7,1,3] по кругу, сумма % 10 === 0.
 */
export function isValidAccount(value, bik) {
  const account = digitsOnly(value);
  const bikDigits = digitsOnly(bik);
  if (account.length !== 20 || bikDigits.length !== 9) return false;
  const source = bikDigits.slice(-3) + account;
  const weights = [7, 1, 3];
  let sum = 0;
  for (let i = 0; i < source.length; i += 1) sum += Number(source[i]) * weights[i % 3];
  return sum % 10 === 0;
}

/** Календарная дата: год 1900–2015, существующие день и месяц. */
export function isValidBirthDate(day, month, year) {
  if (year < 1900 || year > 2015) return false;
  if (month < 1 || month > 12 || day < 1 || day > 31) return false;
  const date = new Date(Date.UTC(year, month - 1, day));
  return date.getUTCFullYear() === year
    && date.getUTCMonth() === month - 1
    && date.getUTCDate() === day;
}

// ---------------------------------------------------------------------------
// Детекторы ПДн
// ---------------------------------------------------------------------------

// СНИЛС: 123-456-789 00 либо 12345678900.
const SNILS_RE = /(?<!\d)(?:\d{3}-\d{3}-\d{3} \d{2}|\d{11})(?!\d)/g;

function detectSnils(text, hits) {
  for (const match of text.matchAll(SNILS_RE)) {
    if (!isValidSnils(match[0])) continue;
    addHit(hits, text, match.index, match.index + match[0].length, 'SNILS', 'snils-checksum');
  }
}

const INN_12_RE = /(?<!\d)\d{12}(?!\d)/g;
const INN_10_RE = /(?<!\d)\d{10}(?!\d)/g;

function detectInn(text, hits) {
  for (const match of text.matchAll(INN_12_RE)) {
    if (!isValidInn12(match[0])) continue;
    addHit(hits, text, match.index, match.index + 12, 'INN', 'inn-12-checksum');
  }
  for (const match of text.matchAll(INN_10_RE)) {
    if (!isValidInn10(match[0])) continue;
    addHit(hits, text, match.index, match.index + 10, 'INN', 'inn-10-checksum');
  }
}

const OGRN_RE = /(?<!\d)\d{13}(?!\d)/g;

function detectOgrn(text, hits) {
  for (const match of text.matchAll(OGRN_RE)) {
    if (!isValidOgrn(match[0])) continue;
    addHit(hits, text, match.index, match.index + 13, 'OGRN', 'ogrn-checksum');
  }
}

const OGRNIP_RE = /(?<!\d)\d{15}(?!\d)/g;

function detectOgrnip(text, hits) {
  for (const match of text.matchAll(OGRNIP_RE)) {
    if (!isValidOgrnip(match[0])) continue;
    addHit(hits, text, match.index, match.index + 15, 'OGRNIP', 'ogrnip-checksum');
  }
}

// КПП: 9 цифр (4+2+3) — без контекста слишком общий шаблон.
const KPP_RE = /(?<!\d)\d{9}(?!\d)/g;
const KPP_CONTEXT = /КПП/i;

function detectKpp(text, hits) {
  for (const match of text.matchAll(KPP_RE)) {
    const end = match.index + 9;
    if (!hasNearbyContext(text, match.index, end, KPP_CONTEXT)) continue;
    addHit(hits, text, match.index, end, 'KPP', 'kpp-context');
  }
}

// БИК: 9 цифр, всегда начинается с 04; нужен контекст «БИК».
const BIK_RE = /(?<!\d)04\d{7}(?!\d)/g;
const BIK_CONTEXT = /БИК/i;

function detectBik(text, hits) {
  for (const match of text.matchAll(BIK_RE)) {
    const end = match.index + 9;
    if (!hasNearbyContext(text, match.index, end, BIK_CONTEXT)) continue;
    addHit(hits, text, match.index, end, 'BIK', 'bik-context');
  }
}

// Счёт: 20 цифр. Рядом БИК — обязательна контрольная сумма, иначе нужен контекст.
const ACCOUNT_RE = /(?<!\d)\d{20}(?!\d)/g;
const ACCOUNT_BIK_RE = /(?<!\d)04\d{7}(?!\d)/g;
const ACCOUNT_CONTEXT = /(?:р\/с|расч[её]тн[а-яё]*\s+сч[её]т|сч[её]т)/i;

function collectNearbyBiks(text, start, end) {
  const from = Math.max(0, start - BIK_RADIUS);
  const to = Math.min(text.length, end + BIK_RADIUS);
  const window = text.slice(from, to);
  const biks = [];
  for (const match of window.matchAll(ACCOUNT_BIK_RE)) biks.push(match[0]);
  return biks;
}

function detectAccount(text, hits) {
  for (const match of text.matchAll(ACCOUNT_RE)) {
    const start = match.index;
    const end = start + 20;
    const biks = collectNearbyBiks(text, start, end);
    if (biks.length > 0) {
      // Валидный БИК рядом: доверяем только контрольной сумме.
      if (biks.some((bik) => isValidAccount(match[0], bik))) {
        addHit(hits, text, start, end, 'ACCOUNT', 'account-bik-checksum');
      }
      continue;
    }
    if (hasNearbyContext(text, start, end, ACCOUNT_CONTEXT)) {
      addHit(hits, text, start, end, 'ACCOUNT', 'account-context');
    }
  }
}

// Паспорт: 4 цифры серии + 6 цифр номера; нужен явный контекст.
const PASSPORT_FORMS = [
  /(?<!\d)\d{2}[ \t]\d{2}[ \t](?:№[ \t]?)?\d{6}(?!\d)/g,
  /(?<!\d)\d{4}[ \t]\d{6}(?!\d)/g,
];
const PASSPORT_CONTEXT = /(?:паспорт|серия|номер)/i;

function detectPassport(text, hits) {
  for (const form of PASSPORT_FORMS) {
    for (const match of text.matchAll(form)) {
      const end = match.index + match[0].length;
      if (!hasNearbyContext(text, match.index, end, PASSPORT_CONTEXT)) continue;
      addHit(hits, text, match.index, end, 'PASSPORT', 'passport-series-number');
    }
  }
}

// Полис ОМС: 16 цифр, контекст «ОМС» или «полис».
const OMS_RE = /(?<!\d)\d{16}(?!\d)/g;
const OMS_CONTEXT = /(?:ОМС|полис)/i;

function detectOms(text, hits) {
  for (const match of text.matchAll(OMS_RE)) {
    const end = match.index + 16;
    if (!hasNearbyContext(text, match.index, end, OMS_CONTEXT)) continue;
    addHit(hits, text, match.index, end, 'OMS', 'oms-context');
  }
}

// Банковская карта: 13–19 цифр с разделителями или без, проверка Луна.
const CARD_RE = /(?<!\d)\d(?:[ -]?\d){12,18}(?!\d)/g;
const CARD_NEGATIVE_CONTEXT = /(?:ИНН|КПП|ОГРН|ОГРНИП)/i;

function detectCard(text, hits) {
  for (const match of text.matchAll(CARD_RE)) {
    const raw = match[0];
    const digitPositions = [];
    for (let i = 0; i < raw.length; i += 1) {
      if (raw[i] >= '0' && raw[i] <= '9') digitPositions.push(i);
    }
    // Соседнее число через пробел могло попасть в жадное совпадение:
    // перебираем длины от большей к меньшей и берём первый валидный вариант.
    for (let length = digitPositions.length; length >= 13; length -= 1) {
      const end = match.index + digitPositions[length - 1] + 1;
      if (end < text.length && text[end] >= '0' && text[end] <= '9') continue;
      const candidate = text.slice(match.index, end);
      const digits = digitsOnly(candidate);
      if (digits.length !== length || !isValidLuhn(digits)) continue;
      if (hasNearbyContext(text, match.index, end, CARD_NEGATIVE_CONTEXT)) break;
      addHit(hits, text, match.index, end, 'CARD', 'card-luhn');
      break;
    }
  }
}

// Телефон РФ: +7/8 и 10 цифр с разделителями или подряд.
const PHONE_RE = /(?<![\d+])(?:\+7|[78])[\s-]*\(?\d{3}\)?[\s-]*\d{3}[\s-]*\d{2}[\s-]*\d{2}(?!\d)/g;

function detectPhone(text, hits) {
  for (const match of text.matchAll(PHONE_RE)) {
    addHit(hits, text, match.index, match.index + match[0].length, 'PHONE', 'phone-ru');
  }
}

// Email: обычный шаблон, без вложенных точек в локальной части.
const EMAIL_RE = /(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}(?![A-Za-z0-9-])/g;

function detectEmail(text, hits) {
  for (const match of text.matchAll(EMAIL_RE)) {
    const value = match[0];
    const local = value.slice(0, value.indexOf('@'));
    if (local.startsWith('.') || local.endsWith('.') || local.includes('..')) continue;
    addHit(hits, text, match.index, match.index + value.length, 'EMAIL', 'email-address');
  }
}

// Дата рождения: только с явным контекстом и только реальная дата.
const DATE_DOTTED_RE = /(?<!\d)(\d{2})\.(\d{2})\.(\d{4})(?!\d)/g;
const DATE_ISO_RE = /(?<!\d)(\d{4})-(\d{2})-(\d{2})(?!\d)/g;
const BIRTHDATE_CONTEXT = /(?:дата рождения|г\.\s*р\.|родил(?:ся|ась)|born)/i;

function detectBirthdate(text, hits) {
  for (const match of text.matchAll(DATE_DOTTED_RE)) {
    const [, day, month, year] = match;
    if (!isValidBirthDate(Number(day), Number(month), Number(year))) continue;
    const end = match.index + match[0].length;
    if (!hasNearbyContext(text, match.index, end, BIRTHDATE_CONTEXT)) continue;
    addHit(hits, text, match.index, end, 'BIRTHDATE', 'birthdate-context');
  }
  for (const match of text.matchAll(DATE_ISO_RE)) {
    const [, year, month, day] = match;
    if (!isValidBirthDate(Number(day), Number(month), Number(year))) continue;
    const end = match.index + match[0].length;
    if (!hasNearbyContext(text, match.index, end, BIRTHDATE_CONTEXT)) continue;
    addHit(hits, text, match.index, end, 'BIRTHDATE', 'birthdate-context');
  }
}

// Адрес: почтовый индекс 6 цифр, только рядом с признаками улицы/дома.
const ADDRESS_INDEX_RE = /(?<!\d)\d{6}(?!\d)/g;
const ADDRESS_CONTEXT = /(?:ул\.|улица|пр-т|проспект|д\.|дом|кв\.|квартира|переул|набережн|шоссе|проезд|бульвар|б-р|площадь|пл\.)/i;

function detectAddress(text, hits) {
  for (const match of text.matchAll(ADDRESS_INDEX_RE)) {
    const end = match.index + 6;
    if (!hasNearbyContext(text, match.index, end, ADDRESS_CONTEXT)) continue;
    addHit(hits, text, match.index, end, 'ADDRESS', 'address-postal-index');
  }
}

// ФИО: 2–3 слова кириллицей с заглавной буквы, слова по 2–20 символов.
const FIO_RE = /(?<![\p{L}\p{M}-])[А-ЯЁ][а-яё]{1,19}(?:[ \t]+[А-ЯЁ][а-яё]{1,19}){1,2}(?![\p{L}\p{M}-])/gu;

// Стоп-слова: organizational/address/document лексика, которая не является ФИО.
const FIO_STOP_WORDS = new Set([
  'ооо', 'оао', 'зао', 'пао', 'ао', 'ип', 'рф', 'москва', 'россия', 'департамент',
  'улица', 'проспект', 'переулок', 'набережная', 'площадь', 'бульвар', 'шоссе',
  'проезд', 'дом', 'квартира', 'город', 'область', 'район', 'индекс', 'адрес',
  'банк', 'сбербанк', 'документ', 'договор', 'заявление', 'письмо', 'счет', 'счёт',
  'акт', 'приказ', 'паспорт', 'серия', 'номер', 'дата', 'рождения', 'рождение',
  'выдачи', 'выдан', 'кем', 'когда', 'место', 'подпись', 'телефон', 'карта', 'полис',
  'инн', 'кпп', 'огрн', 'огрнип', 'снилс', 'бик', 'уважаемый', 'уважаемая',
  'здравствуйте', 'генеральный', 'директор', 'главный', 'бухгалтер',
]);

function detectFio(text, hits) {
  for (const match of text.matchAll(FIO_RE)) {
    const words = match[0].split(/[ \t]+/);
    if (words.some((word) => FIO_STOP_WORDS.has(word.toLowerCase()))) continue;
    addHit(hits, text, match.index, match.index + match[0].length, 'FIO', 'fio-cyrillic');
  }
}

// ---------------------------------------------------------------------------
// Фабрика
// ---------------------------------------------------------------------------

/**
 * Собрать включённые детекторы ПДн.
 * Категория выключена, только если в config.pii её флаг строго равен false.
 */
export function createPiiDetectors({ pii } = {}) {
  const flags = pii && typeof pii === 'object' ? pii : {};
  const enabled = (key) => flags[key] !== false;
  const detectors = [];

  if (enabled('snils')) detectors.push(detectSnils);
  if (enabled('inn')) detectors.push(detectInn);
  if (enabled('ogrn')) detectors.push(detectOgrn);
  if (enabled('ogrnip')) detectors.push(detectOgrnip);
  if (enabled('kpp')) detectors.push(detectKpp);
  if (enabled('bik')) detectors.push(detectBik);
  if (enabled('account')) detectors.push(detectAccount);
  if (enabled('passport')) detectors.push(detectPassport);
  if (enabled('oms')) detectors.push(detectOms);
  if (enabled('card')) detectors.push(detectCard);
  if (enabled('phone')) detectors.push(detectPhone);
  if (enabled('email')) detectors.push(detectEmail);
  if (enabled('birthdate')) detectors.push(detectBirthdate);
  if (enabled('address')) detectors.push(detectAddress);
  if (enabled('fio')) detectors.push(detectFio);

  return detectors;
}
