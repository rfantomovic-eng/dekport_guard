// Сборка набора детекторов для Dekport Guard.
//
// createDetectorSet(config) -> { detect(text) -> Hit[] }
// Hit = { start, end, category, value, rule }.
// Пересечения не разрешаются: этим занимается движок маскирования.
// Один и тот же фрагмент (start:end:category) возвращается только один раз.

import { addHit, createPiiDetectors } from './ru.mjs';
import { createSecretDetectors } from './secrets.mjs';

const DEFAULT_MIN_SECRET_LENGTH = 8;

// Приоритет при совпадении интервалов: движок маскирования при равных
// start/end берёт первое попадание, поэтому специфичные проверки идут выше
// эвристик, а явный словарь — выше автоматических детекторов.
const CATEGORY_PRIORITY = new Map([
  ['TERM', 0],
  ['PRIVATEKEY', 10],
  ['APIKEY', 11],
  ['PASSWORD', 12],
  ['TOKEN', 13],
  ['COOKIE', 14],
  ['SECRET', 15],
  ['SNILS', 20],
  ['INN', 21],
  ['OGRN', 22],
  ['OGRNIP', 23],
  ['KPP', 24],
  ['BIK', 25],
  ['ACCOUNT', 26],
  ['PASSPORT', 27],
  ['OMS', 28],
  ['BIRTHDATE', 29],
  ['CARD', 30],
  ['PHONE', 31],
  ['EMAIL', 32],
  ['ADDRESS', 33],
  ['FIO', 34],
]);

function categoryPriority(category) {
  return CATEGORY_PRIORITY.get(category) ?? 100;
}

function asFlags(value) {
  return value && typeof value === 'object' ? value : {};
}

function asMinSecretLength(value) {
  return Number.isInteger(value) && value >= 0 ? value : DEFAULT_MIN_SECRET_LENGTH;
}

/** Отфильтровать и отсортировать словарь: длинные термины получают приоритет. */
function asDictionaryTerms(value) {
  const terms = [];
  const seen = new Set();
  for (const item of Array.isArray(value) ? value : []) {
    if (typeof item !== 'string') continue;
    if (item.trim().length === 0 || seen.has(item)) continue;
    seen.add(item);
    terms.push(item);
  }
  return terms.sort((left, right) => right.length - left.length);
}

/**
 * Детектор терминов из config.dictionary.
 * Регистрозависимо, длиннейшее совпадение приоритетнее и поглощает вложенные.
 */
function createDictionaryDetector(terms) {
  if (terms.length === 0) return null;

  return (text, hits) => {
    const taken = [];
    for (const term of terms) {
      let from = 0;
      for (;;) {
        const start = text.indexOf(term, from);
        if (start < 0) break;
        from = start + 1;
        const end = start + term.length;
        // Вхождение внутри уже найденного более длинного термина не нужно.
        if (taken.some(([takenStart, takenEnd]) => start < takenEnd && end > takenStart)) continue;
        taken.push([start, end]);
        addHit(hits, text, start, end, 'TERM', 'dictionary-term');
      }
    }
  };
}

/**
 * Создать набор детекторов по нормализованному конфигу SPEC.
 * @param {object} [config] — config.pii, config.secrets, config.minSecretLength, config.dictionary
 * @returns {{ detect(text: string): Array<{start:number,end:number,category:string,value:string,rule:string}> }}
 */
export function createDetectorSet(config) {
  const source = config && typeof config === 'object' ? config : {};

  const detectors = [
    ...createPiiDetectors({ pii: asFlags(source.pii) }),
    ...createSecretDetectors({
      secrets: asFlags(source.secrets),
      minSecretLength: asMinSecretLength(source.minSecretLength),
    }),
  ];

  const dictionaryDetector = createDictionaryDetector(asDictionaryTerms(source.dictionary));
  if (dictionaryDetector) detectors.push(dictionaryDetector);

  return {
    detect(text) {
      if (typeof text !== 'string' || text.length === 0) return [];

      const hits = [];
      for (const detector of detectors) detector(text, hits);

      // Дедупликация по интервалу и категории: первое правило считается более
      // специфичным (детекторы кладут частные шаблоны раньше общих).
      const seen = new Set();
      const result = [];
      for (const hit of hits) {
        if (!hit || !Number.isInteger(hit.start) || !Number.isInteger(hit.end)) continue;
        if (hit.start < 0 || hit.end > text.length || hit.end <= hit.start) continue;
        const category = String(hit.category).toUpperCase();
        const key = `${hit.start}:${hit.end}:${category}`;
        if (seen.has(key)) continue;
        seen.add(key);
        result.push({
          start: hit.start,
          end: hit.end,
          category,
          value: text.slice(hit.start, hit.end),
          rule: String(hit.rule),
        });
      }

      // Сортировка детерминирована; при равных start/end специфичная
      // категория оказывается раньше (см. CATEGORY_PRIORITY).
      result.sort((left, right) => (
        left.start - right.start
        || right.end - left.end
        || categoryPriority(left.category) - categoryPriority(right.category)
        || left.category.localeCompare(right.category)
      ));
      return result;
    },
  };
}
