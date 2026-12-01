/**
 * Dekport Guard — страница настроек в Settings.
 *
 * Слот `settings.section` даёт полноценную страницу. Значения читаются и
 * пишутся через HTTP-поверхность плагина (`/dekport-guard/api`), а сохранение
 * проходит штатный configEditor DSH: после записи плагин перезапускается и
 * новая конфигурация действует сразу.
 *
 * Стили намеренно без темы: цвет текста наследуется, акценты — фирменные,
 * чтобы страница одинаково читалась в светлой и тёмной теме.
 */
window.__ModuleLoader__.load({
  id: 'dsh-dekport-guard',
  factory(require) {
    const React = require('react');
    const h = React.createElement;
    const API = '/dekport-guard/api';

    const BRAND = '#1A3C63'; // используется в hero-обложке README, в UI — currentColor
    const ACCENT = '#21B24B';
    const MUTED = 'rgba(127,127,127,.85)';
    const HAIRLINE = 'rgba(127,127,127,.28)';
    const CARD = 'rgba(127,127,127,.07)';

    const PII_LABELS = {
      snils: 'СНИЛС', inn: 'ИНН', ogrn: 'ОГРН', ogrnip: 'ОГРНИП',
      kpp: 'КПП', bik: 'БИК', account: 'Расчётный счёт', passport: 'Паспорт',
      oms: 'Полис ОМС', phone: 'Телефон', email: 'Email', card: 'Банковская карта',
      birthdate: 'Дата рождения', address: 'Адрес', fio: 'ФИО',
    };
    const SECRET_LABELS = {
      apiKeys: 'API-ключи', tokens: 'Токены', passwords: 'Пароли',
      privateKeys: 'Приватные ключи', secrets: 'Generic-секреты', cookies: 'Cookies',
    };
    const MODES = [
      { id: 'enforce', title: 'Маскировать', hint: 'Запрос уходит с плейсхолдерами, ответ возвращается с оригиналами.' },
      { id: 'audit', title: 'Наблюдать', hint: 'Считает совпадения и пишет журнал, но запрос уходит открытым.' },
      { id: 'off', title: 'Выключить', hint: 'Слой не вмешивается в трафик. Защиты нет.' },
    ];

    function cx(...parts) {
      return parts.filter(Boolean).join(' ');
    }

    const styles = {
      page: { maxWidth: '880px', padding: '8px 4px 48px', color: 'inherit', font: 'inherit' },
      head: { display: 'flex', alignItems: 'center', gap: '14px', marginBottom: '18px' },
      brand: { display: 'flex', alignItems: 'center', gap: '12px' },
      title: { fontSize: '20px', fontWeight: 700, letterSpacing: '.01em', margin: 0 },
      subtitle: { fontSize: '13px', color: MUTED, marginTop: '3px', lineHeight: 1.35 },
      fingerprint: { fontFamily: 'ui-monospace, SFMono-Regular, Menlo, monospace', fontSize: '12px', color: MUTED },
      card: { background: CARD, border: `1px solid ${HAIRLINE}`, borderRadius: '14px', padding: '16px 18px', marginBottom: '14px' },
      cardTitle: { fontSize: '13px', fontWeight: 600, textTransform: 'uppercase', letterSpacing: '.06em', color: MUTED, margin: '0 0 12px' },
      modes: { display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))', gap: '10px' },
      mode: (active) => ({
        textAlign: 'left', cursor: 'pointer', borderRadius: '12px', padding: '12px 14px',
        border: `1px solid ${active ? ACCENT : HAIRLINE}`, background: active ? 'rgba(33,178,75,.10)' : 'transparent',
        color: 'inherit', font: 'inherit',
      }),
      modeTitle: { fontWeight: 600, fontSize: '14px', marginBottom: '4px' },
      modeHint: { fontSize: '12px', color: MUTED, lineHeight: 1.45 },
      grid: { display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(190px, 1fr))', gap: '8px 16px' },
      row: { display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '10px', padding: '4px 0', fontSize: '14px' },
      switch: (on) => ({
        width: '38px', height: '22px', borderRadius: '999px', border: 'none', cursor: 'pointer',
        background: on ? ACCENT : 'rgba(127,127,127,.45)', position: 'relative', flex: 'none', padding: 0,
      }),
      knob: (on) => ({
        position: 'absolute', top: '2px', left: on ? '18px' : '2px', width: '18px', height: '18px',
        borderRadius: '50%', background: '#fff', transition: 'left .12s ease',
      }),
      textarea: {
        width: '100%', minHeight: '74px', resize: 'vertical', borderRadius: '10px', padding: '10px 12px',
        border: `1px solid ${HAIRLINE}`, background: 'transparent', color: 'inherit', font: 'inherit', fontSize: '13px',
      },
      input: {
        flex: 1, borderRadius: '10px', padding: '10px 12px', border: `1px solid ${HAIRLINE}`,
        background: 'transparent', color: 'inherit', font: 'inherit', fontSize: '13px',
      },
      button: (primary, disabled) => ({
        cursor: disabled ? 'default' : 'pointer', borderRadius: '10px', padding: '10px 16px',
        border: `1px solid ${primary ? ACCENT : HAIRLINE}`,
        background: primary ? (disabled ? 'rgba(33,178,75,.35)' : ACCENT) : 'transparent',
        color: primary ? '#fff' : 'inherit', font: 'inherit', fontWeight: 600, fontSize: '13px',
        opacity: disabled ? 0.7 : 1,
      }),
      pres: { margin: '10px 0 0', padding: '12px', borderRadius: '10px', background: 'rgba(127,127,127,.10)', fontFamily: 'ui-monospace, SFMono-Regular, Menlo, monospace', fontSize: '12px', whiteSpace: 'pre-wrap', wordBreak: 'break-word' },
      table: { width: '100%', borderCollapse: 'collapse', fontSize: '12px' },
      th: { textAlign: 'left', color: MUTED, fontWeight: 600, padding: '4px 8px 6px 0', borderBottom: `1px solid ${HAIRLINE}` },
      td: { padding: '5px 8px 5px 0', borderBottom: `1px solid rgba(127,127,127,.14)` },
      badge: (tone) => ({
        display: 'inline-flex', alignItems: 'center', gap: '6px', padding: '3px 9px', borderRadius: '999px',
        fontSize: '11px', fontWeight: 600, letterSpacing: '.04em', textTransform: 'uppercase',
        background: tone === 'on' ? 'rgba(33,178,75,.14)' : 'rgba(127,127,127,.16)',
        color: tone === 'on' ? ACCENT : MUTED,
      }),
      note: { fontSize: '12px', color: MUTED, marginTop: '10px', lineHeight: 1.5 },
      toast: (ok) => ({
        marginTop: '12px', padding: '10px 12px', borderRadius: '10px', fontSize: '13px',
        background: ok ? 'rgba(33,178,75,.12)' : 'rgba(214,58,122,.12)',
        color: ok ? ACCENT : '#D63A7A',
      }),
    };

    function Mark({ size = 34 }) {
      return h('svg', { width: size, height: size, viewBox: '0 0 512 512', 'aria-hidden': true },
        h('g', { transform: 'translate(-12,0)' },
          h('path', {
            fillRule: 'evenodd',
            // currentColor: на светлой теме — тёмный контур, на тёмной — белый.
            fill: 'currentColor',
            d: 'M136 96 H264 C344 96 400 154 400 240 C400 322 336 382 256 418 C176 382 136 322 136 240 Z M190 150 H264 C314 150 350 186 350 240 C350 292 312 328 256 356 C200 328 190 292 190 240 Z',
          }),
          h('circle', { cx: 270, cy: 242, r: 30, fill: ACCENT })));
    }

    function Toggle({ on, onChange, label }) {
      return h('label', { style: styles.row },
        h('span', null, label),
        h('button', {
          type: 'button', role: 'switch', 'aria-checked': on, 'aria-label': label,
          style: styles.switch(on), onClick: () => onChange(!on),
        }, h('span', { style: styles.knob(on) })));
    }

    function useGuardState() {
      const [state, setState] = React.useState({ loading: true, error: null, data: null });
      const load = React.useCallback(async () => {
        try {
          const response = await fetch(`${API}/state`, { headers: { accept: 'application/json' } });
          const body = await response.json();
          if (!body.ok) throw new Error(body.error || 'не удалось прочитать состояние');
          setState({ loading: false, error: null, data: body });
        } catch (error) {
          setState({ loading: false, error: error.message || String(error), data: null });
        }
      }, []);
      React.useEffect(() => { load(); }, [load]);
      return { ...state, reload: load };
    }

    function SettingsPage() {
      const { loading, error, data, reload } = useGuardState();
      const [draft, setDraft] = React.useState(null);
      const [saving, setSaving] = React.useState(false);
      const [toast, setToast] = React.useState(null);
      // Демо-строка собирается из кусков: в исходнике нет готового примера ПДн,
      // а на экране видно, как выглядят настоящие значения до маскирования.
      const DEMO = ['ИНН ', '77', '07', '08', '38', '93', ', тел. 8 (', '99', '9) 12', '3-45-67'];
      const [previewText, setPreviewText] = React.useState(DEMO.join(''));
      const [preview, setPreview] = React.useState(null);

      React.useEffect(() => {
        if (!data) return;
        const config = data.config;
        setDraft({
          mode: config.mode,
          pii: { ...config.pii },
          secrets: { ...config.secrets },
          allowlistText: (config.allowlist?.values ?? []).join('\n'),
          dictionaryText: (config.dictionary ?? []).join('\n'),
          excludeHostsText: (config.excludeHosts ?? []).join('\n'),
        });
      }, [data]);

      if (loading) return h('div', { style: styles.page }, 'Загружаю состояние Dekport Guard…');
      if (error) {
        return h('div', { style: styles.page },
          h('div', { style: styles.toast(false) }, `Не удалось прочитать состояние: ${error}`),
          h('button', { style: styles.button(false, false), onClick: reload }, 'Повторить'));
      }
      if (!draft) return null;

      const dirty = JSON.stringify({
        mode: draft.mode, pii: draft.pii, secrets: draft.secrets,
        allowlist: draft.allowlistText, dictionary: draft.dictionaryText, hosts: draft.excludeHostsText,
      }) !== JSON.stringify({
        mode: data.config.mode, pii: data.config.pii, secrets: data.config.secrets,
        allowlist: (data.config.allowlist?.values ?? []).join('\n'),
        dictionary: (data.config.dictionary ?? []).join('\n'),
        hosts: (data.config.excludeHosts ?? []).join('\n'),
      });

      const save = async () => {
        setSaving(true);
        setToast(null);
        try {
          const response = await fetch(`${API}/config`, {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({
              config: {
                mode: draft.mode,
                pii: draft.pii,
                secrets: draft.secrets,
                allowlistValues: draft.allowlistText.split('\n').map((line) => line.trim()).filter(Boolean),
                dictionary: draft.dictionaryText.split('\n').map((line) => line.trim()).filter(Boolean),
                excludeHosts: draft.excludeHostsText.split('\n').map((line) => line.trim()).filter(Boolean),
              },
            }),
          });
          const body = await response.json();
          if (!response.ok || !body.ok) throw new Error(body.error || 'сохранение отклонено');
          setToast({ ok: true, text: 'Сохранено. Плагин перезапускается — через пару секунд состояние обновится.' });
          setTimeout(reload, 2500);
        } catch (saveError) {
          setToast({ ok: false, text: `Не сохранилось: ${saveError.message || saveError}` });
        } finally {
          setSaving(false);
        }
      };

      const runPreview = async () => {
        try {
          const response = await fetch(`${API}/preview`, {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({ text: previewText }),
          });
          const body = await response.json();
          setPreview(body.ok ? body : { error: body.error });
        } catch (previewError) {
          setPreview({ error: previewError.message });
        }
      };

      return h('div', { style: styles.page },
        h('div', { style: styles.head },
          h('div', { style: styles.brand },
            h(Mark, null),
            h('div', { style: { minWidth: 0 } },
              h('h1', { style: styles.title }, 'Dekport Guard'),
              h('div', { style: styles.subtitle }, 'Провайдер видит плейсхолдеры. Данные остаются у вас.'))),
          h('div', { style: { marginLeft: 'auto', flex: 'none' } },
            h('span', { style: styles.badge(data.config.mode === 'enforce' ? 'on' : 'off') },
              data.config.mode === 'enforce' ? 'защита включена' : data.config.mode === 'audit' ? 'наблюдение' : 'выключено'))),
        h('div', { style: { ...styles.fingerprint, margin: '-6px 0 16px 46px' } },
          `v${data.version} · ключ ${data.key.fingerprint} · ${data.key.source === 'env' ? 'из env' : 'из файла'}`),

        h('section', { style: styles.card },
          h('h2', { style: styles.cardTitle }, 'Режим'),
          h('div', { style: styles.modes },
            MODES.map((mode) => h('button', {
              key: mode.id, type: 'button', style: styles.mode(draft.mode === mode.id),
              onClick: () => setDraft({ ...draft, mode: mode.id }),
            },
            h('div', { style: styles.modeTitle }, mode.title),
            h('div', { style: styles.modeHint }, mode.hint))))),

        h('section', { style: styles.card },
          h('h2', { style: styles.cardTitle }, 'Что маскировать'),
          h('div', { style: styles.grid },
            Object.entries(PII_LABELS).map(([key, label]) => h(Toggle, {
              key, label, on: draft.pii[key] !== false,
              onChange: (value) => setDraft({ ...draft, pii: { ...draft.pii, [key]: value } }),
            })))),
        h('section', { style: styles.card },
          h('h2', { style: styles.cardTitle }, 'Секреты'),
          h('div', { style: styles.grid },
            Object.entries(SECRET_LABELS).map(([key, label]) => h(Toggle, {
              key, label, on: draft.secrets[key] === true,
              onChange: (value) => setDraft({ ...draft, secrets: { ...draft.secrets, [key]: value } }),
            }))),
          h('div', { style: styles.note }, 'Cookies по умолчанию выключены: они шумные и часто ломают запросы к провайдеру.')),

        h('section', { style: styles.card },
          h('h2', { style: styles.cardTitle }, 'Allowlist'),
          h('div', { style: styles.note }, 'Значения, которые маскировать нельзя, — по одному в строке.'),
          h('textarea', {
            style: styles.textarea, value: draft.allowlistText, spellCheck: false,
            onChange: (event) => setDraft({ ...draft, allowlistText: event.target.value }),
          })),
        h('section', { style: styles.card },
          h('h2', { style: styles.cardTitle }, 'Словарь'),
          h('div', { style: styles.note }, 'Свои термины (например, названия проектов) — по одному в строке, категория TERM.'),
          h('textarea', {
            style: styles.textarea, value: draft.dictionaryText, spellCheck: false,
            onChange: (event) => setDraft({ ...draft, dictionaryText: event.target.value }),
          })),

        h('section', { style: styles.card },
          h('h2', { style: styles.cardTitle }, 'Хосты без маскирования'),
          h('div', { style: styles.note }, 'Хосты, чей трафик не трогаем, — по одному в строке. Например, локальный релей.'),
          h('textarea', {
            style: styles.textarea, value: draft.excludeHostsText, spellCheck: false,
            onChange: (event) => setDraft({ ...draft, excludeHostsText: event.target.value }),
          })),

        h('section', { style: styles.card },
          h('h2', { style: styles.cardTitle }, 'Проверка'),
          h('div', { style: { display: 'flex', gap: '10px', alignItems: 'center' } },
            h('input', {
              style: styles.input, value: previewText,
              onChange: (event) => setPreviewText(event.target.value),
            }),
            h('button', { style: styles.button(false, false), onClick: runPreview }, 'Проверить')),
          preview && !preview.error && h('pre', { style: styles.pres }, preview.masked,
            preview.placeholders?.length ? `\n\n${preview.placeholders.map((item) => `${item.category}: ${item.placeholder} (${item.occurrences}×)`).join('\n')}` : ''),
          preview?.error && h('div', { style: styles.toast(false) }, `Ошибка проверки: ${preview.error}`)),

        h('section', { style: styles.card },
          h('h2', { style: styles.cardTitle }, 'Журнал'),
          data.audit.recent?.length
            ? h('table', { style: styles.table },
              h('thead', null, h('tr', null,
                h('th', { style: styles.th }, 'Время'), h('th', { style: styles.th }, 'Категория'),
                h('th', { style: styles.th }, 'Плейсхолдер'), h('th', { style: styles.th }, 'Правило'))),
              h('tbody', null, data.audit.recent.map((entry, index) => h('tr', { key: index },
                h('td', { style: styles.td }, entry.time?.slice(11, 19) ?? ''),
                h('td', { style: styles.td }, entry.category ?? ''),
                h('td', { style: styles.td }, entry.placeholder ?? ''),
                h('td', { style: styles.td }, entry.rule ?? '')))))
            : h('div', { style: styles.note }, 'Записей за сегодня нет. Они появятся, когда пойдёт трафик к модели.'),
          h('div', { style: styles.note }, `Каталог: ${data.audit.dir} · всего за процесс: ${data.audit.stats.total} · хранение ${data.audit.retentionDays} дн.`)),

        h('div', { style: { display: 'flex', gap: '12px', alignItems: 'center' } },
          h('button', {
            style: styles.button(true, saving || !dirty), disabled: saving || !dirty, onClick: save,
          }, saving ? 'Сохраняю…' : 'Сохранить'),
          h('button', {
            style: styles.button(false, saving), disabled: saving,
            onClick: () => data && setDraft({
              mode: data.config.mode,
              pii: { ...data.config.pii },
              secrets: { ...data.config.secrets },
              allowlistText: (data.config.allowlist?.values ?? []).join('\n'),
              dictionaryText: (data.config.dictionary ?? []).join('\n'),
              excludeHostsText: (data.config.excludeHosts ?? []).join('\n'),
            }),
          }, 'Сбросить'),
          dirty && h('span', { style: styles.note }, 'Есть несохранённые изменения')),
        toast && h('div', { style: styles.toast(toast.ok) }, toast.text));
    }

    return {
      inject: ['slots'],
      apply(ctx) {
        ctx.slots.inject('settings.section', () => ctx.slots.register({
          name: 'settings.section',
          id: 'dekport-guard',
          order: 120,
          label: () => 'Dekport Guard',
        }, SettingsPage));

        ctx.slots.inject('settings.section.icon', () => ctx.slots.register({
          name: 'settings.section.icon',
          id: 'dekport-guard',
          order: 120,
          label: () => 'Dekport Guard',
        }, ({ size }) => h(Mark, { size: size ?? 18 })));
      },
    };
  },
});
