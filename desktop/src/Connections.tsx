import { t, language, numbered } from './i18n.ts'
import { useEffect, useState, type ReactNode } from 'react'
import { invoke } from '@tauri-apps/api/core'
import {
  ArrowUpRight,
  CirclePause,
  CirclePlay,
  ListFilter,
  Pencil,
  Plug,
  Plus,
  Search,
  Trash2,
} from 'lucide-react'
import { application, exactRule, examples, firstRule, pathError, type Mode, type Rule } from './model'
import { mergeHistory, type Seen, type Socket } from './history'
import { AppIcon, Flag } from './Art'
import type { Pilot } from './usePilot'

const labels = {
  get loopback() {
    return t('Локально')
  },
  get cisco() {
    return t('Адаптер Cisco')
  },
  get openconnect() {
    return t('Адаптер OpenConnect')
  },
  get other() {
    return t('Другой адаптер')
  },
  get unknown() {
    return t('Не определён')
  },
}
const addr = (ip: string, port: number) => (ip.includes(':') ? '[' + ip + ']' : ip) + ':' + port

function assignment(p: Pilot, rule?: Rule) {
  if (!rule) return p.mode === 'demo' ? t('Без правила') : '—'
  const number = numbered(p.config.rules.indexOf(rule) + 1)
  if (rule.target !== 'proxy') return number
  if (!p.current) return t('Нет провайдера')
  if (p.desktop && p.bridge === 'off') return t('Без перехвата')
  if (p.desktop && !p.online) return t('Маршрут не подтверждён')
  if (p.desktop) return number + (' ' + t('· Перехват'))
  if (p.mode === 'demo' && !p.online) return t('Прокси выключен')
  return number + (p.online ? ' ' + t('· порт') + ' ' + p.port : '')
}

function sample(): Seen[] {
  const now = Date.now()
  return [10, 0, 14, 15, 12, 11, 13, 2, 1, 3, 16].map((app, i) => {
    const row: Socket = {
      path: examples[app].path,
      pid: 3600 + app * 12,
      local: '192.0.2.12',
      localPort: 52104 + i,
      remote: i === 6 ? '2001:db8::18' : '203.0.113.' + (19 + i * 2),
      remotePort: i === 3 ? 80 : 443,
      state: 'established',
      network: 'other',
    }
    return { ...row, key: 'sample' + i, time: now - i * 3400, present: true }
  })
}
export function useHistory(mode: Mode, visible: boolean) {
  const [rows, setRows] = useState<Seen[]>(() => (mode === 'demo' ? sample() : []))
  const [paused, pause] = useState(false)
  const [error, setError] = useState(false)
  const [loaded, setLoaded] = useState(mode === 'demo')
  useEffect(() => {
    if (!visible || paused || mode === 'demo') return
    let stale = false,
      inFlight = false
    const read = async () => {
      if (stale || inFlight || document.hidden) return
      inFlight = true
      try {
        const snapshot = await invoke<Socket[]>('connections')
        if (!stale) {
          setRows((prev) => mergeHistory(prev, snapshot, Date.now()))
          setError(false)
        }
      } catch {
        if (!stale) setError(true)
      } finally {
        if (!stale) setLoaded(true)
        inFlight = false
      }
    }
    void read()
    const timer = setInterval(read, 2000)
    document.addEventListener('visibilitychange', read)
    return () => {
      stale = true
      clearInterval(timer)
      document.removeEventListener('visibilitychange', read)
    }
  }, [mode, visible, paused])
  return {
    rows,
    paused,
    error,
    loaded,
    toggle: () => {
      if (mode === 'demo' && paused && !rows.length) setRows(sample())
      pause(!paused)
    },
    clear: () => {
      pause(true)
      setRows([])
      setError(false)
    },
  }
}
export function Journal({
  p,
  history,
  edit,
  events,
  activity,
  change,
}: {
  p: Pilot
  history: ReturnType<typeof useHistory>
  edit: (path: string, item?: Rule) => void
  events: ReactNode
  activity: boolean
  change: (value: boolean) => void
}) {
  const [search, query] = useState('')
  const [filter, setFilter] = useState('all')
  const [limit, more] = useState(60)
  const demo = p.mode === 'demo'
  const { rules } = p.config
  const rows = history.rows
    .map((s) => {
      const rule = firstRule(rules, s.path)
      const proxy = rule?.target === 'proxy'
      const destination = proxy
        ? (p.current?.title ?? t('Через прокси'))
        : rule || demo
          ? t('Напрямую')
          : t('Нет правила')
      const app = application(s.path)
      const exact = exactRule(rules, s.path)
      const peer = addr(s.remote, s.remotePort)
      const local = addr(s.local, s.localPort)
      return { s, rule, proxy, destination, app, exact, peer, local }
    })
    .filter(({ rule, s, proxy, destination, app, local, peer }) => {
      if (filter === 'new' && rule) return false
      if (filter === 'known' && !rule) return false
      if (filter === 'current' && !s.present) return false
      const terms = [
        s.path,
        app.title,
        s.pid,
        local,
        peer,
        destination,
        rule?.path,
        proxy ? t('Через прокси') : '',
        proxy && p.online && !p.desktop ? p.port : '',
        !demo ? labels[s.network] : '',
        'TCP',
      ]
      return terms.join(' ').toLowerCase().includes(search.trim().toLowerCase())
    })
  return (
    <>
      <div className="journal-head">
        <div className="tabs" role="group" aria-label={t('Вид журнала')}>
          <button aria-pressed={!activity} onClick={() => change(false)}>
            {t('Соединения')}
          </button>
          <button aria-pressed={activity} onClick={() => change(true)}>
            {t('События')}
          </button>
        </div>
        {!activity && (
          <div className="tools">
            <button className="text-btn" onClick={history.toggle}>
              {history.paused ? <CirclePlay size={16} /> : <CirclePause size={16} />}
              {history.paused ? t('Продолжить') : t('Пауза')}
            </button>
            <button
              className="icon-btn"
              title={t('Очистить и поставить на паузу')}
              aria-label={t('Очистить соединения')}
              onClick={history.clear}
            >
              <Trash2 size={16} />
            </button>
          </div>
        )}
      </div>
      {activity ? (
        events
      ) : (
        <section className="panel connections" data-demo={demo} aria-label={t('Соединения TCP')}>
          <div className="conn-filters">
            <div className="search">
              <Search size={16} />
              <input
                aria-label={t('Поиск соединений')}
                type="search"
                value={search}
                placeholder={t('Приложение, PID, адрес или провайдер')}
                onChange={(e) => {
                  query(e.target.value)
                  more(60)
                }}
              />
            </div>
            <div className="filter-field">
              <ListFilter size={15} />
              <select
                aria-label={t('Фильтр соединений')}
                value={filter}
                onChange={(e) => {
                  setFilter(e.target.value)
                  more(60)
                }}
              >
                <option value="all">
                  {t('Все (')}
                  {history.rows.length})
                </option>
                <option value="new">{t('Без правила')}</option>
                <option value="known">{t('С правилом')}</option>
                {!demo && <option value="current">{t('В последнем снимке')}</option>}
              </select>
            </div>
          </div>
          <p className="observation">
            <i className={'dot ' + (history.paused || history.error ? 'quiet' : '')} />
            {history.paused ? t('Сбор на паузе.') + ' ' : ''}
            {demo
              ? t('Примеры TCP. Последний столбец показывает путь нового соединения с текущими правилами.')
              : p.mac
                ? t(
                    'Снимки TCP каждые 2 с на этой вкладке. UDP здесь не виден. Список не подтверждает фактический маршрут.',
                  )
                : t(
                    'Снимки TCP каждые 2 с на этой вкладке. Адаптер определён по локальному IP. План для EXE не подтверждает маршрут.',
                  )}
          </p>
          {history.error && (
            <p className="warn">{t('Не удалось обновить соединения. Показаны предыдущие данные.')}</p>
          )}
          {history.rows.length === 500 && <p className="observation">{t('Показано до 500 соединений.')}</p>}
          <div className="conn-row conn-header">
            <span>{t('Время')}</span>
            <span>{t('Приложение')}</span>
            <span>{t('Удалённый адрес')}</span>
            {!demo && <span>{t('Локальный адрес')}</span>}
            <span>{demo ? t('Выход в демо') : p.mac ? t('План') : t('План для EXE')}</span>
            <span />
          </div>
          {!rows.length && (
            <div className="empty">
              {history.loaded ? t('Нет подходящих соединений') : t('Читаю таблицу TCP…')}
            </div>
          )}
          {rows.slice(0, limit).map(({ s, app, peer, local, rule, proxy, destination, exact }) => {
            const unavailable =
              proxy &&
              (!p.current || (demo && !p.online) || (p.desktop && (!p.online || p.bridge !== 'active')))
            const msg = pathError(s.path, [], 0, p.mode, p.mac)
            const disabled =
              !p.hasInterception || !!p.busy || p.rulesLocked || !!msg || (!exact && rules.length >= 64)
            const action = (exact ? t('Изменить правило') : t('Добавить правило')) + ' · ' + app.name
            return (
              <div key={s.key} className={'conn-row' + (!s.present ? ' past' : '')}>
                <time title={s.present ? t('Первое наблюдение в текущей серии') : t('В предыдущих снимках')}>
                  {new Date(s.time).toLocaleTimeString(language)}
                </time>
                <button
                  className="identity"
                  title={s.path}
                  disabled={disabled}
                  onClick={() => edit(s.path, exact)}
                >
                  <AppIcon kind={app.key} />
                  <span className="names">
                    <b>{app.name}</b>
                    <small>
                      PID {s.pid} · {s.path.split(p.mac ? '/' : '\\').at(-2)}
                    </small>
                  </span>
                </button>
                <span className="names conn-peer" title={peer}>
                  <b>{peer}</b>
                  <small>
                    TCP
                    {!s.present ? ' ' + t('· ранее') : s.state === 'connecting' ? ' ' + t('· попытка') : ''}
                  </small>
                </span>
                {!demo && (
                  <span title={local} className="names conn-local">
                    <b>{local}</b>
                    <small>{labels[s.network]}</small>
                  </span>
                )}
                <span className="names conn-rule" title={rule?.path}>
                  <b className={unavailable ? 'warn' : proxy ? 'on' : ''}>
                    {proxy ? (
                      p.current ? (
                        <Flag code={p.current.country} />
                      ) : (
                        <Plug size={14} />
                      )
                    ) : (
                      <ArrowUpRight size={14} />
                    )}
                    <span>{destination}</span>
                  </b>
                  <small>{assignment(p, rule)}</small>
                </span>
                {p.hasInterception && (
                  <button
                    className={'icon-btn ' + (!exact ? 'add-conn' : '')}
                    disabled={disabled}
                    title={msg ?? action}
                    aria-label={action}
                    onClick={() => edit(s.path, exact)}
                  >
                    {exact ? <Pencil size={15} /> : <Plus size={18} />}
                  </button>
                )}
              </div>
            )
          })}
          {rows.length > limit && (
            <button className="more text-btn" onClick={() => more(limit + 60)}>
              {t('Показать ещё')}
            </button>
          )}
        </section>
      )}
    </>
  )
}
