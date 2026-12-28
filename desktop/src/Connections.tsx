import { t, language, numbered } from './i18n.ts'
import { useEffect, useState, type ReactNode } from 'react'
import { invoke } from '@tauri-apps/api/core'
import {
  ArrowUpRight,
  ChevronRight,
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
import { groupConnections, mergeHistory, ruleLabel, type Seen, type Socket } from './history'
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
  return [10, 0, 14, 15, 12, 11, 13, 2, 1, 3, 16, 0, 2, 0].map((app, i) => {
    const row: Socket = {
      path: examples[app].path,
      protocol: i === 11 || i === 13 || i === 3 ? 'udp' : 'tcp',
      pid: 3600 + app * 12 + (i === 11 ? 1 : 0),
      local: '192.0.2.12',
      localPort: 52104 + i,
      remote: i === 13 ? '' : i === 6 ? '2001:db8::18' : '203.0.113.' + (19 + i * 2),
      remotePort: i === 13 ? 0 : i === 3 ? 3478 : 443,
      state: i === 13 ? 'bound' : i === 11 || i === 3 ? 'connected' : 'established',
      network: 'other',
    }
    return { ...row, key: 'sample' + i, time: now - i * 3400, present: i !== 13 }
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
      inFlight = false,
      restart = true
    const read = async () => {
      if (stale || inFlight || document.hidden) return
      inFlight = true
      try {
        const snapshot = await invoke<Socket[]>('connections', { restart })
        if (!stale) {
          restart = false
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
      void invoke('stop_journal').catch(() => {})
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

const viewKey = 'wirepilot.connections.view'
function savedGrouping() {
  try {
    return localStorage.getItem(viewKey) !== 'timeline'
  } catch {
    return true
  }
}

function describe(p: Pilot, s: Seen) {
  const protocol = s.protocol ?? 'tcp'
  const labelOnly = ruleLabel(s)
  const rule = labelOnly ? undefined : firstRule(p.config.rules, s.path, protocol)
  const proxy = labelOnly || rule?.target === 'proxy'
  const destination = labelOnly
    ? t('Через прокси')
    : proxy
      ? (p.current?.title ?? t('Через прокси'))
      : rule || p.mode === 'demo'
        ? t('Напрямую')
        : t('Нет правила')
  const app = application(s.path || t('Приложение неизвестно'))
  const peer = s.remotePort ? addr(s.remote, s.remotePort) : t('Адрес неизвестен')
  const local = s.localPort ? addr(s.local, s.localPort) : '—'
  const adapter =
    s.state === 'relayed'
      ? t('Нет данных о сокете')
      : s.local === '0.0.0.0' || s.local === '::'
        ? t('Все интерфейсы')
        : labels[s.network]
  return { ...s, protocol, labelOnly, rule, proxy, destination, app, peer, local, adapter }
}

type Entry = ReturnType<typeof describe>
type Edit = (path: string, item?: Rule) => void

function Endpoints({ row, showLocal = true }: { row: Entry; showLocal?: boolean }) {
  return (
    <>
      <span className="names conn-peer" title={row.peer}>
        <b>{row.peer}</b>
        <small>
          {row.protocol.toUpperCase()}
          {row.state === 'bound' && ' ' + t('· сокет')}
          {row.state === 'relayed' && ' ' + t('· через прокси')}
          {!row.present ? ' ' + t('· ранее') : row.state === 'connecting' ? ' ' + t('· попытка') : ''}
        </small>
      </span>
      {showLocal && (
        <span title={row.local} className="names conn-local">
          <b>{row.local}</b>
          <small>{row.adapter}</small>
        </span>
      )}
    </>
  )
}

// An expanded browser can have hundreds of sockets in the same snapshot.
const clock = {
  ru: new Intl.DateTimeFormat('ru', { timeStyle: 'medium' }),
  en: new Intl.DateTimeFormat('en', { timeStyle: 'medium' }),
}

function Observed({ row }: { row: Seen }) {
  return (
    <time title={row.present ? t('Первое наблюдение в текущей серии') : t('В предыдущих снимках')}>
      {clock[language].format(row.time)}
    </time>
  )
}

function ConnectionRow({
  p,
  row,
  group,
  edit,
}: {
  p: Pilot
  row: Entry
  group?: { rows: Entry[]; present: number }
  edit: Edit
}) {
  const [expanded, expand] = useState(false)
  const { path, app, proxy, destination, rule, labelOnly } = row
  const demo = p.mode === 'demo'
  const exact = labelOnly ? undefined : exactRule(p.config.rules, path)
  const tcp = group?.rows.find((item) => item.protocol === 'tcp')
  const udp = group?.rows.find((item) => item.protocol === 'udp')
  const boundOnly = group?.rows.every((item) => item.state === 'bound')
  const unavailable = !p.current || (demo && !p.online) || (p.desktop && (!p.online || p.bridge !== 'active'))
  const planColor = (item: Entry) => (!item.proxy ? '' : unavailable ? 'warn' : 'on')
  const msg = pathError(path, [], 0, p.mode, p.mac)
  const disabled =
    labelOnly ||
    !p.hasInterception ||
    !!p.busy ||
    p.rulesLocked ||
    !!msg ||
    (!exact && p.config.rules.length >= 64)
  const action = (exact ? t('Изменить правило') : t('Добавить правило')) + ' · ' + app.name
  const changeRule = () => edit(path, exact)
  const identity = (
    <>
      <AppIcon kind={app.key} />
      <span className="names">
        <b>{app.name}</b>
        <small>
          {group && (
            <span className="conn-protocol">
              {tcp && udp ? 'TCP + UDP' : row.protocol.toUpperCase()}
              {boundOnly && ' ' + t('· сокет')} ·{' '}
            </span>
          )}
          {labelOnly
            ? t('Метка правила')
            : group
              ? path.slice(0, -app.name.length)
              : row.pid
                ? 'PID ' + row.pid + ' · ' + path.split(p.mac ? '/' : '\\').at(-2)
                : t('Через прокси')}
        </small>
      </span>
    </>
  )
  const plan =
    tcp && udp && tcp.rule !== udp.rule ? (
      <span className="names conn-rule">
        {[tcp, udp].map((item) => (
          <b key={item.protocol} title={item.rule?.path} className={planColor(item)}>
            <small>{item.protocol.toUpperCase()}</small>
            <span>{item.destination}</span>
          </b>
        ))}
      </span>
    ) : labelOnly ? (
      <span className="names conn-rule">
        <b>{t('Через прокси')}</b>
      </span>
    ) : (
      <span className="names conn-rule" title={rule?.path}>
        <b className={planColor(row)}>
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
    )
  const present = group ? group.present > 0 : row.present
  const hasPeer = group?.rows.some((item) => item.present && item.remotePort)
  return (
    <>
      <div className={'conn-row' + (group ? ' conn-group' : '') + (present ? '' : ' past')}>
        {group ? (
          <button className="group-summary" aria-expanded={expanded} onClick={() => expand(!expanded)}>
            <span className="identity" title={path}>
              <ChevronRight className="disclosure" size={16} />
              {identity}
            </span>
            <span className="group-count" title={t('В последнем снимке')}>
              <i className={'dot' + (hasPeer ? '' : ' quiet')} />
              <small>{t('В снимке')}</small> {group.present}
            </span>
            <span className="group-count">
              <small>{t('Всего')}</small> {group.rows.length}
            </span>
            {plan}
          </button>
        ) : (
          <>
            <Observed row={row} />
            <button className="identity" title={path} disabled={disabled} onClick={changeRule}>
              {identity}
            </button>
            <Endpoints row={row} showLocal={!demo} />
            {plan}
          </>
        )}
        {p.hasInterception && !labelOnly && (
          <button
            className={'icon-btn ' + (!exact ? 'add-conn' : '')}
            disabled={disabled}
            title={msg ?? action}
            aria-label={action}
            onClick={changeRule}
          >
            {exact ? <Pencil size={15} /> : <Plus size={18} />}
          </button>
        )}
      </div>
      {group && expanded && (
        <div className="conn-details" role="group" aria-label={app.name} tabIndex={0}>
          <div className="conn-detail conn-header">
            <span>{t('Время')}</span>
            <span>PID</span>
            <span>{t('Удалённый адрес')}</span>
            <span>{t('Локальный адрес')}</span>
          </div>
          {group.rows.map((item) => (
            <div className={'conn-detail' + (item.present ? '' : ' past')} key={item.key}>
              <Observed row={item} />
              <span className="conn-pid">
                {item.pid ? (
                  <>
                    <small>PID </small>
                    {item.pid}
                  </>
                ) : (
                  '—'
                )}
              </span>
              <Endpoints row={item} />
            </div>
          ))}
        </div>
      )}
    </>
  )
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
  edit: Edit
  events: ReactNode
  activity: boolean
  change: (value: boolean) => void
}) {
  const [search, query] = useState('')
  const [filter, setFilter] = useState('all')
  const [protocol, setProtocol] = useState('all')
  const [limit, more] = useState(60)
  const demo = p.mode === 'demo'
  const [grouped, setGrouped] = useState(savedGrouping)
  function chooseView(next: boolean) {
    setGrouped(next)
    more(60)
    try {
      localStorage.setItem(viewKey, next ? 'applications' : 'timeline')
    } catch {
      // The view still works for this visit when preferences are unavailable.
    }
  }
  const needle = search.trim().toLowerCase()
  const matching = history.rows
    .filter((s) => protocol === 'all' || (s.protocol ?? 'tcp') === protocol)
    .map((s) => describe(p, s))
    .filter(({ rule, path, pid, protocol, adapter, proxy, destination, app, local, peer }) => {
      if (!needle) return true
      const terms = [
        path,
        app.title,
        pid || '',
        local,
        peer,
        destination,
        rule?.path,
        proxy ? t('Через прокси') : '',
        proxy && p.online && !p.desktop ? p.port : '',
        adapter,
        protocol,
      ]
      return terms.join(' ').toLowerCase().includes(needle)
    })
  const uncovered = matching.filter((r) => !r.rule && !r.labelOnly)
  const missing = groupConnections(uncovered).length
  const rows =
    filter === 'new'
      ? uncovered
      : matching.filter((r) =>
          filter === 'known' ? r.rule || r.labelOnly : filter !== 'current' || r.present,
        )
  const groups = grouped
    ? groupConnections(rows).sort(
        (a, b) =>
          Number(!a.present) - Number(!b.present) ||
          a.rows[0].app.name.localeCompare(b.rows[0].app.name) ||
          a.key.localeCompare(b.key),
      )
    : null
  const routeTitle = demo ? t('Выход в демо') : p.mac ? t('План') : t('План для EXE')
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
            <button
              className="text-btn uncovered"
              title={t('Приложения без правила для выбранного протокола')}
              aria-pressed={filter === 'new'}
              onClick={() => {
                setFilter(filter === 'new' ? 'all' : 'new')
                more(60)
              }}
            >
              {t('Без правила')} · {missing}
            </button>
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
        <section className="panel connections" data-demo={demo} aria-label={t('Соединения TCP и UDP')}>
          <div className="conn-filters">
            <div className="tabs" role="group" aria-label={t('Вид соединений')}>
              <button aria-pressed={grouped} onClick={() => chooseView(true)}>
                {t('По приложениям')}
              </button>
              <button aria-pressed={!grouped} onClick={() => chooseView(false)}>
                {t('Лента')}
              </button>
            </div>
            <div className="search">
              <Search size={16} />
              <input
                aria-label={t('Поиск соединений')}
                type="search"
                value={search}
                placeholder={t('Имя, PID или адрес')}
                onChange={(e) => {
                  query(e.target.value)
                  more(60)
                }}
              />
            </div>
            <select
              className="protocol-filter"
              aria-label={t('Протокол соединений')}
              value={protocol}
              onChange={(e) => {
                setProtocol(e.target.value)
                more(60)
              }}
            >
              <option value="all">{t('TCP и UDP')}</option>
              <option value="tcp">TCP</option>
              <option value="udp">UDP</option>
            </select>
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
                  {matching.length})
                </option>
                <option value="new">{t('Без правила')}</option>
                <option value="known">{t('С правилом')}</option>
                <option value="current">{t('В последнем снимке')}</option>
              </select>
            </div>
          </div>
          <p className="observation">
            <i className={'dot ' + (history.paused || history.error ? 'quiet' : '')} />
            {history.paused ? t('Сбор на паузе.') + ' ' : ''}
            {demo
              ? t(
                  'Примеры TCP и UDP. Последний столбец показывает путь нового соединения с текущими правилами.',
                )
              : t(
                  'Снимки каждые 2 с на этой вкладке. Открытый UDP-сокет может не передавать данные. План не подтверждает маршрут.',
                )}
          </p>
          {history.error && (
            <p className="warn">{t('Не удалось обновить соединения. Показаны предыдущие данные.')}</p>
          )}
          {history.rows.length === 500 && <p className="observation">{t('Показано до 500 записей.')}</p>}
          {groups ? (
            <div className="conn-row conn-header conn-group">
              <div className="group-summary">
                <span>
                  {t('Приложения')} · {groups.length}
                </span>
                <span>{t('В снимке')}</span>
                <span>{t('Всего')}</span>
                <span>{routeTitle}</span>
              </div>
            </div>
          ) : (
            <div className="conn-row conn-header">
              <span>{t('Время')}</span>
              <span>{t('Приложение')}</span>
              <span>{t('Удалённый адрес')}</span>
              {!demo && <span>{t('Локальный адрес')}</span>}
              <span>{routeTitle}</span>
            </div>
          )}
          {!rows.length && (
            <div className="empty">
              {history.loaded ? t('Нет подходящих соединений') : t('Читаю таблицы TCP и UDP…')}
            </div>
          )}
          {groups
            ? groups
                .slice(0, limit)
                .map((group) => (
                  <ConnectionRow key={group.key} p={p} edit={edit} row={group.rows[0]} group={group} />
                ))
            : rows.slice(0, limit).map((row) => <ConnectionRow key={row.key} p={p} edit={edit} row={row} />)}
          {(groups ?? rows).length > limit && (
            <button className="more text-btn" onClick={() => more(limit + 60)}>
              {t('Показать ещё')}
            </button>
          )}
        </section>
      )}
    </>
  )
}
