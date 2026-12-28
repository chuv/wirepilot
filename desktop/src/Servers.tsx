import { t, language, numbered } from './i18n.ts'
import { useEffect, useRef, useState } from 'react'
import { invoke } from '@tauri-apps/api/core'
import { Activity, Check, ChevronDown, Search, Square } from 'lucide-react'
import { Flag } from './Art'
import { Modal } from './Forms'
import { countryName, dnsMode, type Provider, type ServerNode } from './model'
import { problem, type Pilot } from './usePilot'
import './providerDetails.css'

// Fictional examples for the offline UI only. Actual catalogs come from the
// encrypted record, never from the provider's name or a shared country list.
const cities = () => [
  ['nl', t('Амстердам')],
  ['fi', t('Хельсинки')],
  ['de', t('Франкфурт')],
  ['gb', t('Лондон')],
  ['fr', t('Париж')],
  ['us', t('Нью-Йорк')],
  ['se', t('Стокгольм')],
  ['pl', t('Варшава')],
  ['ch', t('Цюрих')],
  ['tr', t('Стамбул')],
  ['it', t('Милан')],
  ['es', t('Мадрид')],
  ['at', t('Вена')],
  ['ca', t('Торонто')],
  ['jp', t('Токио')],
  ['is', t('Рейкьявик')],
  ['cz', t('Прага')],
  ['be', t('Брюссель')],
  ['au', t('Сидней')],
  ['dk', t('Копенгаген')],
  ['pt', t('Лиссабон')],
  ['no', t('Осло')],
  ['ie', t('Дублин')],
  ['sg', t('Сингапур')],
  ['ee', t('Таллин')],
]
export async function serverList(p: Provider, demo: boolean): Promise<ServerNode[]> {
  if (demo) {
    if (p.servers === 50)
      return cities().flatMap(([country, city], i) =>
        [0, 1].map((n) => ({
          index: i * 2 + n,
          country,
          protocol: 'VLESS + REALITY',
          vision: n === 1,
          label: city + ' 0' + (n + 1),
        })),
      )
    return p.servers
      ? [{ index: 0, country: p.country === 'local' ? undefined : p.country, label: t('Сервер 1') }]
      : []
  }
  return p.sourceId && p.servers ? invoke('profile_nodes', { id: p.sourceId }) : []
}
function region(n: ServerNode) {
  return n.country ? countryName(n.country) : t('Страна не указана')
}

function protocol(n: ServerNode) {
  if (n.protocol === 'VLESS · no TLS') return t('VLESS без TLS')
  return [n.protocol, n.vision && !n.protocol?.toLowerCase().includes('vision') ? 'Vision' : '']
    .filter(Boolean)
    .join(' · ')
}

interface Timing {
  ms: number
  method: 'https'
}
const errors = () =>
  ({
    timeout: [t('Тайм-аут'), t('Сервер не ответил вовремя.')],
    dns: ['DNS', t('Не удалось получить публичный адрес сервера.')],
    busy: [t('Занято'), t('Дождись завершения других проверок.')],
    rejected: [t('Отклонён'), problem('probe_rejected')],
    config: [t('Конфиг'), problem('config_rejected')],
    error: [t('Ошибка'), t('Не удалось проверить соединение с сервером.')],
  }) as const
type Readings = Record<number, Timing | keyof ReturnType<typeof errors>>
// The four lanes span consecutive dialogs. Closing a dialog drops its queue;
// a probe already in the native layer occupies its lane until it finishes.
const lanes = Array.from({ length: 4 }, () => Promise.resolve())
const cache = new Map<string, Readings>()

function usePings(item: Provider, id?: string) {
  const key = id && id + ':' + dnsMode(item)
  const [results, setResults] = useState<Readings>({})
  const [progress, setProgress] = useState<{ done: number; total: number }>()
  const [running, setRunning] = useState<number[]>([])
  const batch = useRef<AbortController | undefined>(undefined)
  useEffect(() => {
    setResults(key ? { ...cache.get(key) } : {})
    setProgress(undefined)
    setRunning([])
    return () => {
      batch.current?.abort()
      batch.current = undefined
    }
  }, [key])
  function cancel() {
    batch.current?.abort()
    batch.current = undefined
    setRunning([])
    setProgress(undefined)
  }
  async function measure(nodes: ServerNode[]) {
    if (!id || !key || !nodes.length || batch.current) return
    const controller = new AbortController()
    batch.current = controller
    const { signal } = controller
    setProgress({ done: 0, total: nodes.length })
    let cursor = 0
    const worker = async () => {
      while (!signal.aborted && cursor < nodes.length) {
        const index = nodes[cursor++].index
        setRunning((v) => [...v, index])
        let value: Readings[number] = 'error'
        try {
          const sample = await invoke<Timing>('ping_node', {
            id,
            index,
            ...(item.secureDns ? { secureDns: true } : {}),
            ...(item.systemDns ? { systemDns: true } : {}),
          })
          if (Number.isSafeInteger(sample.ms) && sample.ms > 0 && sample.method === 'https')
            value = { ms: sample.ms, method: sample.method }
        } catch (e) {
          if (e === 'ping_timeout' || e === 'probe_timeout') value = 'timeout'
          else if (e === 'ping_dns' || e === 'probe_dns') value = 'dns'
          else if (e === 'probe_busy') value = 'busy'
          else if (e === 'probe_rejected') value = 'rejected'
          else if (e === 'config_rejected') value = 'config'
        }
        if (signal.aborted) return
        const updated = cache.get(key) ?? {}
        updated[index] = value
        if (cache.size >= 16 && !cache.has(key)) cache.delete(cache.keys().next().value!)
        cache.set(key, updated)
        setResults({ ...updated })
        setRunning((v) => v.filter((i) => i !== index))
        setProgress((v) => v && { ...v, done: v.done + 1 })
      }
    }
    await Promise.all(lanes.slice(0, nodes.length).map((previous, i) => (lanes[i] = previous.then(worker))))
    if (!signal.aborted) cancel()
  }
  return { results, progress, running, cancel, measure }
}

function timing(sample?: Readings[number]) {
  if (typeof sample === 'string') return errors()[sample][0]
  return sample ? sample.ms + (' ' + t('мс')) : 'HTTPS'
}

export function Servers({ pilot: p, item, close }: { pilot: Pilot; item: Provider; close: () => void }) {
  const [rows, setRows] = useState<ServerNode[]>()
  const [query, search] = useState('')
  const [country, select] = useState('')
  const [error, setError] = useState('')
  const pingId = p.desktop && !item.paused && !p.reviewPending ? item.sourceId : undefined
  const ping = usePings(item, pingId)
  useEffect(() => {
    let stale = false
    serverList(item, p.mode === 'demo')
      .then((list) => {
        if (!stale) setRows(list)
      })
      .catch(() => {
        if (!stale) setError(t('Не удалось прочитать список. Повтори импорт провайдера.'))
      })
    return () => {
      stale = true
    }
  }, [p.mode, item])
  const counts = new Map<string, number>()
  for (const row of rows ?? [])
    counts.set(row.country ?? 'local', (counts.get(row.country ?? 'local') ?? 0) + 1)
  const codes = [...counts.keys()].sort((a, b) => countryName(a).localeCompare(countryName(b), language))
  const filtered = rows?.filter(
    (n) =>
      (!country || (n.country ?? 'local') === country) &&
      (
        region(n) +
        ' ' +
        (n.country ?? '') +
        ' ' +
        n.label +
        ' ' +
        protocol(n) +
        ' ' +
        (n.index + 1) +
        (n.vision ? ' vision' : '')
      )
        .toLowerCase()
        .includes(query.trim().toLowerCase()),
  )
  const active = rows?.find((n) => n.index === item.selected)
  return (
    <Modal
      title={t('Серверы ·') + ' ' + item.title}
      close={() => {
        ping.cancel()
        close()
      }}
    >
      <div className="servers">
        {item.paused && (
          <p className="explain warn">
            {t('Провайдер на паузе. Выбор сервера сохранится. Подключение и проверки отключены.')}
          </p>
        )}
        {!item.paused && p.reviewPending && (
          <p className="explain">
            {t('Проверки станут доступны после подтверждения провайдеров на обзоре.')}
          </p>
        )}
        {active && (
          <div className="current-node">
            <Flag code={active.country ?? 'local'} />
            <div className="names">
              <small>{t('Выбранный сервер')}</small>
              <b>
                {region(active)} · {active.label}
              </b>
            </div>
            <Check size={18} />
          </div>
        )}
        <div className="server-filter">
          <div className="search">
            <Search size={16} />
            <input
              data-focus
              type="search"
              aria-label={t('Поиск серверов')}
              value={query}
              placeholder={t('Страна, город, номер или протокол')}
              onChange={(e) => search(e.target.value)}
            />
          </div>
          <div>
            <select aria-label={t('Страна')} value={country} onChange={(e) => select(e.target.value)}>
              <option value="">{t('Все страны')}</option>
              {codes.map((code) => (
                <option key={code} value={code}>
                  {code === 'local' ? t('Без страны') : countryName(code)} ({counts.get(code)})
                </option>
              ))}
            </select>
            <ChevronDown size={16} />
          </div>
        </div>
        {error && (
          <p className="warn" role="alert">
            {error}
          </p>
        )}
        {rows && (
          <div className="node-tools">
            <small>
              {t('Показано') + ' '}
              {filtered?.length}
              {' ' + t('из') + ' '}
              {rows.length}
              {' ' + t('· стран') + ' '}
              {codes.filter((c) => c !== 'local').length}
            </small>
            {pingId &&
              (ping.progress ? (
                <button type="button" className="text-btn" onClick={ping.cancel}>
                  <Square size={13} />
                  {t('Остановить ·') + ' '}
                  {ping.progress.done}
                  {' ' + t('из') + ' '}
                  {ping.progress.total}
                </button>
              ) : (
                <button
                  type="button"
                  className="text-btn"
                  disabled={!filtered?.length}
                  onClick={() => void ping.measure(filtered ?? [])}
                >
                  <Activity size={15} />
                  {filtered?.length === rows.length ? t('Проверить все') : t('Проверить найденные')}
                </button>
              ))}
          </div>
        )}
        <div
          className={'server-list' + (pingId ? ' measure-nodes' : '')}
          role="group"
          aria-label={t('Серверы провайдера')}
        >
          {filtered?.map((n) => {
            const sample = ping.results[n.index]
            const inFlight = ping.running.includes(n.index)
            const label = typeof sample === 'object' ? sample.method.toUpperCase() : undefined
            const choose = (
              <button
                type="button"
                className="node-row"
                key={n.index}
                disabled={!!p.busy || p.bridge === 'fault' || p.ciscoBusy}
                aria-pressed={n.index === item.selected}
                onClick={() => {
                  try {
                    void p.selectNode(item, n)
                    ping.cancel()
                    close()
                  } catch (e) {
                    setError(problem(e))
                  }
                }}
              >
                <Flag code={n.country ?? 'local'} />
                <span className="names">
                  <b>{region(n)}</b>
                  <small>
                    {n.label}
                    {protocol(n) && ' · ' + protocol(n)}
                  </small>
                </span>
                {n.index === item.selected && <Check size={16} />}
                <small>{numbered(n.index + 1)}</small>
              </button>
            )
            if (!pingId) return choose
            return (
              <div key={n.index} className="measured-node">
                {choose}
                <button
                  type="button"
                  className={'node-ping ' + (typeof sample === 'string' ? 'warn' : '')}
                  aria-label={t('Проверить HTTPS · сервер') + ' ' + (n.index + 1)}
                  disabled={!!ping.progress}
                  title={
                    typeof sample === 'string'
                      ? errors()[sample][1] + (' ' + t('Нажми для повтора.'))
                      : label
                        ? t('Измерено через') + ' ' + label + t('. Нажми для повтора.')
                        : t('Проверить доступность сервера')
                  }
                  onClick={() => void ping.measure([n])}
                >
                  {inFlight ? t('Проверка…') : timing(sample)}
                  {!inFlight && label && <small>{label}</small>}
                </button>
              </div>
            )
          })}
          {!error && !filtered?.length && (
            <div className="empty">{!rows ? t('Читаю список серверов…') : t('Нет подходящих серверов')}</div>
          )}
        </div>
        {pingId && (
          <small>
            {t(
              'Проверка отправит HTTPS-запрос через каждый выбранный сервер. Маршрут приложений не изменится.',
            )}
          </small>
        )}
        <small>
          {p.mode === 'demo'
            ? t('Список и подключения в демо вымышленные.')
            : p.activeSource(item.id)
              ? t(
                  'WirePilot проверит новый сервер перед переключением. Если проверка не пройдёт, останется прежний сервер.',
                )
              : p.desktop
                ? t('WirePilot запомнит этот сервер для следующего подключения к провайдеру.')
                : t('Выбор сохранится для этого провайдера. Подключение на этом компьютере отключено.')}
        </small>
      </div>
    </Modal>
  )
}
