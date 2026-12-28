import { memo, useEffect, useMemo, useState } from 'react'
import { invoke } from '@tauri-apps/api/core'
import { ArrowDown, ArrowUp, ChevronDown, ChevronRight, Server, Trash2 } from 'lucide-react'
import { AppIcon } from './Art'
import { bytes } from './ConfigEditor'
import { Question } from './Forms'
import { language, t } from './i18n'
import { application, type Provider } from './model'
import type { Pilot } from './usePilot'
import './traffic.css'

const periods = {
  live: 'Сейчас',
  '5m': '5 мин',
  '1h': '1 ч',
  '24h': '24 ч',
  '7d': '7 дней',
  '30d': '30 дней',
  '365d': '365 дней',
} as const
type Period = keyof typeof periods
type Dimension = 'app' | 'provider'
type Amount = { up: number; down: number }
type Row = Amount & { app: string; provider: string }
type Snapshot = { rows: Row[]; since: number; saved: boolean; partial?: boolean }
type Group = Amount & { id: string; rows: Row[] }

const total = (a: Amount) => a.down + a.up
const largestFirst = (a: Amount, b: Amount) => total(b) - total(a)

function breakdown(rows: Row[], by: Dimension) {
  const groups = new Map<string, Group>()
  const sum = { down: 0, up: 0 }
  for (const row of rows) {
    if (!total(row)) continue
    const id = row[by]
    let group = groups.get(id)
    if (!group) {
      group = { id, down: 0, up: 0, rows: [] }
      groups.set(id, group)
    }
    group.rows.push(row)
    group.down += row.down
    group.up += row.up
    sum.down += row.down
    sum.up += row.up
  }
  for (const group of groups.values()) group.rows.sort(largestFirst)
  return { sum, groups: [...groups.values()].sort(largestFirst) }
}

function sample(period: Period): Snapshot {
  const scale = { live: 1, '5m': 85, '1h': 570, '24h': 3400, '7d': 17100, '30d': 54000, '365d': 481000 }
  const row = (app: string, down: number, up: number, provider = '1') => ({
    app,
    provider,
    down: down * 1024 * scale[period],
    up: up * 1024 * scale[period],
  })
  return {
    saved: true,
    since: Date.now() - 365 * 86400000,
    rows: [
      row('firefox.exe', 3150, 94),
      row('Discord.exe', 602, 760),
      row('Telegram.exe', 244, 30),
      ...(period === 'live' ? [] : [row('firefox.exe', 878, 31, '2'), row('Discord.exe', 122, 92, '2')]),
    ],
  }
}

function useTraffic(period: Period, visible: boolean, demo: boolean) {
  const [result, setResult] = useState<{ period: Period; snapshot?: Snapshot }>()
  const [cleared, clear] = useState(false)
  const preview = useMemo(() => (demo && !cleared ? sample(period) : undefined), [demo, cleared, period])
  useEffect(() => {
    if (demo || !visible) return
    let stale = false
    let timer: number
    const read = async () => {
      if (document.hidden) return
      try {
        const next = await invoke<Snapshot>('traffic_snapshot', { period })
        if (!stale) setResult({ period, snapshot: next })
      } catch {
        if (!stale) setResult({ period })
      }
      // Schedule only after the previous snapshot, and never while hidden.
      if (!stale) timer = window.setTimeout(read, period === 'live' ? 2000 : period === '5m' ? 10000 : 60000)
    }
    void read()
    return () => {
      stale = true
      clearTimeout(timer)
    }
  }, [period, visible, demo])
  const reset = async () => {
    if (demo) clear(true)
    else {
      await invoke('clear_traffic')
      setResult(undefined)
    }
  }
  return {
    snapshot: demo
      ? (preview ?? { rows: [], saved: true, since: 0 })
      : result?.period === period
        ? result.snapshot
        : undefined,
    error: result?.period === period && !result.snapshot,
    reset,
  }
}

// A live update changes the counters without changing most app icons.
const Identity = memo(function Identity({
  app,
  provider,
  id,
}: {
  app: boolean
  provider?: Provider
  id: string
}) {
  if (!app) {
    const title = provider?.title ?? t('Удалённый провайдер') + ' · ' + id.slice(0, 6)
    return (
      <>
        <Server size={18} />
        <b title={title}>{title}</b>
      </>
    )
  }
  const info = application(/\.app$/i.test(id) ? '/' + id : id)
  return (
    <>
      <AppIcon kind={info.key} />
      <b title={id || t('Приложение неизвестно')}>
        {id.startsWith('∗') ? id : info.title || t('Приложение неизвестно')}
      </b>
    </>
  )
})

function TrafficTable({
  snapshot,
  period,
  providers,
}: {
  snapshot?: Snapshot
  period: Period
  providers: Map<string, Provider>
}) {
  const [by, setBy] = useState<Dimension>('app')
  const [expanded, expand] = useState<string>()
  const [limit, more] = useState(40)
  const [detailLimit, moreDetails] = useState(40)
  const live = period === 'live'
  const { groups, sum } = useMemo(() => breakdown(snapshot?.rows ?? [], by), [snapshot, by])
  const value = (n: number) => bytes(n) + (live ? t('/с') : '')
  const amounts = (amount: Amount) => {
    const percent = (total(amount) / total(sum)) * 100
    return (
      <>
        <span className="traffic-share">
          <span className="traffic-bar">
            <i style={{ width: percent + '%' }} />
          </span>
          {percent < 1 ? '<1' : Math.round(percent)}%
        </span>
        <span>{value(amount.down)}</span>
        <span>{value(amount.up)}</span>
        <strong>{value(total(amount))}</strong>
      </>
    )
  }
  const apps = by === 'app'
  return (
    <>
      <section className="panel traffic-summary" aria-label={t('Через прокси WirePilot')}>
        <div>
          <small>{t('Через прокси WirePilot')}</small>
          <strong>{snapshot ? value(total(sum)) : '—'}</strong>
        </div>
        <div>
          <small>
            <ArrowDown size={16} />
            {t('Приём')}
          </small>
          <strong>{snapshot ? value(sum.down) : '—'}</strong>
        </div>
        <div>
          <small>
            <ArrowUp size={16} />
            {t('Отдача')}
          </small>
          <strong>{snapshot ? value(sum.up) : '—'}</strong>
        </div>
      </section>
      <section className="panel traffic-list">
        <div className="traffic-tools">
          <div className="tabs" role="group" aria-label={t('Группировка трафика')}>
            {(['app', 'provider'] as const).map((dimension) => (
              <button
                key={dimension}
                aria-pressed={by === dimension}
                onClick={() => {
                  setBy(dimension)
                  expand(undefined)
                  more(40)
                }}
              >
                {dimension === 'app' ? t('По приложениям') : t('По провайдерам')}
              </button>
            ))}
          </div>
          <small>
            {live && t('Средняя скорость за 10 с')}
            {(period === '5m' || period === '1h') && t('Включая текущую минуту')}
            {period === '24h' && t('Включая текущий час')}
            {period.endsWith('d') && t('Включая текущий день по UTC')}
          </small>
        </div>
        <div className="traffic-row traffic-header">
          <span>{apps ? t('Приложение') : t('Провайдер')}</span>
          <span>{t('Доля')}</span>
          <span>{t('Приём')}</span>
          <span>{t('Отдача')}</span>
          <span>{t('Всего')}</span>
        </div>
        {!groups.length && (
          <div className="empty">
            {snapshot ? t('Нет трафика через прокси за этот период.') : t('Загрузка…')}
          </div>
        )}
        {groups.slice(0, limit).map((group) => {
          const open = expanded === group.id
          const Chevron = open ? ChevronDown : ChevronRight
          return (
            <div key={group.id} className="traffic-group">
              <button
                className="traffic-row"
                aria-expanded={open}
                onClick={() => {
                  expand(open ? undefined : group.id)
                  moreDetails(40)
                }}
              >
                <span>
                  <Chevron size={15} />
                  <Identity app={apps} id={group.id} provider={providers.get(group.id)} />
                </span>
                {amounts(group)}
              </button>
              {open &&
                group.rows.slice(0, detailLimit).map((row) => {
                  const id = apps ? row.provider : row.app
                  return (
                    <div className="traffic-row traffic-detail" key={id}>
                      <span>
                        <Identity app={!apps} id={id} provider={providers.get(id)} />
                      </span>
                      {amounts(row)}
                    </div>
                  )
                })}
              {open && group.rows.length > detailLimit && (
                <button className="more text-btn" onClick={() => moreDetails(detailLimit + 40)}>
                  {t('Показать ещё')}
                </button>
              )}
            </div>
          )
        })}
        {groups.length > limit && (
          <button className="more text-btn" onClick={() => more(limit + 40)}>
            {t('Показать ещё')}
          </button>
        )}
      </section>
    </>
  )
}

export function Traffic({ p }: { p: Pilot }) {
  const [period, select] = useState<Period>('live')
  const [confirming, confirm] = useState(false)
  const demo = p.mode === 'demo'
  const { snapshot, error, reset } = useTraffic(period, p.visible && !confirming, demo)
  const providers = new Map(
    p.config.providers.map((item) => [
      demo ? String(item.id) : (item.trafficId ?? item.sourceId ?? ''),
      item,
    ]),
  )
  return (
    <>
      <div className="traffic-tools">
        <div className="tabs traffic-period" role="group" aria-label={t('Период статистики')}>
          {(Object.keys(periods) as Period[]).map((key) => (
            <button key={key} aria-pressed={period === key} onClick={() => select(key)}>
              {t(periods[key])}
            </button>
          ))}
        </div>
        <button
          className="icon-btn"
          title={t('Очистить статистику трафика')}
          aria-label={t('Очистить статистику трафика')}
          onClick={() => confirm(true)}
        >
          <Trash2 size={16} />
        </button>
      </div>
      {error ? (
        <p className="warn" role="alert">
          {t('Не удалось прочитать статистику трафика.')}
        </p>
      ) : (
        <>
          {snapshot && !snapshot.saved && (
            <p className="warn" role="alert">
              {t('История на диске недоступна. После выхода данные могут пропасть.')}
            </p>
          )}
          {snapshot?.partial && <p className="warn">{t('Часть истории трафика недоступна.')}</p>}
          <TrafficTable snapshot={snapshot} period={period} providers={providers} />
        </>
      )}
      <small>
        {demo && t('Демо-данные') + ' · '}
        {!!snapshot?.since &&
          t('Статистика с') + ' ' + new Date(snapshot.since).toLocaleDateString(language) + '. '}
        {t('История хранится на этом устройстве до года. Прямые подключения и рабочий VPN сюда не входят.')}{' '}
        {t('Учитываются перехваченные TCP и UDP, на явном порту прокси — только TCP.')}{' '}
        {t('Программы с одинаковым именем объединены.')}{' '}
        {snapshot?.rows.some((row) => row.app.startsWith('∗')) &&
          t('Метки ∗…∗ объединяют приложения по подстроке из правила.')}
      </small>
      {confirming && (
        <Question
          title={t('Очистить статистику трафика?')}
          body={t(
            'Данные всех приложений и провайдеров за все периоды будут удалены с этого устройства. Подсчёт продолжится.',
          )}
          ok={t('Очистить')}
          danger
          close={() => confirm(false)}
          confirm={reset}
        />
      )}
    </>
  )
}
