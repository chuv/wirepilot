import { type Message, t, language } from './i18n.ts'
import { useEffect, useState } from 'react'
import { invoke } from '@tauri-apps/api/core'
import { Copy, Trash2 } from 'lucide-react'
import { problem, vpnInterceptionWarning } from './usePilot'
import './diagnostics.css'

type EventRow = {
  at: number
  status: string
  elapsed: number
  event: string
  provider: number | null
  node: number | null
  count: number | null
  port: number | null
  detail: number | null
}

const operations: Record<string, Message> = {
  engine: 'Ошибка соединения ядра',
  candidate_engine: 'Проверка нового сервера',
  candidate_confirmed: 'Новый сервер прошёл проверку',
  dns_fallback: 'Имя VPN-сервера запрошено у Cloudflare после ошибки системного DNS',
  engine_ready: 'Сервер подключён',
  // Existing local logs can contain these two event names from 0.6.2.
  engine_standard: 'Сервер подключён через sing-box',
  engine_hiddify: 'Сервер подключён через Hiddify',
  udp: 'UDP через перехват',
  held: 'Передача приостановлена, процесс ядра остановлен',
  launch: 'Запуск WirePilot',
  exit: 'Выход из WirePilot',
  start: 'Запуск ядра',
  stop: 'Остановка ядра',
  probe: 'Проверка HTTPS',
  observe: 'Фоновая проверка HTTPS',
  replace: 'Смена сервера',
  publish: 'Открытие прокси',
  unpublish: 'Закрытие прокси',
  apply: 'Запуск перехвата',
  release: 'Остановка перехвата',
  sync_rules: 'Изменение правил',
  recover: 'Восстановление перехвата',
  rebind: 'Подключение перехвата к новому серверу',
  move: 'Порядок правил',
  toggle: 'Переключение правила',
  status: 'Состояние ядра',
  bridge_status: 'Состояние перехвата',
  quit: 'Завершение сессии',
  cisco_connect: 'Подключение Cisco',
  cisco_disconnect: 'Отключение Cisco',
  oc_preflight: 'Проверка перед запуском OpenConnect',
  oc_connect: 'Подключение OpenConnect',
  oc_disconnect: 'Отключение OpenConnect',
  edit_config: 'Изменение конфигурации',
  refresh: 'Обновление подписки',
  import_source: 'Импорт провайдера',
}
const logReasons: Record<string, Message> = {
  // Old Windows logs can still contain the former substring resolution failure.
  no_matches: 'При применении правила по подстроке не нашлось запущенных программ.',
  udp_owner: 'Не подтверждён владелец порта UDP',
  udp_open: 'Не удалось открыть UDP для текущего подключения',
  udp_drop: 'Пакет не отправлен при смене подключения или занятом сокете',
  dns: 'Не удалось разрешить имя',
  dns_nxdomain: 'DNS вернул NXDOMAIN, имя не найдено',
  dns_timeout: 'Истекло время ожидания ответа DNS',
  dns_no_address: 'В ответе DNS нет подходящего IP-адреса',
  reality_verification: 'Не пройдена проверка подлинности REALITY',
  tls: 'Ошибка TLS',
  timeout: 'Тайм-аут соединения',
  reset: 'Соединение сброшено',
  refused: 'В подключении отказано',
  unreachable: 'Адрес недоступен',
  eof: 'Соединение закрылось раньше времени',
  auth: 'Ошибка авторизации',
  other: 'Ошибка соединения',
}
function reason(row: EventRow) {
  if (row.status === 'ok') return t('Операция выполнена')
  if (row.event === 'oc_preflight' && row.status === 'proxybridge_running') return t(vpnInterceptionWarning)
  // Older Windows builds used oc_trust for any TLS handshake exception.
  if (row.status === 'oc_trust' && row.detail == null)
    return t('Проверка TLS на VPN-шлюзе не пройдена. Точная причина в журнале не указана.')
  if (Object.hasOwn(logReasons, row.status)) return t(logReasons[row.status])
  return problem(row.status)
}
const causes: Record<number, string> = {
  6: 'DNS',
  get 7() {
    return t('Отказ подключения')
  },
  16: 'HTTP/2',
  get 18() {
    return t('Неполный ответ')
  },
  get 28() {
    return t('Тайм-аут')
  },
  get 35() {
    return t('Ошибка TLS')
  },
  get 52() {
    return t('Пустой ответ')
  },
  get 55() {
    return t('Отправка')
  },
  get 56() {
    return t('Получение')
  },
  get 60() {
    return t('Сертификат TLS')
  },
  get 92() {
    return t('Обрыв HTTP/2')
  },
  97: 'SOCKS5',
}
function describe(row: EventRow) {
  if (row.event === 'udp')
    return (
      t('UDP через перехват · к движку') +
      ' ' +
      (row.count ?? 0) +
      (' ' + t('· обратно') + ' ') +
      (row.detail ?? 0) +
      (row.status === 'ok' ? '' : ' · ' + reason(row))
    )
  const values = [Object.hasOwn(operations, row.event) ? t(operations[row.event]) : row.event]
  const engine = row.event === 'engine' || row.event === 'candidate_engine'
  const openConnect = row.event.startsWith('oc_')
  if (
    row.status !== 'ok' &&
    (engine ||
      openConnect ||
      row.status.startsWith('oc_') ||
      row.event === 'apply' ||
      row.event === 'sync_rules' ||
      row.event === 'rebind' ||
      row.event === 'recover' ||
      row.event === 'held' ||
      row.status === 'engine_probe_failed')
  )
    values.push(reason(row))
  if (row.provider != null) values.push(t('провайдер №') + row.provider)
  if (row.node != null) values.push(t('сервер №') + row.node)
  if (row.port != null) values.push(t('порт') + ' ' + row.port)
  if (row.count != null)
    values.push((engine ? t('ошибок с начала подключения') + ' ' : t('правил') + ' ') + row.count)
  if (row.detail != null) {
    if (openConnect) {
      // Socket errors are decimal. HRESULT and Schannel failures have the high bit set.
      const code = row.detail >= 0x80000000 ? '0x' + row.detail.toString(16).toUpperCase() : row.detail
      values.push(t('Код Windows') + ' ' + code)
    } else {
      values.push(
        row.detail >= 100 ? 'HTTP ' + row.detail : (causes[row.detail] ?? 'curl') + ' (' + row.detail + ')',
      )
    }
  }
  values.push(row.elapsed + (' ' + t('мс')))
  return values.join(' · ')
}
export function Diagnostics({ visible }: { visible: boolean }) {
  const [entries, setEntries] = useState<EventRow[]>([])
  const [error, setError] = useState(false)
  const [onlyErrors, errorsOnly] = useState(false)
  const [message, setMessage] = useState('')
  const [confirm, setConfirm] = useState(false)
  useEffect(() => {
    if (!visible) return
    let alive = true
    async function load() {
      try {
        const rows = await invoke<EventRow[]>('diagnostic_log')
        if (alive && Array.isArray(rows)) {
          setEntries(rows)
          setError(false)
        }
      } catch {
        if (alive) setError(true)
      }
    }
    void load()
    const t = setInterval(() => {
      if (!document.hidden) void load()
    }, 2500)
    return () => {
      alive = false
      clearInterval(t)
    }
  }, [visible])
  const shown = onlyErrors ? entries.filter((e) => e.status !== 'ok') : entries
  const copy = async () => {
    try {
      const text = shown
        .map((e) => [new Date(e.at).toISOString(), e.event, e.status, describe(e)].join('  '))
        .join('\n')
      await navigator.clipboard.writeText(text)
      setMessage(t('Скопировано строк ·') + ' ' + shown.length)
    } catch {
      setMessage(t('Нет доступа к буферу. Выдели строки вручную.'))
    }
  }
  const clear = async () => {
    if (!confirm) {
      setConfirm(true)
      return
    }
    try {
      await invoke('clear_diagnostic_log')
      setEntries([])
      setMessage(t('История очищена'))
    } catch {
      setMessage(t('Не удалось очистить журнал'))
    } finally {
      setConfirm(false)
    }
  }
  return (
    <div className="network-history">
      <div className="diagnostic-actions">
        <strong>{t('Диагностика сети')}</strong>
        <label>
          <input type="checkbox" checked={onlyErrors} onChange={() => errorsOnly(!onlyErrors)} />
          {' ' + t('Только ошибки')}
        </label>
        <button className="text-btn" disabled={!shown.length} onClick={copy}>
          <Copy size={14} />
          {t('Копировать')}
        </button>
        <button className="text-btn" disabled={!entries.length} onClick={clear}>
          <Trash2 size={14} />
          {confirm ? t('Удалить историю?') : t('Очистить историю')}
        </button>
        {confirm && (
          <button className="text-btn" onClick={() => setConfirm(false)}>
            {t('Отмена')}
          </button>
        )}
      </div>
      <small role="status">
        {error
          ? t('Нет доступа к локальному журналу.')
          : message || t('Последние 500 событий сохраняются на компьютере. Время включает всю операцию.')}
      </small>
      <div className="diagnostic-lines">
        {shown.map((e, i) => (
          <div key={i} className={e.status === 'ok' ? '' : 'diagnostic-error'}>
            <time>
              {new Date(e.at).toLocaleString(language, {
                month: '2-digit',
                day: '2-digit',
                hour: '2-digit',
                minute: '2-digit',
                second: '2-digit',
              })}
            </time>
            <span>{describe(e)}</span>
            <code title={reason(e)}>{e.status}</code>
          </div>
        ))}
        {!shown.length && <small>{onlyErrors ? t('Ошибок нет') : t('Записей пока нет')}</small>}
      </div>
    </div>
  )
}
