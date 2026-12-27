import { ArrowRight, ShieldAlert, ShieldCheck, ShieldOff } from 'lucide-react'
import { Modal } from './Forms'
import type { Pilot } from './usePilot'
import type { Rule } from './model'
import './interception.css'

const proxied = (r: Rule) => r.enabled && r.target === 'proxy'

function hint(p: Pilot) {
  if (p.mac && p.bridge === 'fault')
    return 'Перехват через ProxyBridge не подтверждён. Возможен прямой выход. Останови перехват.'
  if (p.routeFault) return 'Останови перехват, проверь рабочий VPN и включи перехват заново.'
  if (p.bridge === 'fault')
    return p.canRecover
      ? 'Состояние защиты неизвестно. Восстановление повторит запуск на текущем сервере без перехода на резерв.'
      : 'Состояние защиты неизвестно. Проверь диагностику или заверши сессию.'
  if (p.bridgeProblem) return p.bridgeProblem
  if (p.reviewPending) return 'Сначала подтверди порядок подключения на обзоре.'
  if (p.suspended && p.interceptionEnabled)
    return p.bridge === 'active'
      ? 'Правила действуют. Передача приостановлена до ручной проверки HTTPS или смены сервера на обзоре.'
      : 'Для запуска перехвата проверь маршрут или смени сервер на обзоре.'
  if (p.mac && p.bridge === 'active')
    return 'ProxyBridge · TCP по IPv4. При сбое возможен прямой выход. Для изменения правил останови перехват.'
  if (p.bridge === 'active')
    return 'Правила обновляются сразу для новых соединений. Чтобы сменить путь для уже открытых соединений, перезапусти приложение.'
  if (p.mac && !p.config.rules.some(proxied))
    return 'Добавь приложение для перехвата TCP по IPv4 через ProxyBridge.'
  if (!p.interceptionEnabled)
    return 'Приложения используют маршруты системы. Включи перехват для применения правил.'
  if (!p.canIntercept)
    return 'Для перехвата запусти WirePilot от имени администратора. Локальный прокси доступен без повышения прав.'
  if (p.env.conflict)
    return 'При запуске обнаружен ProxyBridge или другой перехватчик. Проверь подключения и закрой его перед повторной попыткой.'
  if (!p.config.rules.some(proxied)) return 'Добавь приложение и включи для него правило «Через прокси».'
  if (p.allPaused) return 'Все провайдеры в очереди на паузе.'
  if (p.needsSource || !p.current) return 'Выбери провайдера с доступным сервером.'
  if (!p.online) return 'Правила начнут действовать после успешной проверки HTTPS.'
  return 'Нажми «Применить правила», чтобы повторить запуск.'
}

export function Interception({ p, confirm, stop }: { p: Pilot; confirm: () => void; stop: () => void }) {
  const active = p.bridge === 'active'
  const fault = p.bridge === 'fault'
  const Icon = fault ? ShieldAlert : active ? ShieldCheck : ShieldOff
  const label =
    p.busy === 'apply' || p.busy === 'rules'
      ? 'Обновляю правила…'
      : fault
        ? 'Перехват не подтверждён'
        : active
          ? 'Перехват активен'
          : p.interceptionEnabled
            ? 'Перехват ожидает запуска'
            : 'Перехват выключен'
  const warning =
    fault ||
    p.bridgeProblem ||
    (p.interceptionEnabled && (p.suspended || (!active && (!p.canIntercept || p.env.conflict))))
  return (
    <div className={'intercept' + (active ? ' active' : '')}>
      <Icon size={20} className={warning ? 'warn' : active ? 'on' : ''} />
      <div>
        <b>{label}</b>
        <small className={warning ? 'warn' : ''}>{hint(p)}</small>
      </div>
      {(active || p.canApply) && (
        <button
          className={active ? 'secondary' : 'primary'}
          disabled={!!p.busy || p.ciscoBusy}
          onClick={active ? stop : confirm}
        >
          {active ? 'Остановить перехват' : p.interceptionEnabled ? 'Применить правила' : 'Включить перехват'}
        </button>
      )}
    </div>
  )
}

export function ConfirmInterception({ p, close }: { p: Pilot; close: () => void }) {
  const enabled = p.config.rules.filter((r) => r.enabled)
  function start() {
    if (!p.canApply) return
    void p.apply()
    close()
  }
  return (
    <Modal title="Включить перехват?" close={close}>
      <p className="explain">
        {p.mac
          ? 'WirePilot запустит ProxyBridge 4.3.0 без окна и передаст правила на время сессии. Для новых TCP-соединений по IPv4 будет'
          : 'WirePilot запустит WinDivert и применит правила по порядку. Для новых соединений по IPv4 будет'}{' '}
        использован <b>{p.current?.title}</b> или резервный провайдер. Остальные программы продолжат работу
        через {p.mac ? 'macOS' : 'Windows'}.
      </p>
      <div className="confirm-rules">
        {enabled.map((rule) => (
          <div key={rule.id}>
            <div className="names">
              <b title={rule.path}>{rule.path}</b>
              <small>
                {p.mac
                  ? 'Путь к приложению'
                  : rule.match === 'contains'
                    ? 'Подстрока'
                    : rule.match === 'name'
                      ? 'Имя EXE'
                      : 'Путь к EXE'}{' '}
                · {rule.protocol === 'tcp' ? 'TCP' : 'TCP и UDP'}
              </small>
            </div>
            <ArrowRight size={14} />
            <span>{rule.target === 'direct' ? 'Напрямую' : 'Прокси'}</span>
          </div>
        ))}
      </div>
      {p.mac ? (
        <p className="explain warn">
          Если macOS запросит подтверждение, разреши сетевое расширение ProxyBridge в системных настройках.
          ProxyBridge выключит собственный DNS-прокси и при сбое запуска может пересоздать свою сетевую
          конфигурацию. UDP, IPv6 и локальные адреса остаются вне перехвата. При сбое возможен прямой выход.
        </p>
      ) : (
        <p className="explain">
          Для ретранслятора WirePilot временно добавит правила брандмауэра на TCP 34010 и UDP 34011. DNS,
          локальные адреса и IPv6 остаются вне перехвата.
        </p>
      )}
      <p className="explain">
        {p.mac
          ? 'При включённом автоподключении перехват запустится вместе с WirePilot.'
          : 'Перехват будет включаться при запуске WirePilot.'}{' '}
        После остановки перехвата программы снова смогут подключаться напрямую.
      </p>
      {enabled.some((r) => r.match === 'contains') && (
        <p className="explain warn">
          Для подстрок учитываются только запущенные сейчас приложения. Если состав изменится, примени правила
          заново.
        </p>
      )}
      {p.env.conflict && (
        <p className="explain warn">
          Перед включением закрой другой перехватчик, только если это не прервёт нужные соединения.
        </p>
      )}
      <footer>
        <button className="secondary" onClick={close}>
          Отмена
        </button>
        <button className="primary" disabled={!p.canApply} onClick={start}>
          Применить правила
        </button>
      </footer>
    </Modal>
  )
}
