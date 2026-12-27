import { t } from './i18n.ts'
import { ArrowRight, ShieldAlert, ShieldCheck, ShieldOff } from 'lucide-react'
import { Modal } from './Forms'
import type { Pilot } from './usePilot'
import { macUdpHint, proxyProtocols, ruleProtocols, type Rule } from './model'
import './interception.css'

const proxied = (r: Rule) => r.enabled && r.target === 'proxy'

function hint(p: Pilot) {
  if (p.mac && p.bridge === 'fault')
    return t('Перехват через ProxyBridge не подтверждён. Возможен прямой выход. Останови перехват.')
  if (p.routeFault) return t('Останови перехват, проверь рабочий VPN и примени правила заново.')
  if (p.bridge === 'fault')
    return p.canRecover
      ? t(
          'Состояние защиты неизвестно. Восстановление повторит запуск на текущем сервере без перехода на резерв.',
        )
      : t('Состояние защиты неизвестно. Проверь диагностику или заверши сессию.')
  if (p.bridgeProblem) return p.bridgeProblem
  if (p.reviewPending) return t('Сначала подтверди порядок подключения на обзоре.')
  if (p.suspended && p.interceptionEnabled)
    return p.bridge === 'active'
      ? t('Правила действуют. Передача приостановлена до ручной проверки HTTPS или смены сервера на обзоре.')
      : t('Для запуска перехвата проверь маршрут или смени сервер на обзоре.')
  if (p.mac && p.bridge === 'active')
    return (
      'ProxyBridge · ' +
      proxyProtocols(p.config.rules) +
      (' ' + t('по IPv4. При сбое возможен прямой выход. При изменении правил ProxyBridge перезапустится.'))
    )
  if (p.bridge === 'active')
    return t(
      'Правила обновляются сразу для новых соединений. Чтобы сменить путь для уже открытых соединений, перезапусти приложение.',
    )
  if (p.mac && !p.config.rules.some(proxied))
    return t('Добавь приложение для перехвата TCP и UDP по IPv4 через ProxyBridge.')
  if (!p.config.rules.some(proxied))
    return t('Включи правило «Через прокси», и WirePilot применит его автоматически.')
  if (!p.interceptionEnabled)
    return t('Проверь и разреши применение правил. Пока приложения используют маршруты системы.')
  if (!p.canIntercept)
    return t(
      'Для перехвата запусти WirePilot от имени администратора. Локальный прокси доступен без повышения прав.',
    )
  if (p.conflict)
    return t(
      'При запуске обнаружен ProxyBridge или другой перехватчик. Проверь подключения и закрой его перед повторной попыткой.',
    )
  if (p.allPaused) return t('Все провайдеры в очереди на паузе.')
  if (p.needsSource || !p.current) return t('Выбери провайдера с доступным сервером.')
  if (p.heldForVpn) return t('Жду рабочий VPN. Можно применить правила без него.')
  if (!p.online) return t('Правила начнут действовать после успешной проверки HTTPS.')
  return t('Правила ещё не применены.')
}

export function Interception({ p, confirm }: { p: Pilot; confirm: () => void }) {
  const active = p.bridge === 'active'
  const fault = p.bridge === 'fault'
  const Icon = fault ? ShieldAlert : active ? ShieldCheck : ShieldOff
  const label =
    p.busy === 'apply' || p.busy === 'rules'
      ? t('Обновляю правила…')
      : fault
        ? t('Перехват не подтверждён')
        : active
          ? t('Перехват активен')
          : !p.config.rules.some(proxied)
            ? t('Перехват не требуется')
            : p.interceptionEnabled
              ? t('Перехват ожидает запуска')
              : t('Перехват выключен')
  const warning =
    fault ||
    p.bridgeProblem ||
    (p.config.rules.some(proxied) &&
      p.interceptionEnabled &&
      (p.suspended || (!active && (!p.canIntercept || p.conflict))))
  return (
    <div className={'intercept' + (active ? ' active' : '')}>
      <Icon size={20} className={warning ? 'warn' : active ? 'on' : ''} />
      <div>
        <b>{label}</b>
        <small className={warning ? 'warn' : ''}>{hint(p)}</small>
      </div>
      {p.canApply && (!p.interceptionEnabled || !!p.bridgeProblem || p.conflict || p.heldForVpn) && (
        <button className="primary" onClick={confirm}>
          {p.interceptionEnabled ? t('Применить правила') : t('Разрешить правила')}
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
    <Modal title={t('Применить правила?')} close={close}>
      <p className="explain">
        {p.mac
          ? t(
              'WirePilot запустит ProxyBridge 4.3.0 без окна и передаст правила на время сессии. Для новых соединений по IPv4 будет',
            )
          : t(
              'WirePilot запустит WinDivert и применит правила по порядку. Для новых соединений по IPv4 будет',
            )}{' '}
        {t('использован') + ' '}
        <b>{p.current?.title}</b>
        {' ' + t('или резервный провайдер. Остальные программы продолжат работу через') + ' '}
        {p.mac ? 'macOS' : 'Windows'}.
      </p>
      <div className="confirm-rules">
        {enabled.map((rule) => (
          <div key={rule.id}>
            <div className="names">
              <b title={rule.path}>{rule.path}</b>
              <small>
                {p.mac
                  ? t('Путь к приложению')
                  : rule.match === 'contains'
                    ? t('Подстрока')
                    : rule.match === 'name'
                      ? t('Имя EXE')
                      : t('Путь к EXE')}{' '}
                · {ruleProtocols[rule.protocol ?? 'both']}
              </small>
            </div>
            <ArrowRight size={14} />
            <span>{rule.target === 'direct' ? t('Напрямую') : t('Прокси')}</span>
          </div>
        ))}
      </div>
      {p.mac ? (
        <p className="explain warn">
          {t(
            'Если macOS запросит подтверждение, разреши сетевое расширение ProxyBridge в системных настройках. ProxyBridge выключит собственный DNS-прокси и при сбое запуска может пересоздать свою сетевую конфигурацию. При сбое возможен прямой выход.',
          )}
          {enabled.some((r) => r.target === 'proxy' && r.protocol !== 'tcp') && ' ' + macUdpHint()}
        </p>
      ) : (
        <p className="explain">
          {t(
            'Для ретранслятора WirePilot временно добавит правила брандмауэра на TCP 34010 и UDP 34011. DNS, локальные адреса и IPv6 остаются вне перехвата.',
          )}
        </p>
      )}
      <p className="explain">
        {t(
          'Перехват запускается после проверки сервера и останавливается, когда выключено последнее правило «Через прокси». После остановки перехвата программы снова смогут подключаться напрямую.',
        )}
      </p>
      {enabled.some((r) => r.match === 'contains') && (
        <p className="explain warn">
          {t(
            'Для подстрок учитываются только запущенные сейчас приложения. Если состав изменится, примени правила заново.',
          )}
        </p>
      )}
      {p.conflict && (
        <p className="explain warn">
          {t('Перед включением закрой другой перехватчик, только если это не прервёт нужные соединения.')}
        </p>
      )}
      <footer>
        <button className="secondary" onClick={close}>
          {t('Отмена')}
        </button>
        <button className="primary" disabled={!p.canApply} onClick={start}>
          {t('Применить правила')}
        </button>
      </footer>
    </Modal>
  )
}
