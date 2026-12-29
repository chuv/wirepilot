import { t, numbered, quote } from './i18n.ts'
import { useState } from 'react'
import { problem, type Pilot } from './usePilot'
import {
  BASE_PORT,
  countryName,
  ordered,
  promote,
  proxyProtocols,
  validPublicPort,
  type Provider,
} from './model'
import {
  ArrowDown,
  ArrowUp,
  ChevronDown,
  ChevronRight,
  Clock,
  Plus,
  X,
  Power,
  Pause,
  Play,
  Pencil,
  Plug,
  ShieldCheck,
  Activity,
  ListOrdered,
} from 'lucide-react'
import { hasNode } from './routing'
import { CopyButton, Modal, Question, Switch } from './Forms'
import { Flag, NetworkMap } from './Art'
import { SmartProxyHint } from './SmartProxyHint'

interface Controls {
  p: Pilot
  catalog: () => void
  add: () => void
  nodes: (item: Provider) => void
}

export function location(item: Provider) {
  if (item.country !== 'local') return countryName(item.country)
  if (item.servers) return t('Сервер') + ' ' + (item.selected + 1)
  if (item.kind === 'subscription') return t('Только ссылка')
  return t('Без страны')
}

export function ProviderPause({ p, item }: { p: Pilot; item: Provider }) {
  const [confirm, setConfirm] = useState<'switch' | 'stop'>()
  if (!p.desktop) return null
  const active = !item.paused && p.activeSource(item.id)
  const target = p.queue.find((x) => x.id !== item.id)
  const end = p.bridge === 'fault' || !target
  const Icon = item.paused ? Play : Pause
  const label = item.paused ? t('Возобновить') : t('Пауза')
  return (
    <>
      <button
        type="button"
        className={'provider-pause' + (item.paused ? ' paused' : '')}
        aria-label={label + ' · ' + item.title}
        aria-pressed={!!item.paused}
        title={
          item.paused
            ? t('Вернуть провайдера в автоматический выбор')
            : t('Исключить провайдера из подключения и проверок до возобновления')
        }
        disabled={!!p.busy || p.ciscoBusy}
        onClick={() => (active ? setConfirm(end ? 'stop' : 'switch') : void p.setPaused(item))}
      >
        <Icon size={14} />
        <span>{label}</span>
      </button>
      {confirm && (
        <Question
          title={t('Приостановить') + ' ' + quote(item.title) + '?'}
          body={
            end
              ? p.hasInterception
                ? t(
                    'WirePilot завершит сессию и сохранит паузу. Локальный прокси и перехват остановятся. Приложения смогут выходить напрямую. Состояние рабочего VPN не изменится.',
                  )
                : t(
                    'WirePilot остановит локальный прокси и сохранит паузу. Текущие соединения через прокси закроются.',
                  )
              : t('WirePilot переключится на «') +
                target.title +
                t(
                  '». Текущие соединения могут прерваться. До возобновления серверы этого провайдера не будут использоваться или проверяться, в том числе при запуске.',
                )
          }
          danger={end}
          ok={end ? t('Завершить и приостановить') : t('Переключить и приостановить')}
          close={() => setConfirm(undefined)}
          confirm={async () => {
            if (!active || p.busy || (confirm === 'stop') !== end) throw Error('settings_changed')
            await p.setPaused(item, end)
          }}
        />
      )}
    </>
  )
}

function FixedPort({ p, close }: { p: Pilot; close: () => void }) {
  const [value, setValue] = useState(String(p.port || ''))
  const [error, setError] = useState('')
  const port = /^\d{1,5}$/.test(value) ? Number(value) : 0
  async function save() {
    if (!validPublicPort(port)) return setError(problem('invalid_port'))
    try {
      await p.setPort(port)
      close()
    } catch (e) {
      setError(problem(e))
    }
  }
  return (
    <Modal title={t('Порт локального прокси')} close={() => !p.busy && close()}>
      <form
        className="fixed-port"
        onSubmit={(e) => {
          e.preventDefault()
          if (!p.busy) void save()
        }}
      >
        <label className="field">
          {t('Порт HTTP и SOCKS5')}
          <input
            data-focus
            inputMode="numeric"
            autoComplete="off"
            maxLength={5}
            value={value}
            disabled={!!p.busy}
            onChange={(e) => {
              setValue(e.target.value)
              setError('')
            }}
            onFocus={(e) => e.currentTarget.select()}
          />
        </label>
        <p className="explain">
          {t(
            'Адрес 127.0.0.1 останется прежним. Обнови порт в приложениях, где прокси указан вручную. Если при запуске порт будет занят, WirePilot не выберет другой автоматически.',
          )}
        </p>
        {error && (
          <p role="alert" className="warn">
            {error}
          </p>
        )}
        <footer>
          <button type="button" className="secondary" disabled={!!p.busy} onClick={close}>
            {t('Отмена')}
          </button>
          <button type="submit" className="primary" disabled={!value || !!p.busy}>
            {t('Сохранить')}
          </button>
        </footer>
      </form>
    </Modal>
  )
}

interface HeroProps {
  p: Pilot
}
function DesktopHero({ p }: HeroProps) {
  const [edit, setEdit] = useState(false)
  const { live, online, busy, current, port, delay, bridge, published, env } = p
  const backup = live && live.id !== p.config.route[0]
  const first = p.queue[0]
  const failed = !!live && (delay === null || p.suspended)
  const locked = !!busy || p.ciscoBusy || bridge === 'fault'
  const retryHint =
    failed && !locked && !p.pausedLive && !p.reviewPending ? t('WirePilot повторит проверку через 30 с.') : ''
  const addr = '127.0.0.1:' + port
  const proxyState = !p.proxyEnabled
    ? t('Выключен')
    : p.allPaused
      ? t('Провайдеры на паузе')
      : published
        ? t('Порт открыт')
        : p.proxyProblem
          ? t('Не запущен')
          : busy
            ? t('Подключение…')
            : !current || p.needsSource
              ? t('Ожидает провайдера')
              : t('Порт закрыт')
  const interceptState =
    bridge === 'fault'
      ? p.mac
        ? t('Проверь ProxyBridge')
        : t('Проверь защиту')
      : bridge === 'active'
        ? p.mac
          ? 'ProxyBridge · ' + proxyProtocols(p.config.rules) + '/IPv4'
          : t('Активен')
        : !p.config.rules.some((r) => r.enabled && r.target === 'proxy')
          ? t('Нет активных правил')
          : !p.interceptionEnabled
            ? t('Ждёт разрешения')
            : !p.canIntercept
              ? t('Нужны права администратора')
              : p.conflict
                ? t('Конфликт перехватчиков')
                : !current || p.needsSource
                  ? t('Ожидает провайдера')
                  : busy
                    ? t('Подключение…')
                    : t('Не запущен')
  function status() {
    if (bridge === 'fault') return t('Маршрут не подтверждён')
    if (busy === 'route') return t('Переключаю маршрут…')
    if (busy === 'probe' && (p.suspended || p.confirming)) return t('Проверяю подключение…')
    if (p.suspended) return t('Передача приостановлена')
    if (busy === 'startup' || (busy && !online && !failed)) return t('Проверяю подключение…')
    if (live && delay === undefined) return t('Маршрут не подтверждён')
    if (failed) return t('Маршрут недоступен')
    if (p.confirming) return t('Повторная проверка через 15 с')
    if (online) return backup ? t('Работает резерв') : t('Подключено')
    return t('Нет подключения')
  }
  const reason = !env.core
    ? ''
    : p.allPaused
      ? t('Все провайдеры в очереди на паузе. Возобнови один из них для подключения.')
      : p.needsSource
        ? t('У провайдера нет серверов. Выбери другого или обнови подписку.')
        : !current
          ? t('Добавь провайдера для подключения.')
          : p.suspended
            ? [
                p.routeProblem,
                published && bridge === 'active'
                  ? t('Порт прокси открыт, перехват активен.')
                  : published
                    ? t('Порт прокси открыт.')
                    : bridge === 'active'
                      ? t('Перехват активен.')
                      : '',
                retryHint,
              ]
                .filter(Boolean)
                .join(' ')
            : failed
              ? [p.routeProblem, retryHint].filter(Boolean).join(' ')
              : ''
  return (
    <>
      <section className={'hero live-hero' + (!online ? ' idle' : '')} aria-label={t('Подключение')}>
        <NetworkMap active={online} />
        <div className="hero-content">
          <div className="link-details">
            <div className={'hero-top' + (p.confirming ? ' warn' : '')}>
              {p.confirming ? <Clock size={14} aria-hidden="true" /> : <i className="dot glow" />}
              {status()}
            </div>
            <div className={'address' + (!port ? ' pending' : '') + (!published ? ' inactive' : '')}>
              <span>{port ? addr : busy ? t('Проверяю порт…') : t('Укажи порт')}</span>
              {!!port && <CopyButton text={addr} p={p} />}
              <button
                type="button"
                className="icon-btn copy"
                disabled={locked}
                aria-label={t('Изменить порт')}
                title={t('Изменить порт')}
                onClick={() => setEdit(true)}
              >
                <Pencil size={15} />
              </button>
            </div>
            <div className="hero-bottom">
              {current && (
                <div className="hero-target" title={current.title}>
                  <Flag code={current.country} />
                  <span>{current.title}</span>
                </div>
              )}
              {live && (
                <>
                  <i className="divider" />
                  <button
                    className="text-btn check-https"
                    disabled={locked || p.pausedLive}
                    title={t(
                      'Время до начала ответа по HTTPS через провайдера. При ручной проверке WirePilot может сразу перейти на резерв.',
                    )}
                    aria-label={t('Проверить маршрут')}
                    onClick={() => void p.probe()}
                  >
                    <Activity size={15} />
                    {busy === 'probe'
                      ? t('Проверяю HTTPS…')
                      : p.suspended || p.confirming
                        ? t('Повторить HTTPS')
                        : delay
                          ? 'HTTPS · ' + delay + (' ' + t('мс'))
                          : t('Проверить HTTPS')}
                  </button>
                </>
              )}
              {!p.reviewPending &&
                !live &&
                current &&
                p.willConnect &&
                env.core &&
                !p.needsSource &&
                !locked && (
                  <button className="text-btn" onClick={() => void p.retryConnection()}>
                    {t('Подключить')}
                  </button>
                )}
              {live && first && first.id !== live.id && (
                <button
                  className="text-btn"
                  disabled={locked}
                  onClick={() => void p.changeRoute(p.config.route, true)}
                >
                  {first.id === p.config.route[0] ? t('Вернуть основной') : t('К первому доступному')}
                </button>
              )}
            </div>
            {reason && (
              <small className={'port-tip' + (failed || p.needsSource ? ' warn' : '')}>{reason}</small>
            )}
            {live && p.dnsFallback && (
              <small className="port-tip route-method">
                {t('Сбой системного DNS · повтор через Cloudflare по HTTPS')}
              </small>
            )}
            <SmartProxyHint p={p} />
          </div>
          <div className="link-status">
            <div>
              <Plug size={18} className={published ? 'on' : ''} />
              <div>
                <b>{t('Локальный прокси')}</b>
                <small className={p.proxyProblem ? 'warn' : ''}>
                  {published ? t('HTTP и SOCKS5') : proxyState}
                </small>
              </div>
            </div>
            {p.hasInterception && (
              <div>
                <ShieldCheck size={18} className={bridge === 'active' ? 'on' : ''} />
                <div>
                  <b>{t('Перехват приложений')}</b>
                  <small
                    className={
                      p.interceptionEnabled &&
                      bridge !== 'active' &&
                      (p.conflict || !p.canIntercept || p.bridgeProblem)
                        ? 'warn'
                        : ''
                    }
                  >
                    {interceptState}
                  </small>
                </div>
              </div>
            )}
          </div>
        </div>
      </section>
      {!p.proxyEnabled && (
        <div className="notice">
          <span>
            {t(
              'В прошлой версии ты отключил локальный порт. Для HTTP и SOCKS5 разреши открывать его при подключении.',
            )}
          </span>
          <button className="secondary" disabled={locked} onClick={() => void p.openPort()}>
            {t('Разрешить')}
          </button>
        </div>
      )}
      {p.proxyProblem && (
        <div className="notice warning proxy-error">
          <span>{p.proxyProblem}</span>
          <button className="secondary" disabled={locked} onClick={() => void p.openPort()}>
            {t('Повторить')}
          </button>
        </div>
      )}
      {edit && <FixedPort p={p} close={() => setEdit(false)} />}
    </>
  )
}

export function Hero({ p }: HeroProps) {
  if (p.desktop) return <DesktopHero p={p} />
  const { live, online, port, current, mode, delay, busy } = p
  const addr = '127.0.0.1:' + port
  const backup = live && live.id !== p.config.route[0]
  const failed = !!live && delay === null
  function status() {
    if (p.bridge === 'fault') return t('Маршрут не подтверждён')
    if (failed) return t('Маршрут недоступен')
    if (online) return backup ? t('Работает резерв') : t('Локальный прокси активен')
    return mode === 'monitor' && !p.desktop
      ? t('Локальный прокси · только план')
      : t('Локальный прокси выключен')
  }
  return (
    <section className={'hero' + (!online ? ' idle' : '')} aria-label={t('Локальный прокси')}>
      <NetworkMap active={online} />
      <div className="hero-content">
        <div className="hero-top">
          <i className="dot glow" />
          {status()}
        </div>
        <div className={'address' + (!port ? ' pending' : '')}>
          <span>{port ? addr : p.candidate === null ? t('Проверяю порт…') : t('Порт не определён')}</span>
          {!!port && <CopyButton text={addr} p={p} />}
        </div>
        <div className="hero-bottom">
          <span className="tag">HTTP</span>
          <span className="tag">SOCKS5</span>
          {current && (
            <>
              <i className="divider" />
              <div className="hero-target" title={current.title}>
                <Flag code={current.country} />
                <span>{current.title}</span>
              </div>
            </>
          )}
        </div>
        {port > BASE_PORT && (
          <small className="port-tip">
            {t('Порт') + ' '}
            {BASE_PORT}
            {' ' + t('занят. Выбран следующий свободный.')}
          </small>
        )}
        <SmartProxyHint p={p} />
        {p.canRun && (
          <div className="power-controls">
            <button
              type="button"
              className={live ? 'secondary' : 'primary'}
              disabled={(!live && !current) || p.editingLocked || !!busy || p.ciscoBusy}
              onClick={() => void p.toggleProxy()}
              title={p.editingLocked ? t('Сначала останови перехват') : t('Локальный прокси')}
            >
              <Power size={16} /> {busy === 'proxy' ? t('Подожди…') : live ? t('Выключить') : t('Включить')}
            </button>
            {mode === 'demo' && online && (
              <button className="text-btn" onClick={p.demoFailure}>
                {t('Имитировать сбой')}
              </button>
            )}
            {(backup || failed) && (
              <button
                type="button"
                disabled={!!busy || p.bridge === 'fault'}
                className="text-btn"
                onClick={() => void p.changeRoute(p.config.route, true)}
              >
                {t('Вернуть основной')}
              </button>
            )}
          </div>
        )}
      </div>
    </section>
  )
}

export function Priority({ p, catalog, add, nodes }: Controls) {
  const { providers, route } = p.config
  const queue = ordered(p.config)
  const more = providers.filter((i) => !route.includes(i.id) && !i.paused && (!p.desktop || hasNode(i)))
  const locked = !!p.busy || p.bridge === 'fault' || p.ciscoBusy
  const move = (from: number, to: number) => {
    const next = route.slice()
    next.splice(to, 0, ...next.splice(from, 1))
    void p.changeRoute(next)
  }
  return (
    <section className="panel priority">
      <div className="panel-title">
        <h2>{t('Порядок подключения')}</h2>
        <button className="text-btn" aria-label={t('Все провайдеры')} onClick={catalog}>
          {t('Провайдеры') + ' '}
          <ChevronRight size={15} />
        </button>
      </div>
      {!queue.length && (
        <div className="empty">
          <ListOrdered size={26} />
          <p>
            {p.hasInterception
              ? t('Один провайдер для прокси и всех выбранных приложений.')
              : t('Добавь ссылку или выбери файл конфигурации.')}
          </p>
          {providers.length > 0 ? (
            <button className="text-btn" onClick={catalog}>
              {t('Выбрать основного')}
            </button>
          ) : (
            <button className="primary" onClick={add}>
              <Plus size={16} />
              {t('Добавить провайдера')}
            </button>
          )}
        </div>
      )}
      {queue.map((item, index) => {
        const label = index ? t('Резерв') + ' ' + index : t('Основной')
        const inUse = p.online && p.live?.id === item.id
        return (
          <div
            key={item.id}
            className={'priority-row' + (inUse ? ' in-use' : '') + (item.paused ? ' is-paused' : '')}
          >
            <Flag code={item.country} />
            <div className="priority-name names">
              <small>
                {label}
                {item.paused && ' ' + t('· Пауза')}
                {inUse && <i className="dot" />}
              </small>
              {!index ? (
                <div className="choice">
                  <b>{item.title}</b>
                  <ChevronDown size={16} />
                  <select
                    aria-label={t('Основной провайдер')}
                    value={item.id}
                    disabled={locked}
                    onChange={(e) => void p.changeRoute(promote(route, Number(e.target.value)))}
                  >
                    {providers.map((row) => (
                      <option
                        key={row.id}
                        value={row.id}
                        disabled={p.desktop && (!hasNode(row) || row.paused)}
                      >
                        {row.title}
                        {row.paused && ' ' + t('· Пауза')}
                        {p.desktop && !hasNode(row) ? ' ' + t('· нет серверов') : ''}
                      </option>
                    ))}
                  </select>
                </div>
              ) : (
                <b title={item.title}>{item.title}</b>
              )}
            </div>
            {item.servers ? (
              <button
                className="node-selector"
                disabled={locked}
                aria-label={t('Сервер ·') + ' ' + item.title}
                onClick={() => nodes(item)}
              >
                <span>{location(item)}</span>
                {item.servers > 1 && <small>{numbered(item.selected + 1)}</small>}
                <ChevronDown size={15} />
              </button>
            ) : (
              <small className="missing-node">{location(item)}</small>
            )}
            <ProviderPause p={p} item={item} />
            {!!index && (
              <div className="prioritize">
                {queue.length > 2 && (
                  <>
                    <button
                      disabled={locked || index === 1}
                      aria-label={t('Резерв выше ·') + ' ' + item.title}
                      onClick={() => move(index, index - 1)}
                      className="icon-btn"
                    >
                      <ArrowUp size={15} />
                    </button>
                    <button
                      disabled={locked || index === queue.length - 1}
                      aria-label={t('Резерв ниже ·') + ' ' + item.title}
                      onClick={() => move(index, index + 1)}
                      className="icon-btn"
                    >
                      <ArrowDown size={15} />
                    </button>
                  </>
                )}
                <button
                  disabled={locked}
                  aria-label={t('Убрать из резерва ·') + ' ' + item.title}
                  title={t('Убрать из резерва')}
                  onClick={() => void p.changeRoute(route.filter((id) => id !== item.id))}
                  className="icon-btn"
                >
                  <X size={15} />
                </button>
              </div>
            )}
          </div>
        )
      })}
      {(p.desktop || p.mode === 'demo') && (
        <div className="option">
          <span>
            {t('Возврат к приоритетному провайдеру')}
            <small>{t('После шести успешных проверок подряд')}</small>
          </span>
          <Switch
            label={t('Возврат к приоритетному провайдеру')}
            value={p.autoReturn}
            disabled={!!p.busy || p.ciscoBusy}
            toggle={() => p.setAutoReturn(!p.autoReturn)}
          />
        </div>
      )}
      {!!queue.length && (
        <div className="queue-foot">
          <small>
            {p.allPaused
              ? t('Все провайдеры на паузе')
              : p.queue.length > 1
                ? t('При сбое — по порядку сверху вниз.')
                : t('Без резервного провайдера')}
          </small>
          {!!more.length && (
            <div className="choice text-btn">
              <Plus size={14} />
              {t('Добавить резерв')}
              <select
                aria-label={t('Добавить резерв')}
                disabled={locked}
                value=""
                onChange={(e) => void p.changeRoute([...route, Number(e.target.value)])}
              >
                <option value="" disabled>
                  {t('Выбери провайдера')}
                </option>
                {more.map((row) => (
                  <option key={row.id} value={row.id}>
                    {row.title}
                  </option>
                ))}
              </select>
            </div>
          )}
          {!more.length && (
            <button className="text-btn" disabled={locked || p.editingLocked} onClick={add}>
              <Plus size={14} />
              {t('Добавить провайдера')}
            </button>
          )}
        </div>
      )}
    </section>
  )
}
