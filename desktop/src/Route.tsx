import { useState } from 'react'
import { problem, type Pilot } from './usePilot'
import { BASE_PORT, countryName, ordered, promote, validPublicPort, type Provider } from './model'
import {
  ArrowDown,
  ArrowUp,
  ChevronDown,
  ChevronRight,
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

interface Controls {
  p: Pilot
  catalog: () => void
  add: () => void
  nodes: (item: Provider) => void
}

export function location(item: Provider) {
  if (item.country !== 'local') return countryName(item.country)
  if (item.servers) return 'Сервер ' + (item.selected + 1)
  if (item.kind === 'subscription') return 'Только ссылка'
  return 'Без страны'
}

export function ProviderPause({ p, item }: { p: Pilot; item: Provider }) {
  const [confirm, setConfirm] = useState<'switch' | 'stop'>()
  if (!p.desktop) return null
  const active = !item.paused && p.activeSource(item.id)
  const target = p.queue.find((x) => x.id !== item.id)
  const end = p.bridge === 'fault' || !target
  const Icon = item.paused ? Play : Pause
  const label = item.paused ? 'Возобновить' : 'Пауза'
  return (
    <>
      <button
        type="button"
        className={'provider-pause' + (item.paused ? ' paused' : '')}
        aria-label={label + ' · ' + item.title}
        aria-pressed={!!item.paused}
        title={
          item.paused
            ? 'Вернуть провайдера в автоматический выбор'
            : 'Исключить провайдера из подключения и проверок до возобновления'
        }
        disabled={!!p.busy || p.ciscoBusy}
        onClick={() => (active ? setConfirm(end ? 'stop' : 'switch') : void p.setPaused(item))}
      >
        <Icon size={14} />
        <span>{label}</span>
      </button>
      {confirm && (
        <Question
          title={'Приостановить «' + item.title + '»?'}
          body={
            end
              ? p.hasInterception
                ? 'WirePilot завершит сессию и сохранит паузу. Локальный прокси и перехват остановятся. Приложения смогут выходить напрямую. Состояние рабочего VPN не изменится.'
                : 'WirePilot остановит локальный прокси и сохранит паузу. Текущие соединения через прокси закроются.'
              : 'WirePilot переключится на «' +
                target.title +
                '». Текущие соединения могут прерваться. До возобновления серверы этого провайдера не будут использоваться или проверяться, в том числе при запуске.'
          }
          danger={end}
          ok={end ? 'Завершить и приостановить' : 'Переключить и приостановить'}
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
    <Modal title="Порт локального прокси" close={() => !p.busy && close()}>
      <form
        className="fixed-port"
        onSubmit={(e) => {
          e.preventDefault()
          if (!p.busy) void save()
        }}
      >
        <label className="field">
          Порт HTTP и SOCKS5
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
          Адрес 127.0.0.1 останется прежним. Обнови порт в приложениях, где прокси указан вручную. Если при
          запуске порт будет занят, WirePilot не выберет другой автоматически.
        </p>
        {error && (
          <p role="alert" className="warn">
            {error}
          </p>
        )}
        <footer>
          <button type="button" className="secondary" disabled={!!p.busy} onClick={close}>
            Отмена
          </button>
          <button type="submit" className="primary" disabled={!value || !!p.busy}>
            Сохранить
          </button>
        </footer>
      </form>
    </Modal>
  )
}

interface HeroProps {
  p: Pilot
  stop: () => void
  confirm: () => void
}
function DesktopHero({ p, stop, confirm }: HeroProps) {
  const [edit, setEdit] = useState(false)
  const { live, online, busy, current, port, delay, bridge, published, env } = p
  const backup = live && live.id !== p.config.route[0]
  const first = p.queue[0]
  const failed = !!live && (delay === null || p.suspended)
  const locked = !!busy || p.ciscoBusy || bridge === 'fault'
  const addr = '127.0.0.1:' + port
  const proxyState = !p.proxyEnabled
    ? 'Выключен'
    : p.allPaused
      ? 'Провайдеры на паузе'
      : published
        ? 'Порт открыт'
        : p.proxyProblem
          ? 'Не запущен'
          : busy
            ? 'Подключение…'
            : !current || p.needsSource
              ? 'Ожидает провайдера'
              : 'Порт закрыт'
  const interceptState =
    bridge === 'fault'
      ? p.mac
        ? 'Проверь ProxyBridge'
        : 'Проверь защиту'
      : bridge === 'active'
        ? p.mac
          ? 'ProxyBridge · TCP/IPv4'
          : 'Активен'
        : !p.interceptionEnabled
          ? 'Выключен'
          : !p.canIntercept
            ? 'Нужны права администратора'
            : env.conflict
              ? 'Конфликт перехватчиков'
              : !p.config.rules.some((r) => r.enabled && r.target === 'proxy')
                ? 'Ожидает правила'
                : !current || p.needsSource
                  ? 'Ожидает провайдера'
                  : busy
                    ? 'Подключение…'
                    : 'Не запущен'
  function status() {
    if (bridge === 'fault') return 'Маршрут не подтверждён'
    if (busy === 'route') return 'Переключаю маршрут…'
    if (busy === 'probe' && p.suspended) return 'Проверяю подключение…'
    if (p.suspended) return 'Передача приостановлена'
    if (busy === 'startup' || (busy && !online && !failed)) return 'Проверяю подключение…'
    if (live && delay === undefined) return 'Маршрут не подтверждён'
    if (failed) return 'Маршрут недоступен'
    if (online) return backup ? 'Работает резерв' : 'Подключено'
    return 'Нет подключения'
  }
  const reason = !env.core
    ? ''
    : p.allPaused
      ? 'Все провайдеры в очереди на паузе. Возобнови один из них для подключения.'
      : p.needsSource
        ? 'У провайдера нет серверов. Выбери другого или обнови подписку.'
        : !current
          ? 'Добавь провайдера для подключения.'
          : p.suspended
            ? [
                p.routeProblem,
                published && bridge === 'active'
                  ? 'Порт прокси открыт, перехват активен.'
                  : published
                    ? 'Порт прокси открыт.'
                    : bridge === 'active'
                      ? 'Перехват активен.'
                      : '',
                'Проверь HTTPS вручную или смени сервер.',
              ]
                .filter(Boolean)
                .join(' ')
            : failed
              ? (p.routeProblem ? p.routeProblem + ' ' : '') +
                'Автопроверки приостановлены. Проверь маршрут вручную или смени сервер.'
              : ''
  return (
    <>
      <section className={'hero live-hero' + (!online ? ' idle' : '')} aria-label="Подключение">
        <NetworkMap active={online} />
        <div className="hero-content">
          <div className="link-details">
            <div className="hero-top">
              <i className="dot glow" />
              {status()}
            </div>
            <div className={'address' + (!port ? ' pending' : '') + (!published ? ' inactive' : '')}>
              <span>{port ? addr : busy ? 'Проверяю порт…' : 'Укажи порт'}</span>
              {!!port && <CopyButton text={addr} p={p} />}
              <button
                type="button"
                className="icon-btn copy"
                disabled={locked}
                aria-label="Изменить порт"
                title="Изменить порт"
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
                    title="Время до начала ответа по HTTPS через провайдера. Проверяется раз в две минуты."
                    aria-label="Проверить маршрут"
                    onClick={() => void p.probe()}
                  >
                    <Activity size={15} />
                    {busy === 'probe'
                      ? 'Проверяю HTTPS…'
                      : p.suspended
                        ? 'Повторить HTTPS'
                        : delay
                          ? 'HTTPS · ' + delay + ' мс'
                          : 'Проверить HTTPS'}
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
                    Подключить
                  </button>
                )}
              {live && first && first.id !== live.id && (
                <button
                  className="text-btn"
                  disabled={locked}
                  onClick={() => void p.changeRoute(p.config.route, true)}
                >
                  {first.id === p.config.route[0] ? 'Вернуть основной' : 'К первому доступному'}
                </button>
              )}
            </div>
            {reason && (
              <small className={'port-tip' + (failed || p.needsSource ? ' warn' : '')}>{reason}</small>
            )}
            {live && p.dnsFallback && (
              <small className="port-tip route-method">
                Сбой системного DNS · повтор через Cloudflare по HTTPS
              </small>
            )}
          </div>
          <div className="link-switches">
            <div>
              <Plug size={18} className={published ? 'on' : ''} />
              <div>
                <b>Локальный прокси</b>
                <small className={p.proxyProblem ? 'warn' : ''}>
                  {published ? 'HTTP и SOCKS5' : proxyState}
                </small>
              </div>
              <Switch
                label="Локальный прокси"
                value={p.proxyEnabled}
                disabled={locked}
                toggle={() => void p.toggleProxy()}
              />
            </div>
            {p.hasInterception && (
              <div>
                <ShieldCheck size={18} className={bridge === 'active' ? 'on' : ''} />
                <div>
                  <b>Перехват приложений</b>
                  <small
                    className={
                      p.interceptionEnabled &&
                      bridge !== 'active' &&
                      (env.conflict || !p.canIntercept || p.bridgeProblem)
                        ? 'warn'
                        : ''
                    }
                  >
                    {interceptState}
                  </small>
                </div>
                <Switch
                  label="Перехват приложений"
                  value={p.interceptionEnabled}
                  disabled={locked || (p.mac && !p.interceptionEnabled && !p.canApply)}
                  toggle={() =>
                    bridge === 'active'
                      ? stop()
                      : p.mac && !p.interceptionEnabled
                        ? confirm()
                        : void p.setInterception(!p.interceptionEnabled)
                  }
                />
              </div>
            )}
          </div>
        </div>
      </section>
      {p.proxyProblem && (
        <div className="notice warning proxy-error">
          <span>{p.proxyProblem}</span>
          <button className="secondary" disabled={locked} onClick={() => void p.setProxy(p.proxyEnabled)}>
            Повторить
          </button>
        </div>
      )}
      {edit && <FixedPort p={p} close={() => setEdit(false)} />}
    </>
  )
}

export function Hero({ p, stop, confirm }: HeroProps) {
  if (p.desktop) return <DesktopHero p={p} stop={stop} confirm={confirm} />
  const { live, online, port, current, mode, delay, busy } = p
  const addr = '127.0.0.1:' + port
  const backup = live && live.id !== p.config.route[0]
  const failed = !!live && delay === null
  function status() {
    if (p.bridge === 'fault') return 'Маршрут не подтверждён'
    if (failed) return 'Маршрут недоступен'
    if (online) return backup ? 'Работает резерв' : 'Локальный прокси активен'
    return mode === 'monitor' && !p.desktop ? 'Локальный прокси · только план' : 'Локальный прокси выключен'
  }
  return (
    <section className={'hero' + (!online ? ' idle' : '')} aria-label="Локальный прокси">
      <NetworkMap active={online} />
      <div className="hero-content">
        <div className="hero-top">
          <i className="dot glow" />
          {status()}
        </div>
        <div className={'address' + (!port ? ' pending' : '')}>
          <span>{port ? addr : p.candidate === null ? 'Проверяю порт…' : 'Порт не определён'}</span>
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
          <small className="port-tip">Порт {BASE_PORT} занят. Выбран следующий свободный.</small>
        )}
        {p.canRun && (
          <div className="power-controls">
            <button
              type="button"
              className={live ? 'secondary' : 'primary'}
              disabled={(!live && !current) || p.editingLocked || !!busy || p.ciscoBusy}
              onClick={() => void p.toggleProxy()}
              title={p.editingLocked ? 'Сначала останови перехват' : 'Локальный прокси'}
            >
              <Power size={16} /> {busy === 'proxy' ? 'Подожди…' : live ? 'Выключить' : 'Включить'}
            </button>
            {mode === 'demo' && online && (
              <button className="text-btn" onClick={p.demoFailure}>
                Имитировать сбой
              </button>
            )}
            {(backup || failed) && (
              <button
                type="button"
                disabled={!!busy || p.bridge === 'fault'}
                className="text-btn"
                onClick={() => void p.changeRoute(p.config.route, true)}
              >
                Вернуть основной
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
        <h2>Порядок подключения</h2>
        <button className="text-btn" aria-label="Все провайдеры" onClick={catalog}>
          Провайдеры <ChevronRight size={15} />
        </button>
      </div>
      {!queue.length && (
        <div className="empty">
          <ListOrdered size={26} />
          <p>
            {p.hasInterception
              ? 'Один провайдер для прокси и всех выбранных приложений.'
              : 'Добавь ссылку или выбери файл конфигурации.'}
          </p>
          {providers.length > 0 ? (
            <button className="text-btn" onClick={catalog}>
              Выбрать основного
            </button>
          ) : (
            <button className="primary" onClick={add}>
              <Plus size={16} />
              Добавить провайдера
            </button>
          )}
        </div>
      )}
      {queue.map((item, index) => {
        const label = index ? 'Резерв ' + index : 'Основной'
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
                {item.paused && ' · Пауза'}
                {inUse && <i className="dot" />}
              </small>
              {!index ? (
                <div className="choice">
                  <b>{item.title}</b>
                  <ChevronDown size={16} />
                  <select
                    aria-label="Основной провайдер"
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
                        {row.paused && ' · Пауза'}
                        {p.desktop && !hasNode(row) ? ' · нет серверов' : ''}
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
                aria-label={'Сервер · ' + item.title}
                onClick={() => nodes(item)}
              >
                <span>{location(item)}</span>
                {item.servers > 1 && <small>№ {item.selected + 1}</small>}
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
                      aria-label={'Резерв выше · ' + item.title}
                      onClick={() => move(index, index - 1)}
                      className="icon-btn"
                    >
                      <ArrowUp size={15} />
                    </button>
                    <button
                      disabled={locked || index === queue.length - 1}
                      aria-label={'Резерв ниже · ' + item.title}
                      onClick={() => move(index, index + 1)}
                      className="icon-btn"
                    >
                      <ArrowDown size={15} />
                    </button>
                  </>
                )}
                <button
                  disabled={locked}
                  aria-label={'Убрать из резерва · ' + item.title}
                  title="Убрать из резерва"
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
      {!!queue.length && (
        <div className="queue-foot">
          <small>
            {p.allPaused
              ? 'Все провайдеры на паузе'
              : p.queue.length > 1
                ? 'При сбое — по порядку сверху вниз.'
                : 'Без резервного провайдера'}
          </small>
          {!!more.length && (
            <div className="choice text-btn">
              <Plus size={14} />
              Добавить резерв
              <select
                aria-label="Добавить резерв"
                disabled={locked}
                value=""
                onChange={(e) => void p.changeRoute([...route, Number(e.target.value)])}
              >
                <option value="" disabled>
                  Выбери провайдера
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
              Добавить провайдера
            </button>
          )}
        </div>
      )}
    </section>
  )
}
