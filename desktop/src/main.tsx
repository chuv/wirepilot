import { useState, type ReactNode } from 'react'
import { createRoot } from 'react-dom/client'
import { version } from '../package.json'
import { invoke, isTauri } from '@tauri-apps/api/core'
import {
  Activity,
  ArrowDown,
  ArrowUp,
  ArrowUpRight,
  BadgeCheck,
  Blocks,
  BookOpenText,
  Check,
  ChevronDown,
  ChevronRight,
  ChevronsUpDown,
  CircleAlert,
  CircleCheck,
  CircleHelp,
  Ellipsis,
  FlaskConical,
  Globe2,
  LayoutGrid,
  ListFilter,
  LockKeyhole,
  Monitor,
  Network,
  Plus,
  FileUp,
  Route,
  Search,
  Server,
  Settings2,
  ShieldCheck,
  ShieldHalf,
  Trash2,
  X,
  Zap,
} from 'lucide-react'
import type { LucideIcon } from 'lucide-react'
import { application, titles, kindLabels, promote, AUTO_DNS_HINT, serverCount } from './model'
import type { Environment, Mode, Page, Provider, Rule, VpnClient } from './model'
import { usePilot, problem, type Pilot } from './usePilot'
import { AppIcon, CiscoMark, Flag, Wordmark } from './Art'
import { Modal, ProviderForm, Question, Switch, Target } from './Forms'
import { ConfirmInterception, Interception } from './Interception'
import { hasNode } from './routing'
import { ProviderImport } from './ProviderImport'
import { Hero, Priority, ProviderPause, location } from './Route'
import { Servers } from './Servers'
import { ConfigEditor, SubscriptionInfo } from './ConfigEditor'
import { Startup } from './Startup'
import { Updates, UpdateNotice, useUpdates } from './Updates'
import { Diagnostics } from './Diagnostics'
import { RuleForm } from './RuleForm'
import { RuleImport } from './RuleImport'
import { VpnProfile } from './VpnProfile'
import { Journal, useHistory } from './Connections'
import type { Seen } from './history'
import './styles.css'
import './dialogs.css'
import './workspace.css'
import './providers.css'

type Dialog =
  | { kind: 'provider'; item?: Provider }
  | { kind: 'rule'; item?: Rule; seed?: string }
  | { kind: 'servers'; item: Provider }
  | { kind: 'config'; item: Provider }
  | { kind: 'importRules' }
  | { kind: 'vpn'; client: VpnClient; enabled: boolean }
  | { kind: 'mode' | 'endSession' | 'reset' | 'apply' | 'release' | 'events' | 'help' }
interface View {
  p: Pilot
  go: (page: Page) => void
  open: (d: Dialog) => void
  page: Page
}
const modes = { demo: 'Демо-режим', monitor: 'Этот компьютер' }
const navigation: [Page, LucideIcon][] = [
  ['home', LayoutGrid],
  ['providers', Server],
  ['apps', Blocks],
  ['cisco', ShieldHalf],
  ['events', BookOpenText],
]
const descriptions = {
  demo: 'Все данные и подключения имитируются. Настройки демо сохраняются отдельно.',
  monitor: 'Импорт и правила сохраняются на этом компьютере. Подключение прокси и перехват пока недоступны.',
}
function description(mode: Mode, env: Environment) {
  if (mode === 'monitor' && env.platform === 'macos')
    return env.interception
      ? 'Локальный прокси и правила для приложений macOS включаются отдельно.'
      : 'Укажи адрес локального прокси в приложениях с поддержкой HTTP или SOCKS5.'
  return mode === 'monitor' && env.live
    ? 'Локальный прокси, перехват приложений и рабочий VPN включаются отдельно.'
    : descriptions[mode]
}
function pageTitle(p: Pilot, page: Page) {
  return p.desktop && page === 'cisco' ? 'Рабочий VPN' : titles[page]
}
function Side({ p, page, go, open, update }: View & { update: boolean }) {
  const nav = ([id, Icon]: [Page, LucideIcon]) => (
    <button
      key={id}
      onClick={() => go(id)}
      title={pageTitle(p, id)}
      aria-current={page === id ? 'page' : undefined}
    >
      <Icon size={19} />
      <span>{pageTitle(p, id)}</span>
      {id === 'cisco' && p.cisco?.connected && <i className="dot" />}
      {id === 'settings' && update && <i className="dot" title="Доступно обновление" />}
    </button>
  )
  return (
    <aside>
      <div className="brand">
        <Wordmark />
        WirePilot
      </div>
      <nav aria-label="Разделы">
        {navigation
          .filter(([id]) => (id !== 'apps' || p.hasInterception) && (id !== 'cisco' || p.hasVpn))
          .map(nav)}
      </nav>
      <div className="side-bottom">
        <nav aria-label="Параметры">
          {nav(['settings', Settings2])}
          <button title="Справка" onClick={() => open({ kind: 'help' })}>
            <CircleHelp size={19} />
            <span>Справка</span>
          </button>
        </nav>
        <button
          className="mode-btn"
          aria-label={modes[p.mode]}
          title={modes[p.mode]}
          onClick={() => open({ kind: 'mode' })}
        >
          <span className="mode-icon">
            {p.mode === 'monitor' ? <Monitor size={18} /> : <FlaskConical size={18} />}
          </span>
          <span>
            <b>{modes[p.mode]}</b>
            <small>WirePilot {version}</small>
          </span>
          <ChevronsUpDown size={16} />
        </button>
      </div>
    </aside>
  )
}

function PanelTitle({
  children,
  count,
  action,
}: {
  children: ReactNode
  count?: number
  action?: ReactNode
}) {
  return (
    <div className="panel-title">
      <h2>
        {children}
        {count !== undefined && <span className="count">{count}</span>}
      </h2>
      {action}
    </div>
  )
}
function Empty({ icon: Icon, text, action }: { icon: LucideIcon; text: string; action?: ReactNode }) {
  return (
    <div className="empty">
      <Icon size={27} />
      <p>{text}</p>
      {action}
    </div>
  )
}

function Providers({ p, open, go }: View) {
  const [query, setQuery] = useState('')
  const { providers, route } = p.config
  const filtered = providers.filter((i) =>
    (i.title + ' ' + i.source + ' ' + location(i)).toLowerCase().includes(query.trim().toLowerCase()),
  )
  const locked = !!p.busy || p.bridge === 'fault' || p.ciscoBusy
  return (
    <section className="panel providers">
      <PanelTitle
        count={providers.length}
        action={
          <div className="tools provider-actions">
            <Filter label="Поиск провайдеров" value={query} set={setQuery} />
            <button
              className="primary"
              disabled={locked || p.editingLocked}
              onClick={() => open({ kind: 'provider' })}
            >
              <Plus size={16} />
              Добавить провайдера
            </button>
          </div>
        }
      >
        Все провайдеры
      </PanelTitle>
      {!filtered.length && (
        <Empty
          icon={Globe2}
          text={
            providers.length
              ? 'Провайдеры не найдены'
              : p.mac
                ? 'Добавь ссылку, открой файл или перенеси провайдеров из Hiddify и V2rayU.'
                : 'Добавь ссылку или найди подписки Hiddify на компьютере.'
          }
        />
      )}
      {filtered.map((item) => {
        const index = route.indexOf(item.id)
        return (
          <div key={item.id} className={'provider-row' + (item.paused ? ' is-paused' : '')}>
            <button
              className="identity"
              disabled={locked || p.editingLocked}
              onClick={() => open({ kind: 'provider', item })}
              title={'Настройки · ' + item.title}
            >
              <Flag code={item.country} />
              <span className="names">
                <b>{item.title}</b>
                <small>
                  {item.source !== item.title && item.kind && (
                    <>
                      {item.source}
                      <i />
                    </>
                  )}
                  {item.kind ? kindLabels[item.kind] : 'Вручную'}
                  {!!item.servers && item.servers > 1 && (
                    <>
                      <i />
                      {serverCount(item.servers)}
                    </>
                  )}
                </small>
                {p.desktop && (item.secureDns || item.systemDns) && (
                  <small className="provider-mode">{item.secureDns ? 'DNS по HTTPS' : 'Системный DNS'}</small>
                )}
                {p.desktop && item.sourceId && <SubscriptionInfo item={item} />}
              </span>
            </button>
            {item.servers ? (
              <button
                className="node-selector"
                aria-label={'Сервер · ' + item.title}
                disabled={locked}
                onClick={() => open({ kind: 'servers', item })}
              >
                <span>{location(item)}</span>
                {item.servers > 1 && <small>№ {item.selected + 1}</small>}
                <ChevronDown size={15} />
              </button>
            ) : (
              <small>{location(item)}</small>
            )}
            <div className="provider-role">
              {item.paused ? (
                <span className="warn">На паузе</span>
              ) : index === 0 ? (
                <span className="role-main">
                  <Check size={14} />
                  Основной
                </span>
              ) : (
                <>
                  {index > 0 && <small>Резерв {index}</small>}
                  <button
                    type="button"
                    className="text-btn"
                    disabled={locked || (p.desktop && !hasNode(item))}
                    aria-label={'Сделать основным · ' + item.title}
                    onClick={() => void p.changeRoute(promote(route, item.id))}
                  >
                    Сделать основным
                  </button>
                </>
              )}
            </div>
            <ProviderPause p={p} item={item} />
            <button
              type="button"
              className="icon-btn"
              disabled={locked || p.editingLocked}
              aria-label={'Редактировать ' + item.title}
              onClick={() => open({ kind: 'provider', item })}
            >
              <Ellipsis />
            </button>
          </div>
        )
      })}
      {!!providers.length && (
        <button className="text-btn more" onClick={() => go('home')}>
          Настроить порядок подключения <ChevronRight size={15} />
        </button>
      )}
    </section>
  )
}

function VpnPanel({ p, go, open, page }: View) {
  const state = p.cisco
  const connected = state?.connected ?? false
  const oc = p.oc
  const selected = p.vpnClient === 'openconnect'
  const canManage = selected
    ? oc?.running || (oc?.available && oc.configured && p.canOpenConnect)
    : state?.installed && p.canCisco
  const status = () => {
    if (p.vpnAction === 'connect') return 'Подключение…'
    if (p.vpnAction === 'disconnect') return 'Отключение…'
    if (!state || state.ciscoError) return 'Статус неизвестен'
    if (connected) return 'Подключено'
    if (selected) {
      if (oc?.running) return 'Нет связи'
      if (!oc?.available) return 'Клиент недоступен'
      if (!oc.configured) return 'Нужна настройка'
    } else if (!state.installed) return 'Клиент не найден'
    return 'Отключено'
  }
  const home = page === 'home'
  const statusText = p.mode === 'demo' ? 'Демо-данные' : 'Не проверялся'
  return (
    <section className="panel corporate">
      <PanelTitle
        action={
          home ? (
            <button
              className="icon-btn"
              aria-label={'Открыть ' + pageTitle(p, 'cisco')}
              onClick={() => go('cisco')}
            >
              <ArrowUpRight size={19} />
            </button>
          ) : undefined
        }
      >
        Корпоративная сеть
      </PanelTitle>
      {!home && oc && state?.installed && (
        <div className="tabs vpn-clients" role="group" aria-label="Клиент рабочего VPN">
          <button
            aria-pressed={selected}
            disabled={p.vpnActive || p.ciscoBusy}
            onClick={() => p.chooseVpn('openconnect')}
          >
            OpenConnect
          </button>
          <button
            aria-pressed={!selected}
            disabled={p.vpnActive || p.ciscoBusy}
            onClick={() => p.chooseVpn('cisco')}
          >
            Cisco
          </button>
        </div>
      )}
      <div className="cisco-id">
        <div className={selected ? 'cisco-icon oc-icon' : 'cisco-icon'}>
          {selected ? <ShieldCheck size={25} /> : <CiscoMark />}
        </div>
        <div className="names">
          <b>{selected ? 'OpenConnect' : 'Cisco Secure Client'}</b>
          <small className={connected ? 'on' : ''}>
            <i className="dot" />
            {status()}
          </small>
        </div>
        {home && selected && !oc?.configured && !p.vpnActive ? (
          <button className="text-btn" onClick={() => go('cisco')}>
            Настроить
          </button>
        ) : (
          <Switch
            value={p.vpnActive}
            label={selected ? 'Туннель OpenConnect' : 'Туннель Cisco'}
            disabled={!canManage || p.ciscoBusy || (p.desktop && (p.bridge !== 'off' || !!p.busy))}
            toggle={() => open({ kind: 'vpn', client: p.vpnClient, enabled: !p.vpnActive })}
          />
        )}
      </div>
      {selected && (oc?.error || !oc?.available || !p.canOpenConnect) && (
        <small className="cisco-lock warn" role="alert">
          {problem(
            p.mac && (!oc?.error || oc.error === 'oc_unavailable')
              ? 'oc_helper'
              : oc?.error || (!oc?.available ? 'oc_unavailable' : 'oc_admin'),
          )}
        </small>
      )}
      {!home && oc && state?.installed && p.vpnActive && (
        <small className="cisco-lock">Для смены клиента отключи текущий VPN.</small>
      )}
      {p.desktop && p.bridge !== 'off' && canManage && (
        <small className="cisco-lock">Для переключения VPN сначала останови перехват на обзоре.</small>
      )}
      <div className="data-rows">
        <div>
          <Network />
          Корпоративный DNS<b>{state?.dns ? 'Назначен' : '—'}</b>
        </div>
        <div>
          <Route />
          Маршруты IPv4<b>{connected ? state?.routes : '—'}</b>
        </div>
        {!home && (
          <div>
            <BadgeCheck />
            Рабочий сайт<b>{connected ? statusText : '—'}</b>
          </div>
        )}
        {p.mode === 'demo' ? (
          <div>
            <Zap />
            Автоподключение
            <Switch
              value={p.config.ciscoAuto}
              label="Автоподключение Cisco в демо"
              toggle={() => {
                p.commit({ ...p.config, ciscoAuto: !p.config.ciscoAuto })
                p.notify('Настройка применится при следующем запуске демо')
              }}
            />
          </div>
        ) : (
          <div>
            <ShieldCheck />
            Управление
            <b>{selected ? 'В WirePilot' : p.canCisco ? 'Через Cisco' : 'Только чтение'}</b>
          </div>
        )}
      </div>
    </section>
  )
}

function Filter({ value, set, label }: { value: string; set: (s: string) => void; label: string }) {
  return (
    <div className="search">
      <Search size={16} />
      <input
        aria-label={label}
        type="search"
        value={value}
        onChange={(e) => set(e.target.value)}
        placeholder={label}
      />
    </div>
  )
}

function Rules(view: View) {
  const { p, page, go, open } = view
  const [query, setQuery] = useState('')
  const [filter, setFilter] = useState('all')
  const { rules } = p.config
  const home = page === 'home'
  const filtered = home
    ? rules.slice(0, 4)
    : rules.filter(
        (r) =>
          (filter === 'all' || filter === r.target) &&
          (r.path + ' ' + application(r.path).title).toLowerCase().includes(query.toLowerCase()),
      )
  return (
    <section className="panel rules">
      <PanelTitle
        count={rules.length}
        action={
          home ? (
            <button
              className="text-btn"
              disabled={!!p.busy || p.rulesLocked || rules.length >= 64}
              onClick={() => open({ kind: 'rule' })}
            >
              <Plus size={16} />
              Добавить приложение
            </button>
          ) : (
            <div className="tools">
              <div className="filter-field">
                <ListFilter size={15} />
                <select
                  aria-label="Фильтр по выходу"
                  value={filter}
                  onChange={(e) => setFilter(e.target.value)}
                >
                  <option value="all">Все выходы</option>
                  <option value="proxy">Через прокси</option>
                  <option value="direct">Напрямую</option>
                </select>
              </div>
              <Filter label="Поиск приложений" value={query} set={setQuery} />
            </div>
          )
        }
      >
        Приложения
      </PanelTitle>
      {p.desktop && (
        <Interception p={p} confirm={() => open({ kind: 'apply' })} stop={() => open({ kind: 'release' })} />
      )}
      {filtered.length > 0 && (
        <div className="rule-grid columns">
          <span>{home ? 'Приложение' : 'Приоритет'}</span>
          <span>Выход</span>
          <span>Правило</span>
          <span />
        </div>
      )}
      {filtered.map((r) => {
        const app = application(r.path)
        const index = rules.indexOf(r)
        const missing =
          r.enabled &&
          r.target === 'proxy' &&
          (!p.current ||
            (!p.online && (p.mode !== 'monitor' || p.desktop)) ||
            (p.desktop && p.bridge !== 'active'))
        const locked = !!p.busy || p.rulesLocked
        return (
          <div className="rule-grid rule" key={r.id}>
            <div className="app-left">
              {!home && (
                <div className="order">
                  <span>{index + 1}</span>
                  <div>
                    <button
                      disabled={!index || !!p.busy || p.bridge === 'fault' || (p.mac && p.rulesLocked)}
                      aria-label={'Выше · ' + app.name}
                      onClick={() => void p.move(r, index - 1)}
                    >
                      <ArrowUp size={13} />
                    </button>
                    <button
                      disabled={
                        index === rules.length - 1 ||
                        !!p.busy ||
                        p.bridge === 'fault' ||
                        (p.mac && p.rulesLocked)
                      }
                      aria-label={'Ниже · ' + app.name}
                      onClick={() => void p.move(r, index + 1)}
                    >
                      <ArrowDown size={13} />
                    </button>
                  </div>
                </div>
              )}
              <button
                className="identity"
                title={r.path}
                disabled={locked}
                onClick={() => open({ kind: 'rule', item: r })}
              >
                <AppIcon kind={app.key} />
                <span className="names">
                  <b>{r.match === 'contains' ? r.path : app.title}</b>
                  <small>
                    {r.protocol === 'tcp' ? 'TCP · ' : ''}
                    {r.match === 'contains'
                      ? 'Подстрока пути'
                      : r.match === 'name'
                        ? r.path + ' · любая папка'
                        : home && !p.config.paths
                          ? app.name
                          : r.path}
                  </small>
                </span>
              </button>
            </div>
            <div className="route-choice">
              <Target
                label={'Выход · ' + app.name}
                value={r.target}
                compact
                disabled={locked}
                onChange={(v) => void p.saveRule({ ...r, target: v })}
              />
              {missing && (
                <span className="warn" title="Нет активного маршрута" aria-label="Нет активного маршрута">
                  <CircleAlert size={16} />
                </span>
              )}
            </div>
            <div className="toggle-col">
              <Switch
                label={'Правило · ' + app.name}
                value={r.enabled}
                disabled={!!p.busy || p.bridge === 'fault' || (p.mac && p.rulesLocked)}
                toggle={() => void p.toggleRule(r)}
              />
            </div>
            <button
              className="icon-btn"
              disabled={locked}
              aria-label={'Изменить правило · ' + app.name}
              onClick={() => open({ kind: 'rule', item: r })}
            >
              <Ellipsis size={19} />
            </button>
          </div>
        )
      })}
      {!filtered.length && (
        <Empty
          icon={Blocks}
          text={
            rules.length
              ? 'Нет подходящих приложений'
              : p.mac
                ? 'Правил ещё нет. Выбери приложение для прокси.'
                : 'Правил ещё нет. Выбери EXE для прокси.'
          }
        />
      )}
      {home && rules.length > 4 && (
        <button className="more text-btn" onClick={() => go('apps')}>
          Все приложения <ChevronRight size={15} />
        </button>
      )}
    </section>
  )
}

function Settings({ p, open }: View) {
  return (
    <section className="panel settings">
      <PanelTitle>Общие</PanelTitle>
      <div className="option">
        <span>
          Режим работы<small>{description(p.mode, p.env)}</small>
        </span>
        <button className="secondary" onClick={() => open({ kind: 'mode' })}>
          {modes[p.mode]} <ChevronDown size={16} />
        </button>
      </div>
      {p.desktop && <Startup p={p} />}
      {p.hasInterception && (
        <div className="option">
          <span>
            Полные пути на обзоре<small>Показывать путь к программе под её названием.</small>
          </span>
          <Switch
            disabled={!!p.busy}
            value={p.config.paths}
            label="Полные пути на обзоре"
            toggle={() => p.commit({ ...p.config, paths: !p.config.paths })}
          />
        </div>
      )}
      {p.mode === 'demo' && (
        <div className="option">
          <span>
            Включать прокси при запуске демо<small>Только для примера в этом окне.</small>
          </span>
          <Switch
            label="Автоподключение прокси в демо"
            value={p.config.auto}
            toggle={() => p.commit({ ...p.config, auto: !p.config.auto })}
          />
        </div>
      )}
      {p.mode === 'demo' && (
        <div className="option">
          <span>
            Пример конфигурации<small>Вернуть исходных провайдеров и правила демо.</small>
          </span>
          <button className="secondary" onClick={() => open({ kind: 'reset' })}>
            Восстановить
          </button>
        </div>
      )}
      <div className="option">
        <span>
          WirePilot · {version}
          <small>
            {p.mac
              ? 'После закрытия окна WirePilot остаётся в строке меню. Для выхода используй меню значка.'
              : p.env.native
                ? 'Закрытие окна сворачивает WirePilot в трей. Для выхода используй меню значка.'
                : 'Автономная версия для просмотра без сетевых подключений.'}
          </small>
        </span>
        <button className="text-btn" onClick={() => open({ kind: 'help' })}>
          Справка <ChevronRight size={15} />
        </button>
      </div>
    </section>
  )
}

function Events({ p, open }: View) {
  return (
    <section className="panel events">
      {p.desktop && <Diagnostics visible={p.visible} />}
      <PanelTitle
        count={p.events.length}
        action={
          <button className="text-btn" disabled={!p.events.length} onClick={() => open({ kind: 'events' })}>
            <Trash2 size={15} />
            Очистить
          </button>
        }
      >
        Текущая сессия
      </PanelTitle>
      {p.events.map((e, i) => (
        <div className="log-row" key={i}>
          {e.error ? <CircleAlert className="warn" /> : <CircleCheck className="on" />}
          <span>{e.message}</span>
          <time>{new Date(e.time).toLocaleTimeString('ru-RU')}</time>
        </div>
      ))}
      {!p.events.length && <Empty icon={Activity} text="Событий пока нет" />}
    </section>
  )
}

function Info({ icon: Icon, children, title }: { icon: LucideIcon; children: ReactNode; title: string }) {
  return (
    <div className="info">
      <Icon size={20} />
      <div>
        <b>{title}</b>
        <p>{children}</p>
      </div>
    </div>
  )
}

function Dialogs({
  p,
  dialog,
  close,
  change,
  history,
  editConfig,
}: {
  p: Pilot
  dialog: Dialog
  editConfig: (item: Provider) => void
  history: Seen[]
  close: () => void
  change: (m: Mode) => void
}) {
  switch (dialog.kind) {
    case 'config':
      return <ConfigEditor p={p} item={dialog.item} close={close} />
    case 'provider':
      return dialog.item ? (
        <ProviderForm
          pilot={p}
          item={dialog.item}
          close={close}
          editConfig={p.desktop && dialog.item.sourceId ? () => editConfig(dialog.item!) : undefined}
        />
      ) : (
        <ProviderImport pilot={p} close={close} />
      )
    case 'servers':
      return <Servers pilot={p} item={dialog.item} close={close} />
    case 'rule':
      return <RuleForm pilot={p} item={dialog.item} seed={dialog.seed} history={history} close={close} />
    case 'importRules':
      return (
        <Modal
          title="Импорт правил"
          close={() => {
            if (p.busy !== 'rules') close()
          }}
        >
          <RuleImport pilot={p} close={close} />
        </Modal>
      )
    case 'mode':
      return (
        <Modal title="Режим работы" close={close}>
          <div className="mode-list">
            {(['demo', 'monitor'] as Mode[]).map((mode) => {
              const disabled =
                (mode === 'monitor' && !p.env.native) ||
                (mode !== p.mode &&
                  ((!!p.live && p.desktop) ||
                    p.editingLocked ||
                    p.ciscoBusy ||
                    !!p.cisco?.openconnect?.running ||
                    !!p.busy))
              const Icon = mode === 'monitor' ? Monitor : FlaskConical
              return (
                <button
                  key={mode}
                  className={mode === p.mode ? 'selected' : ''}
                  disabled={disabled}
                  onClick={() => {
                    close()
                    change(mode)
                  }}
                >
                  <Icon size={21} />
                  <span>
                    <b>{modes[mode]}</b>
                    <small>{description(mode, p.env)}</small>
                    {mode === 'monitor' && !p.env.native && <small>Доступно в настольной версии.</small>}
                  </span>
                  {mode === p.mode && <Check size={17} />}
                </button>
              )
            })}
          </div>
          {p.desktop && (!!p.live || p.editingLocked) && (
            <p className="explain">
              {p.hasInterception
                ? 'Перед сменой режима останови перехват и отключи прокси.'
                : 'Перед сменой режима отключи прокси.'}
            </p>
          )}
          {p.cisco?.openconnect?.running && (
            <p className="explain">Перед сменой режима отключи OpenConnect.</p>
          )}
        </Modal>
      )
    case 'help':
      return (
        <Modal title="Как работает WirePilot" close={close}>
          <Info icon={FlaskConical} title={modes[p.mode]}>
            {description(p.mode, p.env)}
          </Info>
          <Info icon={Server} title="Локальный прокси">
            На обзоре выбери основного провайдера и добавь резервных по порядку. При сбое используется
            следующий в списке. Вернуться к основному можно вручную. Порт HTTP и SOCKS5 выбирается
            автоматически, начиная с 2316.
            {p.desktop &&
              p.hasInterception &&
              ' Адрес сохраняется до ручного изменения. Тумблеры прокси и перехвата независимы, их положение сохраняется при выходе.'}
          </Info>
          {p.desktop && (
            <Info icon={Activity} title="Проверка соединения">
              На обзоре показано время до начала ответа по HTTPS. При подключении и раз в две минуты WirePilot
              запрашивает через провайдера www.gstatic.com/generate_204. Если соединение с сайтом установлено,
              но запрос завершился ошибкой, WirePilot проверит www.microsoft.com. После нескольких новых
              ошибок возможна внеочередная проверка. Если ни один сервер не ответил, повтори проверку вручную.
            </Info>
          )}
          <Info icon={Globe2} title="Провайдеры">
            {p.mac
              ? 'В окне «Добавить провайдера» нажми «Из приложений», чтобы найти записи Hiddify и V2rayU. Если macOS запросит доступ к данным, разреши его для поиска. Для v2RayTun вставь ссылку v2raytun://import/… вручную. Можно также открыть файл конфигурации.'
              : 'Добавь ссылку, вставь её из буфера или выбери записи Hiddify.'}{' '}
            У каждого провайдера свой список серверов. Смена основного с резервным меняет их местами.
            {p.desktop &&
              ' Пауза исключает провайдера и все его серверы из подключений и проверок до возобновления. Место в очереди сохраняется.'}
          </Info>
          {p.mac ? (
            <Info icon={Blocks} title="Приложения">
              {p.hasInterception
                ? 'ProxyBridge 4.3.0 применяет первое подходящее правило к TCP по IPv4. Путь .app включает вложенные процессы. UDP, IPv6 и локальные сети остаются вне перехвата. При сбое возможен прямой выход.'
                : 'Для правил TCP по IPv4 нужен ProxyBridge 4.3.0 в папке «Программы». Заверши его и перезапусти WirePilot после установки. Без правил приложения используют обычные маршруты macOS.'}
            </Info>
          ) : (
            <Info icon={Blocks} title="Правила">
              Выбери программу или строку журнала и отметь нужные дочерние процессы. В плане доступны также
              подстрока пути и имя EXE. Выигрывает первое включённое совпадение.
              {p.desktop &&
                ' Для перехвата нужны права администратора. WinDivert работает с TCP и UDP по IPv4, кроме DNS и локальных адресов. На время работы добавляются правила брандмауэра для TCP 34010 и UDP 34011.'}
            </Info>
          )}
          <Info icon={ShieldCheck} title={pageTitle(p, 'cisco')}>
            {p.mac
              ? p.env.vpn
                ? 'Настрой рабочий VPN в отдельном разделе. При выходе из WirePilot туннель OpenConnect отключится.'
                : p.env.cisco
                  ? 'WirePilot управляет установленным Cisco Secure Client. Для OpenConnect установи WirePilotVPN.pkg из этого комплекта и перезапусти WirePilot.'
                  : 'Для OpenConnect установи WirePilotVPN.pkg из этого комплекта и перезапусти WirePilot.'
              : p.desktop
                ? 'OpenConnect работает без установки Cisco. Пока Cisco ещё доступна, можно перенести настройки её последнего подключения. Для переключения рабочего VPN останови перехват.'
                : 'Нужны Cisco Secure Client и его служба VPN. Окно клиента можно закрыть. Корпоративные маршруты выбирает Cisco.'}
          </Info>
        </Modal>
      )
    case 'vpn': {
      const name = dialog.client === 'openconnect' ? 'OpenConnect' : 'Cisco VPN'
      return (
        <Question
          title={dialog.enabled ? 'Подключить ' + name + '?' : 'Отключить ' + name + '?'}
          body={
            p.mode === 'demo'
              ? 'Изменится только состояние в демо. Настоящее подключение Cisco останется прежним.'
              : !dialog.enabled
                ? 'Рабочие ресурсы могут стать недоступны. Локальный прокси продолжит работу.'
                : dialog.client === 'openconnect'
                  ? 'WirePilot запустит OpenConnect с сохранёнными настройками и сертификатом ' +
                    (p.mac ? 'из Связки ключей' : 'Windows') +
                    '. Изменятся рабочие маршруты и DNS. При выходе из WirePilot туннель закроется.'
                  : 'WirePilot запросит последнее сохранённое подключение через Cisco Secure Client на этом компьютере.'
          }
          ok={
            p.vpnAction
              ? dialog.enabled
                ? 'Подключаю…'
                : 'Отключаю…'
              : dialog.enabled
                ? 'Подключить'
                : 'Отключить'
          }
          danger={!dialog.enabled}
          confirm={() => p.toggleVpn(dialog.client, dialog.enabled)}
          close={close}
        />
      )
    }
    case 'apply':
      return <ConfirmInterception p={p} close={close} />
    case 'endSession':
      return (
        <Question
          title="Завершить сессию?"
          body={
            p.hasInterception
              ? 'Локальный прокси и защита перехвата остановятся. Приложения смогут выходить напрямую. Состояние рабочего VPN не изменится.'
              : 'Локальный прокси остановится. Соединения через него закроются.'
          }
          ok="Завершить"
          danger
          confirm={() => void p.endSession()}
          close={close}
        />
      )
    case 'release':
      return (
        <Question
          title="Остановить перехват?"
          body={
            'Новым соединениям снова будет доступен прямой маршрут.' +
            (p.desktop && !p.published ? '' : ' Локальный прокси продолжит работу.')
          }
          ok="Остановить"
          danger
          confirm={() => void p.apply('release')}
          close={close}
        />
      )
    case 'reset':
      return (
        <Question
          title="Сбросить демо?"
          body="Твои изменения в провайдерах и правилах демо будут потеряны."
          ok="Восстановить"
          danger
          confirm={p.reset}
          close={close}
        />
      )
    case 'events':
      return (
        <Question
          title="Очистить журнал?"
          body="Записи текущей сессии будут удалены."
          ok="Очистить"
          danger
          confirm={p.clearEvents}
          close={close}
        />
      )
  }
}

function Shell({ env, mode, change }: { env: Environment; mode: Mode; change: (m: Mode) => void }) {
  const p = usePilot(mode, env)
  const updates = useUpdates(env, mode)
  const [page, setPage] = useState<Page>('home')
  const [dialog, open] = useState<Dialog | null>(null)
  const go = (next: Page) => {
    setPage(next)
    window.scrollTo(0, 0)
  }
  const view = { p, page, go, open }
  const [activity, changeLog] = useState(false)
  const history = useHistory(mode, p.visible && p.hasConnections && page === 'events' && !activity && !dialog)
  return (
    <>
      <Side {...view} update={!!updates?.offer} />
      <main>
        <div className="content">
          <div className="top">
            <h1>{pageTitle(p, page)}</h1>
            {mode === 'demo' && (
              <button className="narrow-mode" onClick={() => open({ kind: 'mode' })}>
                Демо
              </button>
            )}
            {page === 'apps' && (
              <div className="tools">
                {!p.mac && (
                  <button
                    className="secondary"
                    disabled={!!p.busy || p.editingLocked || p.config.rules.length >= 64}
                    onClick={() => open({ kind: 'importRules' })}
                  >
                    <FileUp size={16} />
                    Импорт правил
                  </button>
                )}
                <button
                  className="primary"
                  disabled={!!p.busy || p.rulesLocked || p.config.rules.length >= 64}
                  onClick={() => open({ kind: 'rule' })}
                >
                  <Plus size={16} />
                  Добавить приложение
                </button>
              </div>
            )}
          </div>
          {page === 'home' && updates?.offer && (
            <UpdateNotice offer={updates.offer} show={() => go('settings')} />
          )}
          {!p.saved && (
            <div className="notice warning">
              Не удалось прочитать или сохранить настройки. Проверь локальное хранилище.
            </div>
          )}
          {p.waitingForNetwork && (
            <div className="notice" role="status">
              <span>Жду сеть для автоподключения…</span>
              <button className="secondary" onClick={p.skipAutoConnect}>
                Пропустить
              </button>
            </div>
          )}
          {p.startupProblem && (
            <div className="notice warning" role="alert">
              <span>
                {p.startupProblem}
                {p.interceptionEnabled &&
                  p.bridge === 'off' &&
                  ' Перехват можно включить вручную в «Приложениях».'}
              </span>
              <button className="secondary" onClick={p.dismissStartupProblem}>
                Понятно
              </button>
            </div>
          )}
          {p.reviewPending && (
            <div className="notice session-fault review-providers">
              <div>
                <strong>После обновления автоподключение приостановлено</strong>
                <span>
                  Проверь порядок и приостанови ненужных провайдеров перед подключением. После подтверждения
                  WirePilot запомнит выбор и будет применять его при запуске.
                </span>
                {p.config.providers.some((item) => !item.secureDns && !item.systemDns) && (
                  <span>{AUTO_DNS_HINT}</span>
                )}
              </div>
              {page !== 'home' ? (
                <button className="secondary" onClick={() => go('home')}>
                  Проверить порядок
                </button>
              ) : (
                <button
                  className="primary"
                  disabled={!!p.busy || p.ciscoBusy || !!p.live || p.bridge !== 'off'}
                  onClick={() => void p.confirmProviders()}
                >
                  {p.willConnect ? 'Подключиться' : 'Сохранить выбор'}
                </button>
              )}
            </div>
          )}
          {p.rejected && !p.fault && p.current && (
            <div className="notice session-fault switch-failure">
              <div role="alert">
                <strong>
                  Не удалось подключить «{p.rejected.provider}» · сервер № {p.rejected.selected + 1}
                </strong>
                <span>
                  {p.rejected.reason}{' '}
                  {p.online ? 'Подключение осталось на' : 'Сохранены прежние настройки для'} «
                  {p.current.title}» · сервер № {p.current.selected + 1}.
                </span>
              </div>
              <button
                type="button"
                className="icon-btn"
                aria-label="Скрыть ошибку переключения"
                onClick={p.dismissRejection}
              >
                <X size={16} />
              </button>
            </div>
          )}
          {(p.fault || p.pausedLive) && (
            <div className="notice warning session-fault">
              <div role="alert">
                {p.fault && (
                  <>
                    <strong>{problem(p.fault.cause)}</strong>
                    {p.fault.detail && <span>{problem(p.fault.detail)}</span>}
                    <small>
                      {p.fault.cause}
                      {p.fault.detail && ' · ' + p.fault.detail}
                    </small>
                  </>
                )}
                {p.pausedLive && (
                  <strong>
                    Сессия ещё использует провайдера на паузе. Заверши её или выбери другой сервер.
                  </strong>
                )}
              </div>
              {p.desktop && (
                <button
                  className="text-btn"
                  onClick={() => {
                    changeLog(true)
                    go('events')
                  }}
                >
                  Показать диагностику
                </button>
              )}
              {p.canRecover && (
                <button
                  className="primary"
                  disabled={!!p.busy || p.ciscoBusy}
                  title="Повторно запустить перехват для текущего сервера и проверить HTTPS без перехода на резерв"
                  onClick={() => void p.recover()}
                >
                  {p.busy === 'recover' ? 'Восстанавливаю…' : 'Восстановить перехват'}
                </button>
              )}
              {p.routeFault && (
                <button
                  className="secondary"
                  disabled={!!p.busy || p.ciscoBusy}
                  onClick={() => open({ kind: 'release' })}
                >
                  Остановить перехват
                </button>
              )}
              <button className="secondary" disabled={!!p.busy} onClick={() => open({ kind: 'endSession' })}>
                Завершить сессию
              </button>
            </div>
          )}
          {p.desktop && !env.core && <div className="notice warning">{problem('bundle_invalid')}</div>}
          {mode !== 'demo' && !p.desktop && (
            <div className="notice">
              <LockKeyhole size={17} />
              <span>
                {descriptions[mode]}
                {p.editingLocked ? ' Для изменения состава правил сначала останови перехват.' : ''}
              </span>
            </div>
          )}
          {page === 'home' && (
            <>
              {p.migrated && (
                <div className="notice">
                  Правила прошлой версии используют один прокси. Проверь основного провайдера и выбери
                  резервы. Исключения «Напрямую» сохранены.
                </div>
              )}
              {p.retiredVpnRules && (
                <div className="notice">
                  Правила для openconnect.exe удалены из плана. Это служебный процесс рабочего VPN.
                </div>
              )}
              <Hero p={p} confirm={() => open({ kind: 'apply' })} stop={() => open({ kind: 'release' })} />
              <div className="overview">
                <Priority
                  p={p}
                  catalog={() => go('providers')}
                  add={() => open({ kind: 'provider' })}
                  nodes={(item) => open({ kind: 'servers', item })}
                />
                {p.hasVpn ? (
                  <VpnPanel {...view} />
                ) : (
                  <section className="panel notes">
                    <PanelTitle>Как подключить приложение</PanelTitle>
                    <Info icon={Network} title="HTTP и SOCKS5">
                      В настройках приложения выбери прокси и укажи адрес 127.0.0.1
                      {p.port ? ' и порт ' + p.port : ' и порт с обзора'}. Системный прокси macOS не меняется.
                    </Info>
                    <Info icon={ShieldCheck} title="Рабочий VPN">
                      Для OpenConnect установи WirePilotVPN.pkg из этого комплекта и перезапусти WirePilot.
                    </Info>
                  </section>
                )}
              </div>
              {p.hasInterception ? (
                <Rules {...view} />
              ) : (
                <div className="notice">
                  <Blocks size={17} />
                  <span>
                    Для правил по приложениям нужен ProxyBridge 4.3.0. Без него укажи прокси в настройках
                    самого приложения.
                  </span>
                </div>
              )}
            </>
          )}
          {page === 'providers' && <Providers {...view} />}
          {page === 'apps' && <Rules {...view} />}
          {page === 'cisco' && (
            <div className="overview detail">
              <VpnPanel {...view} />
              {p.oc ? (
                <VpnProfile p={p} oc={p.oc} />
              ) : (
                <section className="panel notes">
                  <PanelTitle>Подключение</PanelTitle>
                  <Info icon={ShieldCheck} title="Что должно быть запущено">
                    {p.mac
                      ? 'Нужен Cisco Secure Client с модулем VPN. Если Cisco запросит подтверждение, открой её окно.'
                      : 'Нужны Cisco Secure Client с модулем VPN и работающая служба. Пока клиент открыт в трее, управляй подключением в нём. Чтобы переключать VPN из WirePilot, выйди из клиента через трей.'}
                  </Info>
                  <Info icon={Monitor} title="Что делает WirePilot">
                    {mode === 'demo'
                      ? 'Статус туннеля и настройки подключения здесь демонстрационные.'
                      : p.canCisco
                        ? 'Доступно последнее сохранённое подключение Cisco Secure Client.'
                        : 'В этой сборке WirePilot только читает состояние адаптера. Подключайся через Cisco.'}
                  </Info>
                  <Info icon={LockKeyhole} title={p.mac ? 'Связка ключей macOS' : 'Сертификат Windows'}>
                    Закрытый ключ остаётся в хранилище пользователя. В WirePilot его добавлять не нужно.
                  </Info>
                  <Info icon={Network} title="Рабочие ресурсы">
                    Cisco выбирает маршрут по адресу назначения. Активный адаптер ещё не гарантирует доступ к
                    рабочему сайту.
                  </Info>
                </section>
              )}
            </div>
          )}
          {page === 'events' && !p.hasConnections && <Events {...view} />}
          {page === 'events' && p.hasConnections && (
            <Journal
              p={p}
              history={history}
              events={<Events {...view} />}
              activity={activity}
              change={changeLog}
              edit={(seed, item) => open({ kind: 'rule', seed, item })}
            />
          )}
          {page === 'settings' && (
            <>
              {updates && (
                <Updates updates={updates} blocked={!!p.busy || p.ciscoBusy || p.waitingForNetwork} />
              )}
              <Settings {...view} />
            </>
          )}
        </div>
      </main>
      {p.toast && (
        <div className={'toast' + (p.toast.error ? ' error' : '')} role="status">
          {p.toast.error ? <CircleAlert size={19} /> : <CircleCheck size={19} />}
          <span>{p.toast.message}</span>
          <button aria-label="Скрыть сообщение" onClick={p.dismiss}>
            <X size={15} />
          </button>
        </div>
      )}
      {dialog && (
        <Dialogs
          p={p}
          dialog={dialog}
          editConfig={(item) => open({ kind: 'config', item })}
          history={history.rows}
          close={() => open(null)}
          change={change}
        />
      )}
    </>
  )
}

async function start() {
  const env: Environment = { native: isTauri(), cisco: false, core: false }
  if (env.native) Object.assign(env, await invoke('environment').catch(() => ({})))
  let mode: Mode = env.native && env.live ? 'monitor' : 'demo'
  try {
    if (env.native && localStorage.getItem('wirepilot.mode') === 'monitor') mode = 'monitor'
  } catch {
    /* storage unavailable */
  }
  const root = createRoot(document.getElementById('root')!)
  let first = true
  function show(next: Mode) {
    if (env.native)
      try {
        localStorage.setItem('wirepilot.mode', next)
      } catch {
        /* optional */
      }
    // Switching out of demo and back must not kick off another login.
    const launch = first ? env : { ...env, startup: false }
    first = false
    root.render(<Shell key={next} mode={next} change={show} env={launch} />)
  }
  show(mode)
}
void start()
