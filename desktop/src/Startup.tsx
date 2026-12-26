import { useEffect, useState } from 'react'
import { invoke } from '@tauri-apps/api/core'
import { Modal, Switch } from './Forms'
import type { Pilot } from './usePilot'

interface Options {
  login: boolean
  askAdmin: boolean
  otherCopy: boolean
  loginError?: string
  scheduled?: boolean
  otherTask?: boolean
  taskError?: string
}

function message(code: unknown) {
  switch (code) {
    case 'startup_path':
      return 'Для автозапуска перенеси папку WirePilot в более короткий путь без знака %.'
    case 'startup_conflict':
      return 'В автозапуске Windows имя WirePilot уже занято другой командой.'
    case 'startup_admin':
      return 'Для настройки планировщика открой WirePilot от имени администратора.'
    case 'startup_install':
      return 'Не удалось проверить и установить комплект в Program Files. Проверь файлы и права на папку.'
    case 'startup_task_conflict':
      return 'В планировщике уже есть другая задача. WirePilot не будет её менять.'
    case 'startup_task_unavailable':
      return 'Планировщик Windows недоступен. Проверь права и службу планировщика.'
    default:
      return 'Настройки запуска недоступны. Проверь права и расположение WirePilot.exe.'
  }
}

export function Startup({ p }: { p: Pilot }) {
  const [options, setOptions] = useState<Options>()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [dialog, setDialog] = useState(false)
  const loginError = (code: unknown) =>
    p.mac
      ? 'Проверь разрешение WirePilot в разделе «Объекты входа и расширения» системных настроек macOS.'
      : message(code)
  useEffect(() => {
    if (!p.hasLogin) return
    let active = true
    invoke<Options>('startup_options')
      .then((value) => {
        if (active) setOptions(value)
      })
      .catch((code) => {
        if (active) setError(loginError(code))
      })
    return () => {
      active = false
    }
  }, [p.hasLogin])

  async function toggle(key: 'login' | 'askAdmin', scheduled = false) {
    if (!options || busy) return
    setBusy(true)
    setError('')
    try {
      const saved = await invoke<Options>('set_startup_options', {
        login: key === 'login' ? dialog || !options.login : null,
        ...(!p.mac && { askAdmin: key === 'askAdmin' ? !options.askAdmin : null }),
        ...(!p.mac && scheduled && { scheduled: true }),
      })
      setOptions(saved)
      setDialog(false)
    } catch (code) {
      setError(loginError(code))
    } finally {
      setBusy(false)
    }
  }

  const legacy =
    p.config.autoConnect === undefined &&
    p.config.route.length > 0 &&
    (p.proxyEnabled ||
      (p.interceptionEnabled && p.config.rules.some((r) => r.enabled && r.target === 'proxy')))
  const locked = !!p.busy || p.ciscoBusy
  const vpn = p.vpnClient === 'openconnect' ? 'OpenConnect' : 'Cisco'
  const canSchedule = !p.mac && options?.scheduled !== undefined && p.env.admin
  const needsAdmin = !p.mac && !p.env.admin && (options?.scheduled || options?.otherTask)
  const loginLabel = p.mac ? 'Запускать при входе в macOS' : 'Запускать при входе в Windows'
  const autoLabel =
    p.hasVpn || p.hasInterception ? 'Подключать всё при запуске' : 'Подключать прокси при запуске'
  function chooseLogin() {
    if (!options) return
    if (!options.login && canSchedule) {
      setError('')
      setDialog(true)
    } else void toggle('login', !p.mac && options.scheduled)
  }
  function loginNote() {
    if (p.mac) {
      if (options?.loginError || options?.taskError) return loginError(options.loginError)
      return 'Открывать WirePilot после входа в твою учётную запись.'
    }
    if (needsAdmin) return message('startup_admin')
    if (options?.scheduled)
      return 'Планировщик запустит эту версию через 10 секунд после входа, с правами администратора без повторного запроса UAC.'
    if (options?.loginError) return message(options.loginError)
    if (options?.otherCopy)
      return 'При входе запускается другая копия WirePilot. Включи, чтобы заменить её этой версией.'
    if (!options) return 'Проверяю автозагрузку…'
    if (options.login) return 'Обычная автозагрузка из текущей папки. После переноса папки включи её заново.'
    return canSchedule
      ? 'Выбери обычный запуск или автозагрузку с правами администратора без повторного запроса UAC.'
      : 'Обычная автозагрузка для твоей учётной записи. Для запуска без запроса UAC открой WirePilot от имени администратора.'
  }
  return (
    <>
      <div className="option">
        <span>
          {autoLabel}
          <small>
            {p.hasVpn && 'Сначала рабочий VPN (' + vpn + '), если он настроен. Затем '}
            {p.hasInterception
              ? p.hasVpn
                ? 'включённые на обзоре прокси и перехват.'
                : 'Запускать включённые на обзоре прокси и перехват.'
              : p.hasVpn
                ? 'включённый на обзоре локальный прокси.'
                : 'Запускать локальный прокси, если он включён на обзоре.'}{' '}
            Паузы провайдеров сохраняются. Изменение действует со следующего запуска WirePilot.
          </small>
          {legacy && (
            <small>
              {p.hasVpn
                ? 'Пока действует прежний режим без автоподключения VPN.'
                : 'Пока действует прежний режим подключения.'}{' '}
              <button className="text-btn" disabled={locked} onClick={() => p.setAutoConnect(false)}>
                Запускать без подключений
              </button>
            </small>
          )}
        </span>
        <Switch
          label={autoLabel}
          value={p.config.autoConnect === true}
          disabled={locked}
          toggle={() => p.setAutoConnect(!p.config.autoConnect)}
        />
      </div>
      {p.hasLogin && (
        <div className="option">
          <span>
            {loginLabel}
            <small>{loginNote()}</small>
            {!p.mac && options?.taskError && <small className="warn">{message(options.taskError)}</small>}
            {options?.login && !options.scheduled && canSchedule && !options.loginError && (
              <button
                type="button"
                className="text-btn"
                disabled={busy}
                onClick={() => {
                  setError('')
                  setDialog(true)
                }}
              >
                Перейти на запуск без запроса UAC
              </button>
            )}
          </span>
          <Switch
            label={loginLabel}
            value={!!options?.login}
            disabled={
              !options ||
              !!needsAdmin ||
              (!!options.loginError && !options.scheduled) ||
              (!!options.taskError && !options.login) ||
              busy
            }
            toggle={chooseLogin}
          />
        </div>
      )}
      {!p.mac && (
        <div className="option">
          <span>
            Запрашивать права администратора при запуске
            <small>
              Для ручного запуска и обычной автозагрузки. Без повышения прав доступен локальный прокси.
              OpenConnect и перехват требуют прав администратора.
            </small>
          </span>
          <Switch
            label="Запрашивать права администратора при запуске"
            value={!!options?.askAdmin}
            disabled={!options || busy}
            toggle={() => void toggle('askAdmin')}
          />
        </div>
      )}
      {dialog && (
        <Modal title="Как запускать WirePilot?" close={() => !busy && setDialog(false)}>
          <p className="explain">
            Для запуска без запроса UAC WirePilot установит проверенную копию этой версии в Program Files и
            создаст задачу Windows. Через 10 секунд после входа в твою учётную запись она откроет WirePilot с
            правами администратора. Пароль не нужен. При отключении автозагрузки задача удалится, файлы
            останутся.
          </p>
          {!options?.login && !options?.otherTask && (
            <p className="explain">Обычный запуск использует текущую папку и настройку запроса прав.</p>
          )}
          {error && (
            <p role="alert" className="warn">
              {error}
            </p>
          )}
          <footer>
            <button className="secondary" disabled={busy} onClick={() => setDialog(false)}>
              Отмена
            </button>
            {!options?.login && !options?.otherTask && (
              <button className="secondary" disabled={busy} onClick={() => void toggle('login')}>
                Обычный запуск
              </button>
            )}
            <button className="primary" disabled={busy} onClick={() => void toggle('login', true)}>
              Без запроса UAC
            </button>
          </footer>
        </Modal>
      )}
      {!dialog && error && (
        <div className="notice warning" role="alert">
          {error}
        </div>
      )}
    </>
  )
}
