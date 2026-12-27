import { t } from './i18n.ts'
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
      return t('Для автозапуска перенеси папку WirePilot в более короткий путь без знака %.')
    case 'startup_conflict':
      return t('В автозапуске Windows имя WirePilot уже занято другой командой.')
    case 'startup_admin':
      return t('Для настройки планировщика открой WirePilot от имени администратора.')
    case 'startup_install':
      return t('Не удалось проверить и установить комплект в Program Files. Проверь файлы и права на папку.')
    case 'startup_task_conflict':
      return t('В планировщике уже есть другая задача. WirePilot не будет её менять.')
    case 'startup_task_unavailable':
      return t('Планировщик Windows недоступен. Проверь права и службу планировщика.')
    default:
      return t('Настройки запуска недоступны. Проверь права и расположение WirePilot.exe.')
  }
}

export function Startup({ p }: { p: Pilot }) {
  const [options, setOptions] = useState<Options>()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [dialog, setDialog] = useState(false)
  const loginError = (code: unknown) =>
    p.mac
      ? t('Проверь разрешение WirePilot в разделе «Объекты входа и расширения» системных настроек macOS.')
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

  const locked = !!p.busy || p.ciscoBusy
  const vpn = p.vpnClient === 'openconnect' ? 'OpenConnect' : 'Cisco'
  const canSchedule = !p.mac && options?.scheduled !== undefined && p.env.admin
  const needsAdmin = !p.mac && !p.env.admin && (options?.scheduled || options?.otherTask)
  const loginLabel = p.mac ? t('Запускать при входе в macOS') : t('Запускать при входе в Windows')
  const autoLabel = t('Подключать рабочий VPN при запуске')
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
      return t('Открывать WirePilot после входа в твою учётную запись.')
    }
    if (needsAdmin) return message('startup_admin')
    if (options?.scheduled)
      return t(
        'Планировщик запустит эту версию через 10 секунд после входа, с правами администратора без повторного запроса UAC.',
      )
    if (options?.loginError) return message(options.loginError)
    if (options?.otherCopy)
      return t('При входе запускается другая копия WirePilot. Включи, чтобы заменить её этой версией.')
    if (!options) return t('Проверяю автозагрузку…')
    if (options.login)
      return t('Обычная автозагрузка из текущей папки. После переноса папки включи её заново.')
    return canSchedule
      ? t('Выбери обычный запуск или автозагрузку с правами администратора без повторного запроса UAC.')
      : t(
          'Обычная автозагрузка для твоей учётной записи. Для запуска без запроса UAC открой WirePilot от имени администратора.',
        )
  }
  return (
    <>
      {p.hasVpn && (
        <div className="option">
          <span>
            {autoLabel}
            <small>
              {t('Если') + ' '}
              {vpn}
              {' ' +
                t(
                  'настроен, WirePilot сначала подключит его, затем проверит сервер прокси. Настройка действует со следующего запуска.',
                )}
            </small>
          </span>
          <Switch
            label={autoLabel}
            value={p.config.autoConnect === true}
            disabled={locked}
            toggle={() => p.setAutoConnect(p.config.autoConnect ? undefined : true)}
          />
        </div>
      )}
      {p.config.autoConnect === false && (
        <div className="option">
          <span>
            {t('Запуск без подключений')}
            <small>
              {t(
                'Сохранена прежняя настройка. Можно вернуть автоматическое подключение прокси при запуске WirePilot без запуска VPN.',
              )}
            </small>
          </span>
          <button className="secondary" disabled={locked} onClick={() => p.setAutoConnect(undefined)}>
            {t('Вернуть автоподключение')}
          </button>
        </div>
      )}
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
                {t('Перейти на запуск без запроса UAC')}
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
            {t('Запрашивать права администратора при запуске')}
            <small>
              {t(
                'Для ручного запуска и обычной автозагрузки. Без повышения прав доступен локальный прокси. OpenConnect и перехват требуют прав администратора.',
              )}
            </small>
          </span>
          <Switch
            label={t('Запрашивать права администратора при запуске')}
            value={!!options?.askAdmin}
            disabled={!options || busy}
            toggle={() => void toggle('askAdmin')}
          />
        </div>
      )}
      {dialog && (
        <Modal title={t('Как запускать WirePilot?')} close={() => !busy && setDialog(false)}>
          <p className="explain">
            {t(
              'Для запуска без запроса UAC WirePilot установит проверенную копию этой версии в Program Files и создаст задачу Windows. Через 10 секунд после входа в твою учётную запись она откроет WirePilot с правами администратора. Пароль не нужен. При отключении автозагрузки задача удалится, файлы останутся.',
            )}
          </p>
          {!options?.login && !options?.otherTask && (
            <p className="explain">
              {t('Обычный запуск использует текущую папку и настройку запроса прав.')}
            </p>
          )}
          {error && (
            <p role="alert" className="warn">
              {error}
            </p>
          )}
          <footer>
            <button className="secondary" disabled={busy} onClick={() => setDialog(false)}>
              {t('Отмена')}
            </button>
            {!options?.login && !options?.otherTask && (
              <button className="secondary" disabled={busy} onClick={() => void toggle('login')}>
                {t('Обычный запуск')}
              </button>
            )}
            <button className="primary" disabled={busy} onClick={() => void toggle('login', true)}>
              {t('Без запроса UAC')}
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
