import { type Message, t, language } from './i18n.ts'
import { useEffect, useEffectEvent, useLayoutEffect, useRef, useState } from 'react'
import { invoke } from '@tauri-apps/api/core'
import { ArrowDownToLine, CircleCheck, RefreshCw } from 'lucide-react'
import { version } from '../package.json'
import { Switch } from './Forms'
import type { Environment, Mode } from './model'
import { newerRelease, type Release } from './updatePolicy'

type Offer = Release & { ready: boolean }
type Action = 'check' | 'download' | 'install'
const interval = 6 * 60 * 60 * 1000
const messages: Record<string, Message> = {
  update_offline: 'Нет связи с GitHub. Проверь подключение и повтори попытку.',
  update_invalid: 'Не удалось проверить подлинность обновления. Установка заблокирована.',
  update_busy: 'Дождись завершения текущей операции.',
  update_unavailable: 'Обновление недоступно для этой сборки.',
  update_install: 'Не удалось запустить установщик. Проверь права и повтори попытку.',
  update_storage: 'Не удалось сохранить обновление. Проверь свободное место и права на запись.',
  update_stale: 'Версия изменилась. Проверь обновления ещё раз.',
}

function preference(name: string) {
  try {
    return localStorage.getItem('wirepilot.updates.' + name) !== 'off'
  } catch {
    return false
  }
}

export function useUpdates(env: Environment, mode: Mode) {
  const enabled = env.native && mode === 'monitor' && env.updates === true
  const [prefs, setPrefs] = useState(() => ({
    check: enabled && preference('check'),
    download: enabled && preference('download'),
  }))
  const [saved, setSaved] = useState(true)
  const [offer, setOffer] = useState<Offer | null>(null)
  const [current, setCurrent] = useState(false)
  const [error, setError] = useState('')
  const [action, setAction] = useState<Action | null>(null)
  const active = useRef(false)
  const busy = useRef(false)
  const settings = useRef(prefs)
  function toggle(key: keyof typeof prefs) {
    const next = { ...prefs, [key]: !prefs[key] }
    settings.current = next
    setPrefs(next)
    try {
      localStorage.setItem('wirepilot.updates.' + key, next[key] ? 'on' : 'off')
      setSaved(true)
    } catch {
      setSaved(false)
    }
  }

  // Shell is keyed by mode. A late check must never start another native
  // command after switching to the demo or after opting out of downloads.
  useLayoutEffect(() => {
    active.current = enabled
    return () => {
      active.current = false
    }
  }, [enabled])

  async function run(task: Action, automatic = false) {
    if (!active.current || busy.current) return
    busy.current = true
    setAction(task)
    setError('')
    let exiting = false
    try {
      if (task === 'install') {
        if (!offer?.ready) return
        // Native code asks for explicit confirmation before stopping services.
        await invoke('install_update', { version: offer.version })
        exiting = true
        return
      }
      let candidate = offer
      if (task === 'check') {
        const release = newerRelease(await invoke('check_update'), version)
        if (!active.current) return
        setCurrent(!release)
        if (!release) {
          setOffer(null)
          return
        }
        if (offer?.ready && offer.version === release.version && offer.size === release.size) return
        candidate = { ...release, ready: false }
        setOffer(candidate)
        if (!settings.current.download || (automatic && !settings.current.check)) return
      }
      if (!candidate || candidate.ready) return
      setAction('download')
      await invoke('download_update', { version: candidate.version })
      if (active.current) setOffer({ ...candidate, ready: true })
    } catch (e) {
      if (!active.current) return
      const code = e instanceof Error ? e.message : String(e)
      if (code === 'update_cancelled') return
      setCurrent(false)
      if (code === 'update_stale' || code === 'update_invalid' || code === 'update_unavailable')
        setOffer(null)
      setError(
        Object.hasOwn(messages, code)
          ? t(messages[code])
          : t('Не удалось обновить WirePilot. Повтори попытку.'),
      )
    } finally {
      if (!exiting) {
        busy.current = false
        if (active.current) setAction(null)
      }
    }
  }

  const check = useEffectEvent(() => {
    if (settings.current.check) void run('check', true)
  })
  useEffect(() => {
    if (!enabled || !prefs.check) return
    check()
    const timer = window.setInterval(check, interval)
    return () => window.clearInterval(timer)
  }, [enabled, prefs.check])

  return enabled
    ? { prefs, toggle, saved, offer, current, action, error, run, mac: env.platform === 'macos' }
    : null
}

type Updater = NonNullable<ReturnType<typeof useUpdates>>

export function UpdateNotice({ offer, show }: { offer: Offer; show: () => void }) {
  return (
    <div className="notice update-notice" role="status">
      {offer.ready ? <CircleCheck size={18} /> : <ArrowDownToLine size={18} />}
      <span>
        {offer.ready ? t('Готово к установке') : t('Доступно обновление')} · WirePilot {offer.version}
      </span>
      <button className="secondary" onClick={show}>
        {t('Обновления')}
      </button>
    </div>
  )
}

export function Updates({ updates, blocked }: { updates: Updater; blocked: boolean }) {
  const { prefs, toggle, saved, offer, current, action, error, run } = updates
  const status =
    action === 'check'
      ? t('Проверяю обновления…')
      : action === 'download'
        ? t('Скачиваю и проверяю обновление…')
        : action === 'install'
          ? t('Запускаю установщик…')
          : current
            ? t('Новых стабильных версий нет.')
            : t('Стабильные версии с GitHub Releases.')
  return (
    <section className="panel settings updates" aria-label={t('Обновления')}>
      <div className="panel-title">
        <h2>{t('Обновления')}</h2>
        <button className="secondary" disabled={!!action} onClick={() => void run('check')}>
          <RefreshCw size={15} />
          {' ' + t('Проверить')}
        </button>
      </div>
      <div className="option" role="status">
        <span>
          {t('Установлена версия') + ' '}
          {version}
          <small>{status}</small>
          {error && <small className="warn">{error}</small>}
        </span>
      </div>
      {offer && (
        <div className="option update-offer">
          <span>
            WirePilot {offer.version} ·{' '}
            {(offer.size / 1048576).toLocaleString(language, { maximumFractionDigits: 1 })}
            {' ' + t('МБ')}
            <small>
              {offer.ready
                ? t(
                    'Подпись проверена. После подтверждения WirePilot отключит прокси, перехват и встроенный VPN. Приложение закроется, и откроется мастер установки.',
                  )
                : t('Перед установкой WirePilot проверит подпись обновления.')}
              {updates.mac && offer.ready && ' ' + t('После успешной установки WirePilot откроется снова.')}
            </small>
          </span>
          {offer.ready ? (
            <button className="primary" disabled={!!action || blocked} onClick={() => void run('install')}>
              {t('Установить…')}
            </button>
          ) : (
            <button className="primary" disabled={!!action} onClick={() => void run('download')}>
              {t('Скачать')}
            </button>
          )}
        </div>
      )}
      <div className="option">
        <span>
          {t('Проверять обновления автоматически')}
          <small>{t('При запуске и каждые 6 часов.')}</small>
        </span>
        <Switch
          label={t('Проверять обновления автоматически')}
          value={prefs.check}
          toggle={() => toggle('check')}
        />
      </div>
      <div className="option">
        <span>
          {t('Скачивать обновления в фоне')}
          <small>{t('WirePilot скачает новую версию сам. Установка только после подтверждения.')}</small>
          {!saved && (
            <small className="warn">{t('Настройка действует только до закрытия приложения.')}</small>
          )}
        </span>
        <Switch
          label={t('Скачивать обновления в фоне')}
          value={prefs.download}
          toggle={() => toggle('download')}
        />
      </div>
    </section>
  )
}
