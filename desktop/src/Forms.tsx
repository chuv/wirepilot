import { t, quote } from './i18n.ts'
import { useEffect, useId, useRef, useState, type ReactNode } from 'react'
import { Check, Copy, ChevronDown, Trash2, X, Waypoints, Plug, FileCode2 } from 'lucide-react'
import { countries, nextId, providerError, kindLabels, countryName, dnsMode, autoDnsHint } from './model'
import type { Country, Provider, TargetKind } from './model'
import { sameOptions } from './routing'
import { problem, type Pilot } from './usePilot'

type Close = { close: () => void }
export function Modal({ title, children, close }: { title: string; children: ReactNode } & Close) {
  const heading = useId()
  const dialog = useRef<HTMLDialogElement>(null)
  useEffect(() => {
    const d = dialog.current!
    d.showModal()
    d.querySelector<HTMLInputElement>('[data-focus]')?.focus()
    return () => d.close()
  }, [])
  return (
    <dialog
      ref={dialog}
      onCancel={(e) => {
        e.preventDefault()
        close()
      }}
      aria-labelledby={heading}
      onClick={(e) => {
        if (e.target === dialog.current) close()
      }}
    >
      <div className="dialog-core">
        <header>
          <h2 id={heading}>{title}</h2>
          <button className="icon-btn" aria-label={t('Закрыть')} onClick={close}>
            <X size={20} />
          </button>
        </header>
        {children}
      </div>
    </dialog>
  )
}

export function CopyButton({ text, p }: { text: string; p: Pilot }) {
  const [copied, setCopied] = useState(false)
  const timer = useRef<number>(0)
  useEffect(() => () => clearTimeout(timer.current), [])
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(text)
      setCopied(true)
      clearTimeout(timer.current)
      timer.current = window.setTimeout(() => setCopied(false), 1800)
    } catch {
      p.notify(t('Скопируй адрес вручную:') + ' ' + text, true)
    }
  }
  return (
    <button
      className="icon-btn copy"
      onClick={copy}
      aria-label={t('Скопировать') + ' ' + text}
      title={copied ? t('Скопировано') : t('Скопировать адрес')}
    >
      {copied ? <Check size={18} /> : <Copy size={18} />}
    </button>
  )
}

export function Switch({
  value,
  label,
  toggle,
  disabled = false,
}: {
  value: boolean
  label: string
  toggle: () => void
  disabled?: boolean
}) {
  return (
    <button
      type="button"
      className="switch"
      role="switch"
      aria-checked={value}
      aria-label={label}
      title={label}
      disabled={disabled}
      onClick={toggle}
    >
      <span />
    </button>
  )
}

export function Question({
  title,
  body,
  ok,
  danger,
  confirm,
  close,
}: {
  title: string
  body: string
  ok: string
  danger?: boolean
  confirm: () => void | Promise<void>
} & Close) {
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  async function submit() {
    if (busy) return
    setBusy(true)
    setError('')
    try {
      await confirm()
      close()
    } catch (e) {
      setBusy(false)
      setError(problem(e))
    }
  }
  return (
    <Modal
      title={title}
      close={() => {
        if (!busy) close()
      }}
    >
      <p className="explain">{body}</p>
      {error && (
        <p className="warn" role="alert">
          {error}
        </p>
      )}
      <footer>
        <button className="secondary" disabled={busy} onClick={close}>
          {t('Отмена')}
        </button>
        <button className={danger ? 'danger' : 'primary'} disabled={busy} onClick={() => void submit()}>
          {ok}
        </button>
      </footer>
    </Modal>
  )
}

export function ProviderForm({
  pilot: p,
  item,
  close,
  back,
  editConfig,
}: { pilot: Pilot; item?: Provider; back?: () => void; editConfig?: () => void } & Close) {
  const { config: c } = p
  const [form, setForm] = useState<Provider>(
    item ?? {
      id: nextId(c.providers),
      title: '',
      source: t('Вручную'),
      country: 'local',
      selected: 0,
    },
  )
  const [error, setError] = useState('')
  const [deleting, setDeleting] = useState(false)
  const promoted = c.route[0] === item?.id ? c.providers.find((x) => x.id === c.route[1]) : undefined
  const set = (diff: Partial<Provider>) => {
    setForm({ ...form, ...diff })
    setError('')
  }
  const [saving, setSaving] = useState(false)
  const save = async () => {
    if (saving || p.busy) return
    const clean = { ...form, title: form.title.trim() }
    const e = providerError(clean, c.providers)
    if (e) {
      setError(e)
      return
    }
    try {
      setSaving(true)
      if (p.desktop && item && !sameOptions(clean, item)) {
        await p.replaceProvider(clean)
      } else {
        p.changeProvider(clean)
      }
      close()
    } catch (e) {
      setError(problem(e))
      setSaving(false)
    }
  }
  if (deleting && item)
    return (
      <Question
        title={t('Удалить провайдера?')}
        body={
          quote(item.title) +
          ' ' +
          t('и его локальная копия будут удалены с этого устройства.') +
          ' ' +
          (c.route[0] === item.id
            ? promoted
              ? t('Основным станет') + ' ' + quote(promoted.title) + '. '
              : t('Основного провайдера нужно будет выбрать заново.') + ' '
            : '') +
          t('Правила приложений сохранятся.')
        }
        ok={t('Удалить')}
        danger
        close={() => setDeleting(false)}
        confirm={async () => {
          await p.removeProvider(form.id)
          close()
        }}
      />
    )
  return (
    <Modal
      title={item ? t('Настройки провайдера') : t('Новый провайдер')}
      close={() => {
        if (!saving) close()
      }}
    >
      <p className="explain">
        {p.mode === 'demo'
          ? t('В демо используй вымышленные названия.')
          : item?.sourceId
            ? (p.mac
                ? t('Профиль зашифрован. Ключ хранится в Связке ключей macOS.')
                : t('WirePilot хранит зашифрованную копию для твоей учётной записи Windows.')) +
              (item.servers
                ? ' ' + t('Серверов в списке —') + ' ' + item.servers + '.'
                : ' ' + t('Подписка ещё не загружена.'))
            : t('Параметры сохранятся как план. Сетевые подключения здесь отключены.')}
      </p>
      {item && p.activeSource(item.id) && (
        <p className="explain warn">
          {t('Для удаления выбери другого провайдера или поставь этого на паузу.')}
        </p>
      )}
      <form
        onSubmit={(e) => {
          e.preventDefault()
          void save()
        }}
      >
        <label>
          {t('Название')}
          <input
            data-focus
            required
            maxLength={42}
            value={form.title}
            placeholder={t('Например, Основной сервер')}
            onChange={(e) => set({ title: e.target.value })}
          />
        </label>
        <div className="fields">
          <label>
            {t('Источник')}
            <input value={item?.kind ? kindLabels[item.kind] : form.source} readOnly />
          </label>
          {item?.servers ? (
            <label>
              {t('Выбранная страна')}
              <input
                value={item.country === 'local' ? t('Не указана') : countryName(item.country)}
                readOnly
              />
            </label>
          ) : (
            <label>
              {t('Локация')}
              <select value={form.country} onChange={(e) => set({ country: e.target.value as Country })}>
                {Object.entries(countries).map(([v, name]) => (
                  <option key={v} value={v}>
                    {name}
                  </option>
                ))}
              </select>
            </label>
          )}
        </div>
        {p.desktop && !!item?.servers && (
          <div className="provider-options">
            <label>
              {t('DNS для адреса VPN-сервера')}
              <select
                disabled={saving}
                value={dnsMode(form)}
                onChange={(e) =>
                  set({ secureDns: e.target.value === 'https', systemDns: e.target.value === 'system' })
                }
              >
                <option value="auto">{t('Автоматически')}</option>
                <option value="system">{t('Только системный')}</option>
                <option value="https">{t('Cloudflare по HTTPS')}</option>
              </select>
            </label>
            <small>
              {form.secureDns
                ? t('WirePilot отправит Cloudflare публичное имя VPN-сервера до подключения.')
                : form.systemDns
                  ? t('WirePilot использует только системный DNS для имени VPN-сервера.')
                  : autoDnsHint()}
            </small>
          </div>
        )}
        {editConfig && p.desktop && item?.sourceId && (
          <button type="button" disabled={saving} className="secondary" onClick={editConfig}>
            <FileCode2 size={16} />
            {t('Конфигурация')}
          </button>
        )}
        {error && <p role="alert">{error}</p>}
        <footer>
          {item && (
            <button
              title={t('Удалить провайдера')}
              aria-label={t('Удалить провайдера')}
              disabled={saving || p.activeSource(item.id)}
              type="button"
              className="icon-btn delete"
              onClick={() => setDeleting(true)}
            >
              <Trash2 size={18} />
            </button>
          )}
          <button type="button" disabled={saving} className="secondary" onClick={back ?? close}>
            {back ? t('Назад') : t('Отмена')}
          </button>
          <button type="submit" disabled={saving || !!p.busy} className="primary">
            {saving ? t('Сохраняю…') : item ? t('Сохранить') : t('Добавить провайдера')}
          </button>
        </footer>
      </form>
    </Modal>
  )
}

export function Target({
  value,
  onChange,
  disabled = false,
  compact = false,
  label = t('Выход'),
}: {
  value: TargetKind
  onChange: (v: TargetKind) => void
  disabled?: boolean
  compact?: boolean
  label?: string
}) {
  return (
    <div className={'target' + (compact ? ' compact' : '')}>
      {value === 'proxy' ? <Plug className="on" size={16} /> : <Waypoints size={17} />}
      <span>{value === 'proxy' ? t('Через прокси') : t('Напрямую')}</span>
      <ChevronDown size={15} />
      <select
        aria-label={label}
        disabled={disabled}
        value={value}
        onChange={(e) => onChange(e.target.value as TargetKind)}
      >
        <option value="proxy">{t('Через прокси')}</option>
        <option value="direct">{t('Напрямую')}</option>
      </select>
    </div>
  )
}
