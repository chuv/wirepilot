import { useEffect, useRef, useState, type ReactNode } from 'react'
import { Check, Copy, ChevronDown, Trash2, X, Waypoints, Plug, FileCode2 } from 'lucide-react'
import { countries, nextId, providerError, kindLabels, countryName, dnsMode, AUTO_DNS_HINT } from './model'
import type { Country, Provider, TargetKind } from './model'
import { sameOptions } from './routing'
import { problem, type Pilot } from './usePilot'

type Close = { close: () => void }
export function Modal({ title, children, close }: { title: string; children: ReactNode } & Close) {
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
      aria-labelledby="modal-heading"
      onClick={(e) => {
        if (e.target === dialog.current) close()
      }}
    >
      <div className="dialog-core">
        <header>
          <h2 id="modal-heading">{title}</h2>
          <button className="icon-btn" aria-label="Закрыть" onClick={close}>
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
      p.notify('Скопируй адрес вручную: ' + text, true)
    }
  }
  return (
    <button
      className="icon-btn copy"
      onClick={copy}
      aria-label={'Скопировать ' + text}
      title={copied ? 'Скопировано' : 'Скопировать адрес'}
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
          Отмена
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
      source: 'Вручную',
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
        title="Удалить провайдера?"
        body={
          '«' +
          item.title +
          '» и его локальная копия будут удалены с этого устройства. ' +
          (c.route[0] === item.id
            ? promoted
              ? 'Основным станет «' + promoted.title + '». '
              : 'Основного провайдера нужно будет выбрать заново. '
            : '') +
          'Правила приложений сохранятся.'
        }
        ok="Удалить"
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
      title={item ? 'Настройки провайдера' : 'Новый провайдер'}
      close={() => {
        if (!saving) close()
      }}
    >
      <p className="explain">
        {p.mode === 'demo'
          ? 'В демо используй вымышленные названия.'
          : item?.sourceId
            ? (p.mac
                ? 'Профиль зашифрован. Ключ хранится в Связке ключей macOS.'
                : 'WirePilot хранит зашифрованную копию для твоей учётной записи Windows.') +
              (item.servers ? ' Серверов в списке — ' + item.servers + '.' : ' Подписка ещё не загружена.')
            : 'Параметры сохранятся как план. Сетевые подключения здесь отключены.'}
      </p>
      {item && p.activeSource(item.id) && (
        <p className="explain warn">
          Для удаления выбери другого провайдера или отключи{' '}
          {p.hasInterception ? 'прокси и перехват' : 'прокси'}.
        </p>
      )}
      <form
        onSubmit={(e) => {
          e.preventDefault()
          void save()
        }}
      >
        <label>
          Название
          <input
            data-focus
            required
            maxLength={42}
            value={form.title}
            placeholder="Например, Основной сервер"
            onChange={(e) => set({ title: e.target.value })}
          />
        </label>
        <div className="fields">
          <label>
            Источник
            <input value={item?.kind ? kindLabels[item.kind] : form.source} readOnly />
          </label>
          {item?.servers ? (
            <label>
              Выбранная страна
              <input value={item.country === 'local' ? 'Не указана' : countryName(item.country)} readOnly />
            </label>
          ) : (
            <label>
              Локация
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
              DNS для адреса VPN-сервера
              <select
                disabled={saving}
                value={dnsMode(form)}
                onChange={(e) =>
                  set({ secureDns: e.target.value === 'https', systemDns: e.target.value === 'system' })
                }
              >
                <option value="auto">Автоматически</option>
                <option value="system">Только системный</option>
                <option value="https">Cloudflare по HTTPS</option>
              </select>
            </label>
            <small>
              {form.secureDns
                ? 'WirePilot отправит Cloudflare публичное имя VPN-сервера до подключения.'
                : form.systemDns
                  ? 'WirePilot использует только системный DNS для имени VPN-сервера.'
                  : AUTO_DNS_HINT}
            </small>
          </div>
        )}
        {editConfig && p.desktop && item?.sourceId && (
          <button type="button" disabled={saving} className="secondary" onClick={editConfig}>
            <FileCode2 size={16} />
            Конфигурация
          </button>
        )}
        {error && <p role="alert">{error}</p>}
        <footer>
          {item && (
            <button
              title="Удалить провайдера"
              aria-label="Удалить провайдера"
              disabled={saving || p.activeSource(item.id)}
              type="button"
              className="icon-btn delete"
              onClick={() => setDeleting(true)}
            >
              <Trash2 size={18} />
            </button>
          )}
          <button type="button" disabled={saving} className="secondary" onClick={back ?? close}>
            {back ? 'Назад' : 'Отмена'}
          </button>
          <button type="submit" disabled={saving || !!p.busy} className="primary">
            {saving ? 'Сохраняю…' : item ? 'Сохранить' : 'Добавить провайдера'}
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
  label = 'Выход',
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
      <span>{value === 'proxy' ? 'Через прокси' : 'Напрямую'}</span>
      <ChevronDown size={15} />
      <select
        aria-label={label}
        disabled={disabled}
        value={value}
        onChange={(e) => onChange(e.target.value as TargetKind)}
      >
        <option value="proxy">Через прокси</option>
        <option value="direct">Напрямую</option>
      </select>
    </div>
  )
}
