import { t, language } from './i18n.ts'
import { useEffect, useRef, useState } from 'react'
import { invoke } from '@tauri-apps/api/core'
import { Eye, EyeOff, KeyRound, RefreshCw, Save } from 'lucide-react'
import { Modal } from './Forms'
import { serverList } from './Servers'
import { useImportReview } from './ImportReview'
import type { Provider, SourceKind } from './model'
import { problem, type Pilot } from './usePilot'
import './providerDetails.css'

type Quota = Pick<Provider, 'upload' | 'download' | 'total' | 'expire' | 'skipped' | 'skip_reasons'>
export interface Stored extends Quota {
  id: string
  kind: SourceKind
  servers?: number
  origin?: string
  title?: string
  tunnel?: string
  plain_vless?: boolean
  device_required?: boolean
  interval_hours?: number
  refreshed_at?: number
}

function counter(value?: number) {
  return value !== undefined && Number.isSafeInteger(value) && value >= 0 ? value : undefined
}

// Explicit projection. A source may acquire sensitive fields in future versions.
export function quota(value: Quota): Quota {
  const reasons = value.skip_reasons
  return {
    upload: counter(value.upload),
    download: counter(value.download),
    total: counter(value.total),
    expire: counter(value.expire),
    skipped: counter(value.skipped),
    skip_reasons: reasons
      ? {
          duplicates: counter(reasons.duplicates) ?? 0,
          notices: counter(reasons.notices) ?? 0,
          unsupported: counter(reasons.unsupported) ?? 0,
          invalid: counter(reasons.invalid) ?? 0,
        }
      : undefined,
  }
}

export function skippedInfo(value: Quota) {
  const { skipped, skip_reasons: reasons } = quota(value)
  if (!skipped) return ''
  if (!reasons) return t('Пропущено серверов —') + ' ' + skipped
  const details = [
    [t('Повторы'), reasons.duplicates],
    [t('Сообщения провайдера'), reasons.notices],
    [t('Не поддерживаются'), reasons.unsupported],
    [t('Ошибки формата'), reasons.invalid],
  ] as const
  return [
    t('Пропущено записей') + ' ' + skipped,
    ...details.filter(([, count]) => count).map(([name, count]) => name + ' ' + count),
  ].join(' · ')
}

const formats = {
  ru: new Intl.NumberFormat('ru', { maximumFractionDigits: 2 }),
  en: new Intl.NumberFormat('en', { maximumFractionDigits: 2 }),
}

export function bytes(value: number) {
  const units = [t('Б'), t('КБ'), t('МБ'), t('ГБ'), t('ТБ'), t('ПБ')]
  let i = 0
  while (value >= 1024 && i < units.length - 1) {
    i++
    value /= 1024
  }
  return formats[language].format(value) + ' ' + units[i]
}

export function SubscriptionInfo({ item }: { item: Provider }) {
  const [saved, setSaved] = useState<Stored>()
  useEffect(() => {
    const id = item.sourceId
    if (!id) return
    let active = true
    void invoke<Stored>('source_metadata', { id })
      .then((data) => {
        if (active && data.id === id) setSaved(data)
      })
      .catch(() => {
        /* The saved summary remains available if a copy is offline. */
      })
    return () => {
      active = false
    }
  }, [item.sourceId])
  const { upload, download, total, expire, skipped } =
    saved && saved.id === item.sourceId ? quota(saved) : quota(item)
  const used = upload === undefined && download === undefined ? undefined : (upload ?? 0) + (download ?? 0)
  const end = expire && expire <= 8_640_000_000_000 ? new Date(expire * 1000) : undefined
  const expired = !!end && end.getTime() <= Date.now()
  const parts: string[] = []
  if (end) parts.push((expired ? t('Истекла') + ' ' : t('До') + ' ') + end.toLocaleDateString(language))
  if (used !== undefined && (used > 0 || total))
    parts.push(
      (total ? '' : t('Использовано') + ' ') +
        bytes(used) +
        (total ? ' ' + t('из') + ' ' + bytes(total) : ''),
    )
  else if (total) parts.push(t('Лимит') + ' ' + bytes(total))
  if (skipped) parts.push(skippedInfo({ skipped, skip_reasons: item.skip_reasons }))
  if (saved && saved.id === item.sourceId && item.kind === 'subscription') {
    const updated = counter(saved.refreshed_at)
    if (updated && updated <= 8_640_000_000_000)
      parts.push(
        t('Обновлено') +
          ' ' +
          new Date(updated * 1000).toLocaleString(language, { dateStyle: 'short', timeStyle: 'short' }),
      )
    const hours = counter(saved.interval_hours)
    if (hours) parts.push(t('Интервал у провайдера —') + ' ' + hours + (' ' + t('ч')))
  }
  if (!parts.length) return null
  const warning = expired || !!skipped || !!(total && used !== undefined && used >= total)
  const label = parts.join(' · ')
  return (
    <small className={'subscription-info' + (warning ? ' warn' : '')} title={label}>
      {label}
      {!!total && used !== undefined && (
        <progress value={Math.min(used, total)} max={total} aria-label={t('Расход трафика')} />
      )}
    </small>
  )
}

type Props = { p: Pilot; item: Provider; close: () => void }
export function ConfigEditor({ p, item, close }: Props) {
  const review = useImportReview()
  // Keep the content in the editor only, outside React state, storage and logs.
  const field = useRef<HTMLTextAreaElement>(null)
  const [visible, show] = useState(false)
  const [dirty, mark] = useState(false)
  const [busy, wait] = useState<'load' | 'save' | 'refresh'>()
  const [error, fail] = useState('')
  const [confirm, ask] = useState<'discard' | 'refresh'>()
  const id = item.sourceId
  const active = p.activeSource(item.id)
  const locked = !!busy || !!p.busy || p.ciscoBusy || p.editingLocked
  useEffect(() => {
    const el = field.current
    return () => {
      if (el) el.value = ''
    }
  }, [])
  function clear() {
    if (field.current) field.current.value = ''
    show(false)
    mark(false)
    ask(undefined)
  }
  function dismiss() {
    if (busy) return
    if (dirty) {
      show(false)
      ask('discard')
      return
    }
    clear()
    close()
  }
  async function reveal() {
    if (busy || !id || !p.desktop) return
    if (dirty) {
      show(true)
      return
    }
    fail('')
    wait('load')
    try {
      const config = await invoke<string>('config_text', { id })
      if (!config?.trim()) throw Error('missing_nodes')
      if (field.current) field.current.value = config
      show(true)
    } catch (e) {
      fail(problem(e))
    } finally {
      wait(undefined)
    }
  }
  async function remove(source: string) {
    try {
      await invoke('remove_source', { id: source })
      return true
    } catch {
      return false
    }
  }
  async function apply(action: 'save' | 'refresh') {
    if (locked || !id || !p.desktop) return
    fail('')
    ask(undefined)
    wait(action)
    let created: string | undefined
    let skipped = ''
    try {
      if (action === 'save' && (!visible || !field.current?.value.trim())) throw Error('missing_nodes')
      if (action === 'save' && new TextEncoder().encode(field.current!.value).length > 2 * 1024 * 1024) {
        fail(t('Размер конфигурации превышает 2 МБ.'))
        wait(undefined)
        return
      }
      let stored =
        action === 'save'
          ? await invoke<Stored>('edit_config', { id, text: field.current!.value })
          : await invoke<Stored>('refresh_source', { id })
      if (action === 'refresh' && stored.device_required) stored = await review.register(stored, item.title)
      if (stored.id?.startsWith('preview:')) {
        await invoke('discard_source', { id: stored.id }).catch(() => {})
        throw Error('source_missing')
      }
      if (!stored.id || p.config.providers.some((x) => x.sourceId === stored.id)) throw Error('vault_failed')
      created = stored.id
      const next: Provider = {
        ...item,
        ...quota(stored),
        sourceId: stored.id,
        trafficId: item.trafficId ?? id,
        origin: stored.origin ?? item.origin,
        kind: stored.kind,
        servers: stored.servers,
        initialAlternatives: undefined,
      }
      const list = await serverList(next, false)
      if (!list.length || list.length !== stored.servers) throw Error('missing_nodes')
      const previous = item.servers
        ? await invoke<number | null>('match_node', {
            previous: id,
            selected: item.selected,
            current: stored.id,
          })
        : null
      const node = list.find((x) => x.index === previous) ?? list[0]
      if (item.servers && previous !== node.index && !(await review.ask(item.title, node)))
        throw Error('import_cancelled')
      next.selected = node.index
      next.country = node.country ?? 'local'
      skipped = skippedInfo(next)
      if (!(await p.replaceProvider(next))) {
        // The new copy is active in memory but the old one is still needed
        // by the saved startup plan. Keep both encrypted sources.
        clear()
        close()
        return
      }
    } catch (e) {
      fail(
        created && !(await remove(created))
          ? t('Не удалось удалить временную зашифрованную копию.')
          : e instanceof Error && e.message === 'import_cancelled'
            ? ''
            : problem(e),
      )
      wait(undefined)
      return
    }
    clear()
    const removed = await remove(id)
    if (!removed) p.notify(t('Изменения сохранены. Не удалось удалить старую зашифрованную копию.'), true)
    else if (skipped) p.notify(skipped, true)
    // Replacing a live provider already reports the connectivity check.
    else if (!active)
      p.notify(action === 'save' ? t('Локальная конфигурация сохранена') : t('Подписка обновлена'))
    close()
  }
  return (
    <Modal title={t('Конфигурация ·') + ' ' + item.title} close={dismiss}>
      <div className="config-editor">
        {review.dialog}
        <SubscriptionInfo item={item} />
        {!visible && (
          <div className="config-privacy">
            <KeyRound size={20} />
            <span>
              <b>{t('Конфигурация может содержать ключи и пароли')}</b>
              <small>
                {t('Открой её, только если никто не видит экран. Правки сохраняются на этом компьютере.')}
              </small>
            </span>
          </div>
        )}
        <textarea
          hidden={!visible}
          ref={field}
          disabled={!!busy}
          autoComplete="off"
          autoCorrect="off"
          spellCheck={false}
          autoCapitalize="off"
          translate="no"
          aria-label={t('Текст конфигурации')}
          onChange={() => mark(true)}
        />
        {visible && (
          <small>{t('Проверь изменения перед сохранением. Оригинал у провайдера останется прежним.')}</small>
        )}
        {!visible && dirty && !confirm && <small>{t('В редакторе есть несохранённые изменения.')}</small>}
        {active && (
          <small className="warn">
            {t('При сохранении или обновлении прокси переподключится. Открытые соединения могут прерваться.')}
          </small>
        )}
        {p.editingLocked && (
          <small className="warn">
            {t('Для изменения конфигурации')}{' '}
            {p.hasInterception ? t('восстанови перехват или заверши сессию.') : t('заверши сессию.')}
          </small>
        )}
        {error && (
          <small className="warn" role="alert">
            {error}
          </small>
        )}
        {confirm ? (
          <>
            <small className="warn">
              {confirm === 'refresh'
                ? t('Загрузить подписку заново? Локальные правки заменятся данными провайдера.')
                : t('Закрыть без сохранения изменений?')}
            </small>
            <footer>
              <button type="button" className="secondary" onClick={() => ask(undefined)}>
                {t('Отмена')}
              </button>
              {confirm === 'refresh' ? (
                <button
                  type="button"
                  className="primary"
                  disabled={locked}
                  onClick={() => void apply('refresh')}
                >
                  {t('Обновить')}
                </button>
              ) : (
                <button
                  type="button"
                  className="danger"
                  onClick={() => {
                    clear()
                    close()
                  }}
                >
                  {t('Закрыть без сохранения')}
                </button>
              )}
            </footer>
          </>
        ) : (
          <footer>
            {!visible && item.kind === 'subscription' && (
              <button type="button" className="secondary" disabled={locked} onClick={() => ask('refresh')}>
                <RefreshCw size={15} />
                {busy === 'refresh' ? t('Обновляю…') : t('Обновить подписку')}
              </button>
            )}
            {!visible ? (
              <button
                type="button"
                className="primary"
                disabled={!!busy || !id || !p.desktop}
                onClick={() => void reveal()}
              >
                <Eye size={16} />
                {busy === 'load' ? t('Читаю…') : t('Показать конфиг')}
              </button>
            ) : (
              <>
                <button
                  type="button"
                  className="secondary"
                  disabled={!!busy}
                  onClick={() => (dirty ? show(false) : clear())}
                >
                  <EyeOff size={16} />
                  {t('Скрыть')}
                </button>
                <button
                  type="button"
                  className="primary"
                  disabled={!dirty || locked}
                  onClick={() => void apply('save')}
                >
                  <Save size={16} />
                  {busy === 'save' ? t('Сохраняю…') : t('Сохранить локально')}
                </button>
              </>
            )}
          </footer>
        )}
      </div>
    </Modal>
  )
}
