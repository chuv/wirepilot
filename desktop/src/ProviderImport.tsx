import { t, quote, numbered } from './i18n.ts'
import { useEffect, useRef, useState } from 'react'
import { invoke } from '@tauri-apps/api/core'
import {
  ClipboardPaste,
  CloudDownload,
  FileUp,
  FolderOpen,
  Link2,
  MonitorDown,
  Server,
  SlidersHorizontal,
} from 'lucide-react'
import { serverList } from './Servers'
import { Modal, ProviderForm } from './Forms'
import { quota, skippedInfo, type Stored } from './ConfigEditor'
import { useImportReview } from './ImportReview'
import {
  kindLabels,
  nextId,
  autoDnsHint,
  dnsMode,
  serverCount,
  type Provider,
  type SourceKind,
} from './model'
import { type Pilot, problem } from './usePilot'

const MAX_SOURCE = 2 * 1024 * 1024
interface Source extends Stored {
  active?: boolean
  previous?: string
  provider: string
}
interface Discovery {
  sources: Source[]
  warnings: string[]
}
type Input = 'clipboard' | 'link'
interface Preview {
  from: Input
  value: Stored
}
interface Props {
  pilot: Pilot
  close: () => void
}

function sourceApp(source: Source) {
  return source.provider.replace(/ \d+$/, '')
}

function linkOnly(source: Stored) {
  return source.kind === 'subscription' && !source.servers
}

function isPng(file: Blob) {
  return file.type === 'image/png' || (file instanceof File && /\.png$/i.test(file.name))
}

function scrubOnDetach(input: HTMLInputElement | null) {
  if (input)
    return () => {
      input.value = ''
      input.removeAttribute('value')
    }
}

function isZip(file: Blob) {
  return (
    ['application/zip', 'application/x-zip-compressed'].includes(file.type) ||
    (file instanceof File && /\.zip$/i.test(file.name))
  )
}

// Binary inputs stay in memory and go straight to native validation.
function binaryData(file: Blob) {
  return new Promise<string>((resolve, reject) => {
    const reader = new FileReader()
    reader.onload = () => resolve(String(reader.result).split(',')[1])
    reader.onerror = () => reject(Error(isZip(file) ? 'invalid_archive' : 'invalid_qr'))
    reader.readAsDataURL(file)
  })
}

const samples: Source[] = [
  {
    id: 'demo1',
    kind: 'config',
    provider: 'Hiddify 1',
    get title() {
      return t('Пример сервера')
    },
    servers: 1,
    active: true,
    origin: 'a'.repeat(64),
  },
  {
    id: 'demo2',
    kind: 'subscription',
    provider: 'Hiddify 2',
    get title() {
      return t('Демо 1')
    },
    servers: 50,
    origin: 'b'.repeat(64),
  },
]

// Never use a URL, fragment or an arbitrary subscription label as a display name.
function demoKind(link: string): SourceKind {
  let parsed: URL
  try {
    parsed = new URL(link)
  } catch {
    throw Error('invalid_link')
  }
  if (!parsed.hostname || /[\s\\]/.test(link.split('#')[0])) throw Error('invalid_link')
  if (parsed.protocol === 'https:' && !parsed.username && !parsed.password) return 'subscription'
  if (['vmess:', 'ss:', 'hy2:', 'hysteria2:', 'tuic:', 'trojan:'].includes(parsed.protocol)) return 'config'
  if (parsed.protocol !== 'vless:') throw Error('unsupported_link')
  if (
    !parsed.username ||
    !parsed.port ||
    !['reality', 'tls'].includes(parsed.searchParams.get('security') ?? '')
  )
    throw Error('invalid_link')
  return 'vless'
}

export function ProviderImport({ pilot: p, close }: Props) {
  const review = useImportReview()
  const [manual, setManual] = useState(false)
  const file = useRef<HTMLInputElement>(null)
  const [pickedFile, chooseFile] = useState<Blob>()
  const [link, setLink] = useState('')
  const [discovery, setDiscovery] = useState<Discovery>()
  const [preview, setPreview] = useState<Preview>()
  const [acceptedPreview, setAcceptedPreview] = useState<string>()
  const needsConsent =
    (preview?.value.plain_vless || preview?.value.device_required) && acceptedPreview !== preview.value.id
  const pending = useRef<string>(undefined)
  function discard() {
    const id = pending.current
    pending.current = undefined
    if (id) void invoke('discard_source', { id }).catch(() => {})
  }
  useEffect(() => discard, [])
  const sources = discovery?.sources
  const [activity, setActivity] = useState<'find' | 'folder' | Input | 'found'>()
  const busy = activity !== undefined
  const [error, setError] = useState('')
  const demo = !p.env.native
  const searchLabel = p.mac
    ? t('Из приложений')
    : demo
      ? t('Найти на компьютере · демо')
      : t('Найти на компьютере')
  const { providers } = p.config
  const first = p.desktop && !providers.some((x) => x.servers)
  const [picked, setPicked] = useState<string[]>([])
  const existing = (s: Source) =>
    providers.find(
      (x) => (!!s.origin && x.origin === s.origin) || (!!s.previous && x.sourceId === s.previous),
    )
  const connected = (s: Source) => {
    const old = existing(s)
    return old && p.activeSource(old.id)
  }
  const eligible = (sources ?? []).filter((s) => !connected(s))
  const selected = eligible.filter((s) => picked.includes(s.id))
  const primary = !providers.length ? (selected.find((s) => s.active) ?? selected[0]) : undefined
  const full = providers.length >= 16
  const over = providers.length + selected.filter((s) => !existing(s)).length > 16
  function name(base: string, rows: Provider[]) {
    let title = base
    let i = 1
    while (rows.some((p) => p.title.toLowerCase() === title.toLowerCase())) {
      const suffix = ' (' + ++i + ')'
      title = base.slice(0, 42 - suffix.length).trimEnd() + suffix
    }
    return title
  }

  async function find(folder = false) {
    if (busy) return
    setActivity(folder ? 'folder' : 'find')
    setError('')
    try {
      const legacy = providers.filter((x) => x.sourceId && !x.origin).map((x) => x.sourceId)
      const result = demo
        ? samples
        : await invoke<Discovery | Source[] | null>('discover_sources', { legacy, folder })
      if (!result) return
      const scan = Array.isArray(result) ? { sources: result, warnings: [] } : result
      setDiscovery(scan)
      setPicked(scan.sources.filter((s) => !existing(s) && s.servers).map((s) => s.id))
    } catch (e) {
      setError(problem(e))
    } finally {
      setActivity(undefined)
    }
  }
  function pick(input: Blob) {
    setLink('')
    if (input.size > MAX_SOURCE || input.size === 0) {
      chooseFile(undefined)
      setError(t('Выбери непустой файл до 2 МБ.'))
      return
    }
    chooseFile(input)
    setError('')
  }
  async function single(from: Input): Promise<Stored> {
    if (from === 'clipboard' && !demo) return invoke('inspect_source', { text: null, png: null })
    let value = link
    if (pickedFile && from === 'link') {
      if (isZip(pickedFile))
        return invoke('inspect_source', { text: null, png: null, archive: await binaryData(pickedFile) })
      if (isPng(pickedFile))
        return invoke('inspect_source', { text: null, png: await binaryData(pickedFile) })
      value = await pickedFile.text()
    } else if (from === 'clipboard') {
      try {
        value = await navigator.clipboard.readText()
      } catch {
        throw Error('clipboard_unavailable')
      }
    }
    value = value.trim()
    if (!value || new TextEncoder().encode(value).length > MAX_SOURCE) throw Error('invalid_link')
    if (!demo) return invoke('inspect_source', { text: value, png: null })
    if (value.length > 8192 || /[\r\n]/.test(value) || /[\s\\]/.test(value.split('#')[0]))
      throw Error('invalid_link')
    const kind = demoKind(value)
    return { id: '', kind, servers: kind === 'subscription' ? undefined : 1 }
  }
  async function cleanup(ids: string[]) {
    const results = await Promise.allSettled(ids.map((id) => invoke('remove_source', { id })))
    return results.every((r) => r.status === 'fulfilled')
  }
  function sourceName(from: Input | 'found', kind: SourceKind, src?: Source, old?: Provider) {
    if (!p.mac && old && !/^Hiddify \d+$/i.test(old.source)) return old.source
    if (src) return sourceApp(src)
    if (kind === 'subscription') return 'HTTPS'
    if (from === 'link' && pickedFile && isPng(pickedFile)) return t('QR-код')
    if (from === 'link' && pickedFile instanceof File) return t('Из файла')
    return from === 'clipboard' || pickedFile ? t('Из буфера') : t('По ссылке')
  }
  async function add(from: Input | 'found') {
    if (busy || needsConsent || (from === 'found' ? !selected.length || over : full)) return
    setActivity(from)
    setError('')
    const created: string[] = [],
      replaced: string[] = []
    const next = providers.slice()
    let preferred = p.config.route[0]
    let position = 0
    const skipped: Provider[] = []
    try {
      let choices: { value: Stored; src?: Source }[]
      if (from === 'found') {
        choices = selected.map((src) => ({ value: src, src }))
      } else {
        const value = preview?.value ?? (await single(from))
        if (
          !demo &&
          !preview &&
          (value.kind === 'subscription' ||
            value.servers !== 1 ||
            value.skipped ||
            value.tunnel ||
            value.plain_vless)
        ) {
          pending.current = value.id
          setPreview({ from, value })
          setActivity(undefined)
          return
        }
        pending.current = undefined
        choices = [{ value }]
      }
      for (const { value, src } of choices) {
        position++
        const old = src && existing(src)
        let stored: Stored = demo
          ? value
          : await invoke('save_source', {
              source: value.id,
              ...(value.plain_vless && acceptedPreview === value.id ? { confirmPlain: true } : {}),
              ...(value.device_required && acceptedPreview === value.id ? { confirmDevice: true } : {}),
            })
        if (!demo && src && stored.device_required)
          stored = await review.register(stored, src.title ?? src.provider)
        if (!demo && stored.id?.startsWith('preview:')) {
          const device = stored.device_required && linkOnly(stored) && !value.device_required
          const plain = stored.plain_vless && stored.servers
          if (from === 'found' || !linkOnly(value) || (!device && !plain)) {
            await invoke('discard_source', { id: stored.id }).catch(() => {})
            throw Error('source_missing')
          }
          pending.current = stored.id
          setPreview({ from, value: stored })
          setActivity(undefined)
          return
        }
        if (!demo) {
          if (!stored.id || providers.some((x) => x.sourceId === stored.id) || created.includes(stored.id))
            throw Error('vault_failed')
          created.push(stored.id)
        }
        const base = src?.title || stored.title || src?.provider || stored.tunnel || kindLabels[stored.kind]
        const keepName =
          old &&
          !/^Hiddify \d+(?: \(\d+\))?$/i.test(old.title) &&
          !(p.mac && /^V2rayU \d+(?: \(\d+\))?$/i.test(old.title))
        const row: Provider = {
          id: old?.id ?? nextId(next),
          paused: stored.plain_vless ? true : old?.paused,
          secureDns: old?.secureDns,
          systemDns: old?.systemDns,
          title: keepName
            ? old.title
            : name(
                base,
                next.filter((x) => x.id !== old?.id),
              ),
          source: sourceName(from, stored.kind, src, old),
          country: 'local',
          kind: stored.kind,
          ...quota(stored),
          servers: stored.servers,
          origin: stored.origin,
          sourceId: demo ? undefined : stored.id,
          trafficId: old?.trafficId ?? old?.sourceId,
          selected: 0,
        }
        if (row.skipped) skipped.push(row)
        const list = await serverList(row, demo)
        if ((stored.servers ?? 0) !== list.length || (old?.servers && !list.length))
          throw Error('missing_nodes')
        if (old?.servers && list.length) {
          const index = demo
            ? old.selected
            : await invoke<number | null>('match_node', {
                previous: old.sourceId,
                selected: old.selected,
                current: stored.id,
              })
          if (index !== null && list[index]) row.selected = index
          else if (!(await review.ask(row.title, list[0]))) throw Error('import_cancelled')
        } else if (!demo && row.kind === 'subscription' && list.length > 1 && !stored.tunnel && !row.paused) {
          row.initialAlternatives = list.slice(1, 3).map((node) => node.country ?? 'local')
        }
        row.country = list[row.selected]?.country ?? 'local'
        if (src && src === primary) preferred = row.id
        if (old) {
          const index = next.indexOf(old)
          if (index < 0) throw Error('source_missing')
          next[index] = row
          if (old.sourceId) replaced.push(old.sourceId)
        } else next.push(row)
      }
      if (p.desktop && !providers.length && !next.find((x) => x.id === preferred)?.servers) {
        preferred = next.find((x) => x.servers)?.id ?? preferred
      }
      position = 0
      p.saveProviders(next, preferred || next[0].id)
    } catch (e) {
      // Saving consumes a preview even if downloading or writing the plan failed.
      setPreview(undefined)
      const source = position && from === 'found' ? selected[position - 1] : undefined
      if (!(await cleanup(created)))
        setError(t('План не записан. Не удалось убрать временную зашифрованную копию.'))
      else if (!(e instanceof Error && e.message === 'import_cancelled')) {
        setError(
          source
            ? t('Источник') + ' ' + numbered(sources!.indexOf(source) + 1) + ' · ' + problem(e)
            : problem(e),
        )
      }
      setActivity(undefined)
      return
    }
    const removed = await cleanup(replaced)
    if (!removed) p.notify(t('Провайдеры обновлены. Не удалось удалить старую зашифрованную копию.'), true)
    else if (preview?.value.plain_vless)
      p.notify(t('Провайдер добавлен на паузе. Включи его вручную в списке провайдеров.'))
    else if (skipped.length === 1) p.notify(skippedInfo(skipped[0]), true)
    else if (skipped.length)
      p.notify(
        t('Пропущено записей') + ' ' + skipped.reduce((sum, item) => sum + (item.skipped ?? 0), 0),
        true,
      )
    else if (p.desktop && from !== 'found' && !next[next.length - 1].servers)
      p.notify(t('Ссылка сохранена. Обнови подписку в конфигурации провайдера.'))
    else if (from === 'found') {
      const apps = [...new Set(selected.map(sourceApp))].join(' ' + t('и') + ' ')
      p.notify(t('Импортировано из') + ' ' + apps + ' · ' + selected.length)
    } else p.notify(t('Провайдер добавлен'))
    close()
  }
  if (manual) return <ProviderForm pilot={p} close={close} back={() => setManual(false)} />
  const dismiss = () => {
    if (!busy) close()
  }
  const startup = (
    <>
      {first && (
        <small className="warn">{t('При первом импорте прокси может запуститься автоматически.')}</small>
      )}
      {p.desktop &&
        (preview
          ? linkOnly(preview.value)
          : selected.some(
              (s) => !existing(s) && s.kind === 'subscription' && !s.tunnel && s.servers !== 1,
            )) && (
          <small>
            {t('При первом подключении к подписке WirePilot проверит до трёх серверов по порядку.')}
          </small>
        )}
    </>
  )
  const copyHint = !demo && (
    <small>
      {t(
        'WirePilot создаст независимую копию и сохранит ссылку для обновления подписки. Изменения в другом приложении на копию не повлияют.',
      )}
    </small>
  )
  const search = (
    <div className="source-search">
      <button type="button" className="secondary" disabled={busy} onClick={() => void find()}>
        <MonitorDown size={16} />
        {activity === 'find' ? t('Ищу провайдеров…') : sources ? t('Повторить поиск') : searchLabel}
      </button>
      {!demo && (
        <button type="button" className="secondary" disabled={busy} onClick={() => void find(true)}>
          <FolderOpen size={16} />
          {activity === 'folder' ? t('Читаю папку…') : t('Выбрать папку')}
        </button>
      )}
    </div>
  )
  if (preview) {
    const { value, from } = preview
    const download = linkOnly(value)
    return (
      <Modal key="review" title={download ? t('Загрузить подписку?') : t('Проверь импорт')} close={dismiss}>
        <form
          className="source-review"
          aria-busy={busy}
          onSubmit={(e) => {
            e.preventDefault()
            void add(from)
          }}
        >
          <div className="source-summary">
            {download ? <CloudDownload size={20} /> : <Server size={20} />}
            <div>
              <b>
                {value.title ||
                  (download && from === 'clipboard' ? t('Подписка из буфера') : kindLabels[value.kind])}
              </b>
              <small>{download ? t('HTTPS · адрес скрыт') : serverCount(value.servers ?? 0)}</small>
            </div>
          </div>
          {value.tunnel && (
            <p>
              {value.tunnel}
              {' ' +
                t(
                  'будет работать только для выбранных приложений и клиентов локального прокси. Системные маршруты и DNS сохранятся. Для имён, переданных прокси, используется DNS внутри туннеля. Если DNS не задан, WirePilot использует Cloudflare через туннель, когда это разрешено AllowedIPs.',
                )}
            </p>
          )}
          {!!value.skipped && (
            <small className="warn">
              {skippedInfo(value)}
              {t('. Добавятся только совместимые.')}
            </small>
          )}
          {download && !value.device_required && (
            <p>
              {t(
                'WirePilot загрузит совместимые серверы и сохранит ссылку для обновлений. Провайдер может учесть устройство уже при первой загрузке.',
              )}
            </p>
          )}
          {value.device_required || value.plain_vless ? (
            <>
              {value.device_required ? (
                <div className="notice import-warning">
                  <strong>{t('Провайдер требует идентификатор устройства (HWID)')}</strong>
                  <span>
                    {t(
                      'WirePilot создаст для этого сервера постоянный ID без серийного номера компьютера. Регистрация может занять место в лимите устройств даже при отмене импорта.',
                    )}
                  </span>
                </div>
              ) : (
                <div className="notice import-warning">
                  <strong>{t('VLESS без TLS')}</strong>
                  <span>
                    {t(
                      'Идентификатор доступа передаётся открыто. Его могут перехватить и использовать для подключения. Запроси у провайдера VLESS с TLS или REALITY.',
                    )}
                  </span>
                </div>
              )}
              <label className="import-consent">
                <input
                  type="checkbox"
                  required
                  disabled={busy}
                  checked={!needsConsent}
                  onChange={(e) => setAcceptedPreview(e.target.checked ? value.id : undefined)}
                />
                {value.device_required
                  ? t('Отправлять ID при загрузке и обновлении этой подписки.')
                  : t('Понимаю риск. Сохранить провайдера на паузе.')}
              </label>
            </>
          ) : (
            startup
          )}
          {value.device_required && startup}
          {p.desktop && !value.plain_vless && !value.device_required && <small>{autoDnsHint()}</small>}
          <footer>
            <button
              type="button"
              className="secondary"
              disabled={busy}
              onClick={() => {
                discard()
                setPreview(undefined)
              }}
            >
              {t('Назад')}
            </button>
            <button type="submit" className="primary" disabled={busy || needsConsent}>
              {busy ? t('Добавляю…') : download ? t('Скачать и добавить') : t('Импортировать')}
            </button>
          </footer>
        </form>
      </Modal>
    )
  }
  if (sources)
    return (
      <Modal key="sources" title={t('Импорт из приложений')} close={dismiss}>
        {review.dialog}
        <form
          className="found-profiles"
          aria-busy={busy}
          onSubmit={(e) => {
            e.preventDefault()
            void add('found')
          }}
        >
          {!demo && search}
          {discovery.warnings.length > 0 && (
            <small className="warn" role="status">
              {discovery.warnings.map(problem).join(' ')}
            </small>
          )}
          {sources.length ? (
            <>
              <div className="picker-heading">
                <strong>
                  {t('Найдено ·') + ' '}
                  {sources.length}
                </strong>
                <button
                  type="button"
                  className="text-btn"
                  disabled={busy || !eligible.length}
                  onClick={() =>
                    setPicked(selected.length === eligible.length ? [] : eligible.map((s) => s.id))
                  }
                >
                  {eligible.length && selected.length === eligible.length
                    ? t('Снять выбор')
                    : t('Выбрать все')}
                </button>
              </div>
              <div className="source-list">
                {sources.map((s) => {
                  const old = existing(s)
                  return (
                    <label key={s.id}>
                      <input
                        type="checkbox"
                        checked={!connected(s) && picked.includes(s.id)}
                        disabled={busy || !!connected(s)}
                        onChange={(e) =>
                          setPicked(e.target.checked ? [...picked, s.id] : picked.filter((id) => id !== s.id))
                        }
                      />
                      <span className="names">
                        <b>{s.title ?? s.provider}</b>
                        <small>
                          {kindLabels[s.kind]} · {s.servers ? serverCount(s.servers) : t('только ссылка')}
                          {s.active && ' ' + t('· выбран в') + ' ' + sourceApp(s)}
                        </small>
                        {s.tunnel && (
                          <small>
                            {s.tunnel}
                            {' ' + t('· через локальный прокси')}
                          </small>
                        )}
                        {!!s.skipped && <small className="warn">{skippedInfo(s)}</small>}
                        {connected(s) ? (
                          <small className="warn">
                            {t('Для обновления поставь провайдера на паузу или выбери другого.')}
                          </small>
                        ) : (
                          old && (
                            <small>
                              {t('Обновить')} {quote(old.title)}
                            </small>
                          )
                        )}
                      </span>
                      <span className="source-origin">
                        {s.title && <small>{sourceApp(s)}</small>}
                        {s === primary && selected.length > 1 && (
                          <small className="source-primary">{t('Основной')}</small>
                        )}
                      </span>
                    </label>
                  )
                })}
              </div>
              {selected.some(linkOnly) && (
                <small className="warn">
                  {t('Для записей «только ссылка» WirePilot загрузит подписки при импорте.')}
                </small>
              )}
              {demo ? <small>{t('Пример импорта без доступа к данным приложений.')}</small> : copyHint}
              {startup}
              {p.desktop && selected.some((s) => dnsMode(existing(s) ?? {}) === 'auto') && (
                <small>{autoDnsHint()}</small>
              )}
            </>
          ) : (
            <p className="explain">
              {t(
                'Не нашёл совместимых записей. Укажи папку с данными приложения или вернись назад, чтобы вставить ссылку или открыть файл.',
              )}
            </p>
          )}
          {over && <p role="alert">{t('Можно сохранить до 16 провайдеров. Сними лишние отметки.')}</p>}
          {error && <p role="alert">{error}</p>}
          <footer>
            <button
              type="button"
              className="secondary"
              disabled={busy}
              onClick={() => {
                setDiscovery(undefined)
                setError('')
              }}
            >
              {t('Назад')}
            </button>
            <button className="primary" type="submit" disabled={busy || over || !selected.length}>
              {activity === 'found' ? t('Импортирую серверы…') : t('Импортировать ·') + ' ' + selected.length}
            </button>
          </footer>
        </form>
      </Modal>
    )
  return (
    <Modal key="input" title={t('Добавить провайдера')} close={dismiss}>
      <form
        className="quick-profile"
        aria-busy={busy}
        onSubmit={(e) => {
          e.preventDefault()
          void add('link')
        }}
        autoComplete="off"
      >
        <div className="picker-heading">
          <label htmlFor="source-link">
            {pickedFile
              ? isPng(pickedFile)
                ? t('QR-код')
                : pickedFile instanceof File
                  ? t('Конфигурация из файла')
                  : t('Вставленная конфигурация')
              : t('Ссылка на подписку или сервер')}
          </label>
          {!demo && (
            <>
              <input
                ref={file}
                type="file"
                aria-label={t('Файл конфигурации')}
                hidden
                accept=".json,.yaml,.yml,.txt,.conf,.vpn,.zip,.ovpn,.png"
                disabled={busy || full}
                onChange={(e) => {
                  const input = e.target.files?.[0]
                  e.target.value = ''
                  if (input) pick(input)
                }}
              />
              <button
                type="button"
                className="text-btn"
                disabled={busy || full}
                onClick={() => {
                  if (!pickedFile) return file.current?.click()
                  chooseFile(undefined)
                  setError('')
                }}
              >
                <FileUp size={16} />
                {pickedFile ? t('Очистить') : t('Открыть файл')}
              </button>
            </>
          )}
        </div>
        <span className="source-field">
          <Link2 size={17} />
          <input
            id="source-link"
            ref={scrubOnDetach}
            data-focus
            aria-label={t('Ссылка на подписку или сервер')}
            type="text"
            autoComplete="off"
            autoCorrect="off"
            spellCheck={false}
            placeholder={
              pickedFile
                ? t('Готово к импорту ·') + ' ' + Math.ceil(pickedFile.size / 1024) + (' ' + t('КБ'))
                : t('https://… или ссылка на сервер')
            }
            value={pickedFile ? '' : link}
            disabled={busy || full}
            onPaste={(e) => {
              const image = e.clipboardData.files[0]
              const text = e.clipboardData.getData('text/plain').trim()
              if (!demo && image && isPng(image)) {
                e.preventDefault()
                pick(image)
              } else if (/[\r\n]/.test(text) || (!demo && text.length > 8192)) {
                // Preserve line breaks and avoid rendering huge Base64 feeds as password dots.
                e.preventDefault()
                if (!demo) pick(new Blob([text]))
                else {
                  setLink('')
                  setError(t('Вставь одну ссылку за раз.'))
                }
              }
            }}
            onChange={(e) => {
              chooseFile(undefined)
              setLink(e.target.value)
              setError('')
            }}
          />
        </span>
        <div className="quick-actions">
          <button
            className={link || pickedFile ? 'secondary' : 'primary'}
            type="button"
            disabled={busy || full}
            onClick={() => void add('clipboard')}
          >
            <ClipboardPaste size={16} />
            {activity === 'clipboard' ? t('Читаю…') : t('Добавить из буфера')}
          </button>
          <button
            className={link || pickedFile ? 'primary' : 'secondary'}
            type="submit"
            disabled={full || busy || (!link.trim() && !pickedFile)}
          >
            {activity === 'link' ? t('Добавляю…') : t('Добавить')}
          </button>
        </div>
        {error && <p role="alert">{error}</p>}
        {demo ? (
          <small>{t('В автономном примере используй тестовую ссылку. Соединения имитируются.')}</small>
        ) : (
          <details>
            <summary>{t('WireGuard, AmneziaVPN и другие форматы')}</summary>
            <small>
              {t(
                'Ссылки Happ, INCY, v2RayTun, Hiddify, Clash и Outline, подписки по HTTPS. VLESS, VMess, Trojan, Shadowsocks, Hysteria2 и TUIC.',
              )}
            </small>
            <small>
              {t(
                'WireGuard и AmneziaWG — .conf с одним [Peer], ZIP с такими файлами или QR-код. Для AmneziaVPN вставь клиентскую ссылку vpn:// или выбери экспорт .vpn. Доступ администратора не нужен.',
              )}
            </small>
            <small>
              {t(
                'Файлы до 2 МБ — JSON (Xray, sing-box), Clash YAML, список ссылок, Base64 или один QR-код в PNG до 2048 × 2048.',
              )}
            </small>
          </details>
        )}
        <div className="import-options">
          {!demo && (
            <small>
              <b>{t('Установленные приложения')}</b>
              {p.mac
                ? t('Hiddify, v2rayN, Clash Verge Rev и V2rayU. macOS может запросить доступ к их данным.')
                : t('Hiddify, v2rayN и Clash Verge Rev')}
            </small>
          )}
          {search}
          {copyHint}
          {demo && (
            <button
              type="button"
              className="text-btn muted"
              disabled={busy || full}
              onClick={() => setManual(true)}
            >
              <SlidersHorizontal size={16} />
              {t('Вручную')}
            </button>
          )}
        </div>
        {startup}
        {p.desktop && <small>{autoDnsHint()}</small>}
        {full && <small>{t('Достигнут лимит в 16 провайдеров. Можно обновить ранее добавленных.')}</small>}
      </form>
    </Modal>
  )
}
