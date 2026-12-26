import { useRef, useState } from 'react'
import { invoke } from '@tauri-apps/api/core'
import { ClipboardPaste, FileUp, Link2, MonitorDown, SlidersHorizontal } from 'lucide-react'
import { serverList } from './Servers'
import { Modal, ProviderForm } from './Forms'
import { quota, type Stored } from './ConfigEditor'
import {
  kindLabels,
  nextId,
  AUTO_DNS_HINT,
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
interface Props {
  pilot: Pilot
  close: () => void
}

function sourceApp(source: Source) {
  return source.provider.replace(/ \d+$/, '')
}

function linkOnly(source: Source) {
  return source.kind === 'subscription' && !source.servers
}

const samples: Source[] = [
  {
    id: 'demo1',
    kind: 'config',
    provider: 'Hiddify 1',
    title: 'Пример сервера',
    servers: 1,
    active: true,
    origin: 'a'.repeat(64),
  },
  {
    id: 'demo2',
    kind: 'subscription',
    provider: 'Hiddify 2',
    title: 'Демо 1',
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
  const [manual, setManual] = useState(false)
  const file = useRef<HTMLInputElement>(null)
  const [pickedFile, chooseFile] = useState<Blob>()
  const [link, setLink] = useState('')
  const [discovery, setDiscovery] = useState<Discovery>()
  const sources = discovery?.sources
  const [activity, setActivity] = useState<'find' | 'clipboard' | 'link' | 'found'>()
  const busy = activity !== undefined
  const [error, setError] = useState('')
  const demo = p.mode === 'demo'
  const searchLabel = p.mac ? 'Из приложений' : demo ? 'Найти на компьютере · демо' : 'Найти на компьютере'
  const searching = p.mac ? 'Ищу провайдеров…' : 'Ищу записи Hiddify…'
  const { providers } = p.config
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

  async function find() {
    if (busy) return
    setActivity('find')
    setError('')
    try {
      const legacy = providers.filter((x) => x.sourceId && !x.origin).map((x) => x.sourceId)
      const result = demo ? samples : await invoke<Discovery | Source[]>('discover_sources', { legacy })
      const scan = Array.isArray(result) ? { sources: result, warnings: [] } : result
      setDiscovery(scan)
      setPicked(
        scan.sources
          .filter((s) => !connected(s) && (!existing(s) || s.previous) && !(p.mac && linkOnly(s)))
          .map((s) => s.id),
      )
    } catch (e) {
      setError(problem(e))
    } finally {
      setActivity(undefined)
    }
  }
  async function single(from: 'clipboard' | 'link'): Promise<Stored> {
    if (from === 'clipboard' && p.env.native) return invoke('clipboard_source', { demo })
    let value = link
    if (pickedFile && from === 'link') {
      if (pickedFile.size > MAX_SOURCE) throw Error('invalid_link')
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
    if (!p.desktop && (value.length > 8192 || /[\r\n]/.test(value) || /[\s\\]/.test(value.split('#')[0])))
      throw Error('invalid_link')
    if (!demo) return invoke('save_source', { link: value, source: null })
    const kind = demoKind(value)
    return { id: '', kind, servers: kind === 'subscription' ? undefined : 1 }
  }
  async function cleanup(ids: string[]) {
    const results = await Promise.allSettled(ids.map((id) => invoke('remove_source', { id })))
    return results.every((r) => r.status === 'fulfilled')
  }
  function sourceName(from: 'link' | 'clipboard' | 'found', kind: SourceKind, src?: Source, old?: Provider) {
    if (!p.mac && old && !/^Hiddify \d+$/i.test(old.source)) return old.source
    if (src) return sourceApp(src)
    if (kind === 'subscription') return 'HTTPS'
    if (from === 'link' && pickedFile instanceof File) return 'Из файла'
    return from === 'clipboard' || pickedFile ? 'Из буфера' : 'По ссылке'
  }
  async function add(from: 'link' | 'clipboard' | 'found') {
    if (busy || (from === 'found' ? !selected.length || over : full)) return
    setActivity(from)
    setError('')
    const created: string[] = [],
      replaced: string[] = []
    const next = providers.slice()
    let preferred = p.config.route[0]
    let reset = false
    let skipped = 0
    try {
      const choices = from === 'found' ? selected : [undefined]
      for (const src of choices) {
        const old = src && existing(src)
        const stored: Stored = src
          ? demo
            ? src
            : await invoke('save_source', { link: null, source: src.id })
          : await single(from === 'clipboard' ? 'clipboard' : 'link')
        if (!demo) {
          if (!stored.id || providers.some((x) => x.sourceId === stored.id) || created.includes(stored.id))
            throw Error('vault_failed')
          created.push(stored.id)
        }
        const base = src?.title || stored.title || src?.provider || kindLabels[stored.kind]
        const keepName =
          old &&
          !/^Hiddify \d+(?: \(\d+\))?$/i.test(old.title) &&
          !(p.mac && /^V2rayU \d+(?: \(\d+\))?$/i.test(old.title))
        const row: Provider = {
          id: old?.id ?? nextId(next),
          paused: old?.paused,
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
          selected: 0,
        }
        skipped += row.skipped ?? 0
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
              }).catch(() => null)
          if (index !== null && list[index]) row.selected = index
          else reset = true
        }
        row.country = list[row.selected]?.country ?? 'local'
        if (!providers.length && src?.active) preferred = row.id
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
      p.saveProviders(next, preferred || next[0].id)
    } catch (e) {
      setError(
        (await cleanup(created))
          ? problem(e)
          : 'План не записан. Не удалось убрать временную зашифрованную копию.',
      )
      setActivity(undefined)
      return
    }
    const removed = await cleanup(replaced)
    if (!removed) p.notify('Провайдеры обновлены. Не удалось удалить старую зашифрованную копию.', true)
    else if (skipped) p.notify('Импорт завершён. Пропущено серверов — ' + skipped, true)
    else if (reset)
      p.notify('Прежний сервер не найден. Проверь выбор сервера у обновлённых провайдеров.', true)
    else if (p.desktop && from !== 'found' && !next[next.length - 1].servers)
      p.notify('Ссылка сохранена. Обнови подписку в конфигурации провайдера.')
    else if (from === 'found') {
      const apps = [...new Set(selected.map(sourceApp))].join(' и ')
      p.notify('Импортировано из ' + apps + ' · ' + selected.length)
    } else p.notify('Провайдер добавлен')
    close()
  }
  if (manual) return <ProviderForm pilot={p} close={close} back={() => setManual(false)} />
  if (sources)
    return (
      <Modal
        title={p.mac ? 'Импорт из приложений' : 'Импорт из Hiddify'}
        close={() => {
          if (!busy) close()
        }}
      >
        <form
          className="found-profiles"
          aria-busy={busy}
          onSubmit={(e) => {
            e.preventDefault()
            void add('found')
          }}
        >
          {p.mac && (
            <div className="picker-heading">
              <span>Hiddify и V2rayU</span>
              <button type="button" className="text-btn" disabled={busy} onClick={() => void find()}>
                {activity === 'find' ? searching : 'Повторить поиск'}
              </button>
            </div>
          )}
          {discovery.warnings.length > 0 && (
            <small className="warn" role="status">
              {discovery.warnings.map(problem).join(' ')}
            </small>
          )}
          {sources.length ? (
            <>
              <div className="picker-heading">
                <strong>Записи · {sources.length}</strong>
                <button
                  type="button"
                  className="text-btn"
                  disabled={busy || !eligible.length}
                  onClick={() =>
                    setPicked(selected.length === eligible.length ? [] : eligible.map((s) => s.id))
                  }
                >
                  {eligible.length && selected.length === eligible.length ? 'Снять выбор' : 'Выбрать все'}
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
                          {kindLabels[s.kind]} · {s.servers ? serverCount(s.servers) : 'только ссылка'}
                          {s.active && ' · выбран в ' + sourceApp(s)}
                        </small>
                        {connected(s) ? (
                          <small className="warn">
                            Для обновления выбери другого провайдера или отключи прокси и перехват.
                          </small>
                        ) : (
                          old && <small>Обновить «{old.title}»</small>
                        )}
                      </span>
                      <small>{s.provider}</small>
                    </label>
                  )
                })}
              </div>
              {demo ? (
                <small>Это пример импорта. Для поиска на диске выбери режим «Этот компьютер».</small>
              ) : (
                <small>
                  {selected.some(linkOnly) && (
                    <span className="warn">
                      Для записей «только ссылка» WirePilot загрузит подписки при импорте.{' '}
                    </span>
                  )}
                  Скопируются совместимые серверы. Страну и сервер можно сменить в «Провайдерах». Резерв
                  выбираешь сам на обзоре.
                </small>
              )}
              {p.desktop && selected.some((s) => dnsMode(existing(s) ?? {}) === 'auto') && (
                <small>{AUTO_DNS_HINT}</small>
              )}
            </>
          ) : (
            <p className="explain">
              {p.mac
                ? 'Не нашёл совместимых записей. Вернись назад, чтобы вставить ссылку или открыть файл конфигурации.'
                : 'Не нашёл совместимых записей Hiddify у текущего пользователя.'}
            </p>
          )}
          {over && <p role="alert">Можно сохранить до 16 провайдеров. Сними лишние отметки.</p>}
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
              Назад
            </button>
            <button className="primary" type="submit" disabled={busy || over || !selected.length}>
              {activity === 'found' ? 'Импортирую серверы…' : 'Импортировать · ' + selected.length}
            </button>
          </footer>
        </form>
      </Modal>
    )
  return (
    <Modal
      title="Добавить провайдера"
      close={() => {
        if (!busy) close()
      }}
    >
      <form
        className="quick-profile"
        aria-busy={busy}
        onSubmit={(e) => {
          e.preventDefault()
          void add('link')
        }}
        autoComplete="off"
      >
        <label>
          {pickedFile
            ? pickedFile instanceof File
              ? 'Конфигурация из файла'
              : 'Вставленная конфигурация'
            : 'Ссылка на подписку или сервер'}
          <span className="source-field">
            <Link2 size={17} />
            <input
              data-focus
              aria-label="Ссылка на подписку или сервер"
              type="text"
              autoComplete="off"
              autoCorrect="off"
              spellCheck={false}
              placeholder={
                pickedFile
                  ? 'Готово к импорту · ' + Math.ceil(pickedFile.size / 1024) + ' КБ'
                  : 'https://… или ссылка на сервер'
              }
              value={pickedFile ? '' : link}
              disabled={busy}
              onPaste={(e) => {
                const text = e.clipboardData.getData('text/plain').trim()
                if (/[\r\n]/.test(text)) {
                  e.preventDefault()
                  setLink('')
                  const data = new Blob([text])
                  if (p.desktop && data.size <= MAX_SOURCE) {
                    // A single-line HTML input strips newlines from pasted configs.
                    chooseFile(data)
                    setError('')
                  } else {
                    chooseFile(undefined)
                    setError(p.desktop ? 'Размер конфигурации превышает 2 МБ.' : 'Вставь одну ссылку за раз.')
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
        </label>
        <div className="quick-actions">
          <button
            className={link || pickedFile ? 'secondary' : 'primary'}
            type="button"
            disabled={busy || full}
            onClick={() => void add('clipboard')}
          >
            <ClipboardPaste size={16} />
            {activity === 'clipboard' ? 'Импортирую…' : 'Добавить из буфера'}
          </button>
          <button
            className={link || pickedFile ? 'primary' : 'secondary'}
            type="submit"
            disabled={full || busy || (!link.trim() && !pickedFile)}
          >
            {activity === 'link' ? 'Добавляю…' : 'Добавить'}
          </button>
        </div>
        {error && <p role="alert">{error}</p>}
        <small>
          {demo
            ? 'Демо сохраняет только пример провайдера. Используй тестовую ссылку.'
            : p.desktop
              ? 'HTTPS-подписка загрузится при добавлении. Можно вставить список ссылок или конфигурацию до 2 МБ.'
              : 'Источник будет зашифрован для твоей учётной записи. Скачивание подписок и подключение пока недоступны.'}
        </small>
        {p.desktop && (
          <small>
            Поддерживаются VLESS, VMess, Trojan, Shadowsocks, Hysteria2 и TUIC. Из файлов JSON, Clash YAML,
            списков ссылок и Base64 импортируются только настройки серверов. {AUTO_DNS_HINT}
          </small>
        )}
        {p.mac && !demo && (
          <small>Для поиска записей Hiddify и V2rayU macOS может запросить доступ к их данным.</small>
        )}
        <div className="import-options">
          <button type="button" className="text-btn" disabled={busy} onClick={() => void find()}>
            <MonitorDown size={17} />
            {activity === 'find' ? searching : searchLabel}
          </button>
          {p.desktop && (
            <>
              <input
                ref={file}
                type="file"
                aria-label="Файл конфигурации"
                hidden
                accept=".json,.yaml,.yml,.txt,.conf"
                disabled={busy || full}
                onChange={(e) => {
                  const input = e.target.files?.[0]
                  e.target.value = ''
                  if (!input) return
                  if (input.size > MAX_SOURCE || input.size === 0) {
                    chooseFile(undefined)
                    setError('Выбери непустой файл до 2 МБ.')
                    return
                  }
                  chooseFile(input)
                  setLink('')
                  setError('')
                }}
              />
              <button
                type="button"
                className="text-btn"
                disabled={busy || full}
                onClick={() => (pickedFile ? chooseFile(undefined) : file.current?.click())}
              >
                <FileUp size={16} />
                {pickedFile ? 'Очистить' : 'Открыть файл'}
              </button>
            </>
          )}
          {!p.desktop && (
            <button
              type="button"
              className="text-btn muted"
              disabled={busy || full}
              onClick={() => setManual(true)}
            >
              <SlidersHorizontal size={16} />
              Вручную
            </button>
          )}
        </div>
        {full && (
          <small>
            Достигнут лимит в 16 провайдеров. Можно обновить ранее добавленные из{' '}
            {p.mac ? 'приложений' : 'Hiddify'}.
          </small>
        )}
      </form>
    </Modal>
  )
}
