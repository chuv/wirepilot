import { useEffect, useRef, useState } from 'react'
import { ChevronRight, FileUp, MonitorDown } from 'lucide-react'
import { invoke } from '@tauri-apps/api/core'
import { nextId, ruleProtocols, type TargetKind } from './model'
import type { Pilot } from './usePilot'
import {
  previewDetected,
  previewRules,
  type RulePreview,
  type DetectedRules,
  type RuleSource,
} from './parseRules'
import './ruleImport.css'

const locations = {
  roaming: 'Пользователь',
  local: 'Локальные данные',
  shared: 'Общие данные',
  programs: 'Папка программы',
  desktop: 'Рабочий стол',
  documents: 'Документы',
  downloads: 'Загрузки',
  preferences: 'Настройки macOS',
}
const kinds = {
  settings: 'Настройки',
  export: 'Экспорт',
  profile: 'Профиль',
  installed: 'Программа установлена',
}
const examples: RuleSource[] = [
  { id: 'sample1', client: 'ProxyBridge', kind: 'settings', location: 'roaming', count: 0 },
  { id: 'sample2', client: 'ProxyBridge', kind: 'export', location: 'downloads', count: 2 },
  { id: 'sample3', client: 'Proxifier', kind: 'profile', location: 'roaming', count: 1 },
]
function sample(client: RuleSource['client']): DetectedRules {
  return {
    client,
    rows:
      client === 'ProxyBridge'
        ? [
            { apps: 'webstorm64.exe', enabled: true, protocol: 'tcp', direct: false },
            { apps: 'C:\\Demo\\Discord\\Update.exe', enabled: true, protocol: 'both', direct: false },
          ]
        : [{ apps: 'Zoom.exe', enabled: true, protocol: 'tcp', direct: true }],
  }
}

function heading(source: RuleSource) {
  return [source.client, source.title || kinds[source.kind], source.active && 'Активный']
    .filter(Boolean)
    .join(' · ')
}

function description(source: RuleSource) {
  if (source.kind === 'installed')
    return 'Не нашёл доступных профилей. Проверь разрешения или выбери файл экспорта.'
  if (source.count === null) return 'Не удалось прочитать файл. Проверь формат и размер до 1 МБ.'
  if (!source.count && source.client === 'ProxyBridge' && source.kind === 'settings')
    return 'Правил нет в сохранённых настройках. Список в окне клиента может отличаться.'
  if (source.count === 0) return 'Правил нет. Можно выбрать сохранённый экспорт.'
  return (
    locations[source.location] +
    (source.modified ? ' · ' + new Date(source.modified * 1000).toLocaleDateString('ru-RU') : '') +
    ' · правил ' +
    source.count
  )
}

export function RuleImport({ pilot, close }: { pilot: Pilot; close: () => void }) {
  const { config } = pilot
  const file = useRef<HTMLInputElement>(null)
  const [preview, setPreview] = useState<RulePreview>()
  const [choices, setChoices] = useState<Record<number, TargetKind>>({})
  const [selected, setSelected] = useState<number[]>([])
  const [error, setError] = useState('')
  const [loading, setLoading] = useState('')
  const [sources, setSources] = useState<RuleSource[]>()
  const [from, setFrom] = useState<RuleSource>()
  const demo = pilot.mode === 'demo'
  const capacity = 64 - config.rules.length
  const rules = preview?.rules ?? []
  const conflicts = preview?.conflicts ?? []
  const chosen = rules
    .filter((r) => selected.includes(r.id))
    .map((r) => ({ ...r, target: choices[r.id] ?? r.target }))
  const pending = chosen.filter((r) => conflicts.includes(r.id) && !choices[r.id])

  const emptySettings =
    !pilot.mac && sources?.some((s) => s.client === 'ProxyBridge' && s.kind === 'settings' && s.count === 0)

  // A 3.2 client can have rules in its window and none on disk. Check
  // again on return from the client, only after an explicit search. Never
  // replace a preview or a file the user has just selected.
  useEffect(() => {
    if (demo || loading || preview || !emptySettings) return
    let stale = false
    let timer: number
    const refresh = () => {
      clearTimeout(timer)
      timer = window.setTimeout(async () => {
        const update = await invoke<RuleSource[]>('discover_rules').catch(() => undefined)
        if (!stale && update?.some((s) => s.client === 'ProxyBridge' && s.kind === 'settings' && s.count)) {
          setSources(update)
          setError('')
        }
      }, 350)
    }
    window.addEventListener('focus', refresh)
    return () => {
      stale = true
      clearTimeout(timer)
      window.removeEventListener('focus', refresh)
    }
  }, [emptySettings, loading, preview, demo])

  function reset() {
    setPreview(undefined)
    setChoices({})
    setFrom(undefined)
    setSelected([])
    setError('')
  }
  async function discover() {
    reset()
    setLoading('Ищу правила…')
    setSources(undefined)
    try {
      setSources(demo ? examples : await invoke<RuleSource[]>('discover_rules'))
    } catch {
      setError('Не удалось проверить стандартные папки. Попробуй выбрать файл вручную.')
    } finally {
      setLoading('')
    }
  }
  async function readDetected(source: RuleSource) {
    if (!source.count || loading) return
    reset()
    setLoading('Читаю правила…')
    try {
      const data = demo ? sample(source.client) : await invoke<DetectedRules>('read_rules', { id: source.id })
      show(previewDetected(data, config, pilot.mode, pilot.mac), source)
    } catch (e) {
      setError(
        e === 'rules_changed'
          ? 'Файл изменился или перемещён. Повтори поиск.'
          : 'Не удалось прочитать правила из этого файла.',
      )
    } finally {
      setLoading('')
    }
  }
  function show(next: RulePreview, source?: RuleSource) {
    setFrom(source)
    setPreview(next)
    setSelected(next.rules.length <= capacity ? next.rules.map((r) => r.id) : [])
  }
  async function read(input?: HTMLInputElement) {
    const source = input?.files?.[0]
    if (input) input.value = ''
    reset()
    setLoading('Читаю правила…')
    try {
      if (demo) {
        if (source) show(await previewRules(source, config, pilot.mode))
      } else {
        const data = await invoke<DetectedRules | null>('choose_rule_file')
        if (data) show(previewDetected(data, config, pilot.mode, pilot.mac))
      }
    } catch {
      setError('Не удалось прочитать правила. Проверь доступ, формат файла и размер до 1 МБ.')
    } finally {
      setLoading('')
    }
  }
  const blocked =
    !!pending.length || !chosen.length || chosen.length > capacity || !!pilot.busy || pilot.rulesLocked
  async function save() {
    if (blocked) return
    const first = nextId(config.rules)
    setError('')
    if (await pilot.saveRules(chosen.map((r, i) => ({ ...r, id: first + i })))) close()
    else setError('Не удалось применить правила. Проверь выбранные строки.')
  }

  return (
    <form
      className="import-rules"
      onSubmit={(e) => {
        e.preventDefault()
        void save()
      }}
    >
      {demo && (
        <input
          ref={file}
          type="file"
          aria-label="Файл правил"
          hidden
          accept=".json,.pbprofile,.ppx,.xml"
          disabled={!!loading}
          onChange={(e) => void read(e.currentTarget)}
        />
      )}
      {!preview ? (
        <>
          <div className="rule-source-actions">
            <button
              type="button"
              className="primary"
              data-focus
              disabled={!!loading}
              onClick={() => void discover()}
            >
              <MonitorDown size={16} /> {loading || 'Найти на компьютере'}
            </button>
            <button
              type="button"
              className="secondary"
              disabled={!!loading}
              onClick={() => (demo ? file.current?.click() : void read())}
            >
              <FileUp size={16} />
              Выбрать файл
            </button>
          </div>
          <small>
            ProxyBridge 3 и 4 (.json, .pbprofile) или Proxifier (.ppx). Копируются только правила приложений.
            Изменения в исходном профиле на них не влияют.
          </small>
          {pilot.mac && (
            <small>
              Для поиска macOS может запросить доступ к данным других приложений. Можно выбрать файл экспорта
              вручную.
            </small>
          )}
          {demo && <small className="rule-demo">В демо поиск показывает примеры.</small>}
          {emptySettings && (
            <details className="restore-rules">
              <summary>Как прочитать правила ProxyBridge без экспорта?</summary>
              <small>
                Если в Proxy Rules есть правила, открой Settings в ProxyBridge 3.2.0. Переключи Close to
                System Tray, подожди пару секунд и верни прежнее значение. Клиент сохранит текущие правила в
                файл.
              </small>
              <small>
                {demo
                  ? 'В приложении WirePilot проверит настройки ещё раз, когда ты вернёшься.'
                  : 'Вернись в WirePilot. Проверим настройки ещё раз. Если список пуст, повтори поиск или выбери файл экспорта.'}
              </small>
            </details>
          )}
          {sources &&
            (sources.length === 0 ? (
              <small>
                В стандартных папках ProxyBridge и Proxifier ничего не найдено. Выбери экспорт вручную.
              </small>
            ) : (
              <div className="detected-rules" role="group" aria-label="Найденные источники">
                {sources.map((s, i) => (
                  <button
                    type="button"
                    key={s.id}
                    disabled={!!loading || !s.count}
                    onClick={() => void readDetected(s)}
                  >
                    <span>
                      <b>
                        {heading(s)}
                        {sources.filter((other) => heading(other) === heading(s)).length > 1
                          ? ' №' +
                            sources.slice(0, i + 1).filter((other) => heading(other) === heading(s)).length
                          : ''}
                      </b>
                      <small>{description(s)}</small>
                    </span>
                    {!!s.count && <ChevronRight size={17} />}
                  </button>
                ))}
              </div>
            ))}
        </>
      ) : (
        <div className="picker-heading">
          <strong>
            {preview.source} · выбрано {chosen.length} из {rules.length}
          </strong>
          <button type="button" className="text-btn" onClick={reset}>
            Другой источник
          </button>
        </div>
      )}
      {from && (
        <small>
          {heading(from)} · {description(from)}
        </small>
      )}
      {pilot.mac && !!rules.length && (
        <small>
          Путь .app включает вложенные процессы. Для имени или идентификатора приложения копируется путь к его
          основному исполняемому файлу.
        </small>
      )}
      {preview && !rules.length && <small>Нет правил для добавления.</small>}
      {!!conflicts.length && (
        <div className="import-conflicts">
          <small>Для приложения найдены разные выходы. Выбери нужный или сними отметку в списке.</small>
          <div>
            {rules
              .filter((r) => conflicts.includes(r.id))
              .map((r) => (
                <label key={r.id}>
                  <b>{r.path}</b>
                  <select
                    aria-label={'Конфликт · ' + r.path}
                    value={choices[r.id] ?? ''}
                    disabled={!selected.includes(r.id)}
                    onChange={(e) => setChoices({ ...choices, [r.id]: e.target.value as TargetKind })}
                  >
                    <option disabled value="">
                      Выбери выход
                    </option>
                    <option value="direct">Напрямую</option>
                    <option value="proxy">Через прокси</option>
                  </select>
                </label>
              ))}
          </div>
        </div>
      )}
      {chosen.some((r) => r.target === 'proxy' && (!conflicts.includes(r.id) || choices[r.id])) && (
        <small>
          Все правила «Через прокси» используют общий маршрут WirePilot.
          {!pilot.current && ' Провайдера можно добавить после импорта.'}
        </small>
      )}
      {!!rules.length && (
        <>
          {preview?.review && (
            <small className="warn">
              Часть условий пропущена. Новые правила будут выключены, пока ты их не проверишь и не включишь.
            </small>
          )}
          <div className="import-apps" role="group" aria-label="Новые правила">
            {rules.map((r) => (
              <label key={r.id}>
                <input
                  type="checkbox"
                  checked={selected.includes(r.id)}
                  aria-label={r.path}
                  onChange={(e) =>
                    setSelected(e.target.checked ? [...selected, r.id] : selected.filter((id) => id !== r.id))
                  }
                />
                <span>
                  <b>{r.path}</b>
                  <small>
                    {r.match === 'name' ? 'Любая папка' : 'Точный путь'}
                    {' · '}
                    {conflicts.includes(r.id) && !choices[r.id]
                      ? 'Выход не выбран'
                      : (choices[r.id] ?? r.target) === 'direct'
                        ? 'Напрямую'
                        : 'Через прокси'}
                    {' · '}
                    {ruleProtocols[r.protocol ?? 'both']}
                    {!r.enabled && ' · Выкл.'}
                  </small>
                </span>
              </label>
            ))}
          </div>
          <div className="picker-heading">
            <small className={chosen.length > capacity ? 'warn' : ''}>Можно добавить до {capacity}</small>
            <button
              type="button"
              className="text-btn"
              onClick={() => setSelected(selected.length ? [] : rules.slice(0, capacity).map((r) => r.id))}
            >
              {selected.length
                ? 'Снять выбор'
                : rules.length > capacity
                  ? 'Выбрать первые ' + capacity
                  : 'Выбрать все'}
            </button>
          </div>
        </>
      )}
      {!!preview?.skipped.length && (
        <details open={!rules.length}>
          <summary>Пропущено · {preview.skipped.length}</summary>
          <div>
            {preview.skipped.map((s, i) => (
              <small key={i}>{s}</small>
            ))}
          </div>
        </details>
      )}
      {error && <p role="alert">{preview && pilot.bridgeProblem ? pilot.bridgeProblem : error}</p>}
      <footer>
        <button type="button" className="secondary" disabled={pilot.busy === 'rules'} onClick={close}>
          Отмена
        </button>
        {(preview || error) && (
          <button className="primary" type="submit" disabled={blocked}>
            {chosen.length ? 'Добавить · ' + chosen.length : 'Добавить'}
          </button>
        )}
      </footer>
    </form>
  )
}
