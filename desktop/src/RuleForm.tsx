import { useEffect, useState } from 'react'
import { invoke } from '@tauri-apps/api/core'
import { FolderOpen, Search, Trash2 } from 'lucide-react'
import { AppIcon } from './Art'
import { Modal, Question, Switch, Target } from './Forms'
import type { Seen } from './history'
import {
  application,
  exactRule,
  filterApps,
  firstRule,
  matches,
  MAC_UDP_HINT,
  nextId,
  relatedApps,
  ruleError,
  ruleProtocols,
  pathError,
  type Application,
  type Match,
  type Rule,
  type TargetKind,
} from './model'
import { problem, type Pilot } from './usePilot'

type Input = 'list' | Match
const labels: Record<Input, string> = {
  list: 'Процессы',
  contains: 'Подстрока',
  name: 'Имя EXE',
  exact: 'Ввести путь',
}

function availableApps(apps: Application[], history: Seen[]) {
  const result = new Map(apps.map((a) => [a.path.toLowerCase(), a]))
  for (const s of history)
    if (!result.has(s.path.toLowerCase()))
      result.set(s.path.toLowerCase(), { path: s.path, name: application(s.path).name, instances: 0 })
  return [...result.values()]
}

export function RuleForm({
  pilot: p,
  item,
  seed,
  history,
  close,
}: {
  pilot: Pilot
  item?: Rule
  seed?: string
  history: Seen[]
  close: () => void
}) {
  const c = p.config
  const [path, setPath] = useState(item?.path ?? seed ?? '')
  const [input, chooseInput] = useState<Input>(item?.match ?? (item || seed ? 'exact' : 'list'))
  const [chosen, setChosen] = useState(!!(item || seed) && input === 'exact')
  const [target, setTarget] = useState<TargetKind>(item?.target ?? 'proxy')
  const [enabled, setEnabled] = useState(item?.enabled ?? true)
  const [protocol, setProtocol] = useState<Rule['protocol']>(item?.protocol ?? (p.mac ? 'both' : undefined))
  const [query, search] = useState('')
  const [apps, setApps] = useState<Application[]>()
  const [error, setError] = useState('')
  const [failed, setFailed] = useState('')
  const [deleting, setDeleting] = useState(false)
  const [selected, select] = useState<Application[]>([])
  const id = item?.id ?? nextId(c.rules)
  const match = input === 'list' ? 'exact' : input
  const draft: Rule = {
    id,
    path: path.trim(),
    enabled,
    target,
    match,
    ...(protocol ? { protocol } : {}),
  }
  const current = application(path)
  const pattern = match !== 'exact'
  const inventory = p.apps

  useEffect(() => {
    if (!p.visible || (p.mac && input !== 'list')) return
    let stale = false,
      reading = false
    const read = async () => {
      if (reading || document.hidden) return
      reading = true
      try {
        const rows = await inventory()
        if (!stale) {
          setApps(rows)
          setFailed('')
        }
      } catch (e) {
        if (!stale) setFailed(problem(e))
      } finally {
        reading = false
      }
    }
    void read()
    const timer = p.mode === 'demo' ? undefined : setInterval(read, 3000)
    return () => {
      stale = true
      clearInterval(timer)
    }
  }, [inventory, p.mode, p.visible, p.mac, input])

  const rows = availableApps(apps ?? [], history)
  const picked = (s: string) => selected.some((a) => a.path.toLowerCase() === s.toLowerCase())
  const taken = (a: Application) => {
    const r = exactRule(c.rules, a.path)
    return r && r.id !== id
  }
  const filtered =
    !chosen && input === 'list'
      ? filterApps(rows, query).sort((a, b) => Number(!!taken(a)) - Number(!!taken(b)))
      : []
  const counts = new Map<string, number>()
  for (const s of history) counts.set(s.path.toLowerCase(), 1 + (counts.get(s.path.toLowerCase()) ?? 0))
  const candidates = chosen && !p.mac ? relatedApps(path, rows) : []
  const extras = selected
    .filter((a) => !candidates.some((c) => a.path.toLowerCase() === c.path.toLowerCase()))
    .map((a) => ({ ...a, reason: 'Выбрано ранее' }))
  const suggestions = [...candidates, ...extras]
  const available = suggestions.filter((a) => !taken(a) && !pathError(a.path, [], id, p.mode))
  const all = !!available.length && available.every((a) => picked(a.path))
  const count = selected.length + (item ? 0 : 1)
  const over = c.rules.length + count > 64
  const valid = ruleError(draft, c.rules, p.mode, p.mac)
  const preview = pattern && !valid ? rows.filter((a) => matches(draft, a.path)) : []
  const shadow =
    path && !pattern
      ? firstRule(c.rules.slice(0, item ? c.rules.indexOf(item) : c.rules.length), path, protocol ?? 'both')
      : undefined

  function set(value: string) {
    setPath(value)
    select([])
    setError('')
  }
  function pick(value: string) {
    set(value)
    chooseInput('exact')
    setChosen(true)
  }
  async function choose() {
    try {
      const file = await invoke<string | null>('choose_path')
      if (file) pick(file)
    } catch {
      setError(p.mac ? 'Не удалось выбрать приложение.' : 'Не удалось выбрать локальный EXE.')
    }
  }
  async function save() {
    if (valid || over) {
      setError(valid ?? 'Лимит в 64 правила превышен.')
      return
    }
    const additions = item ? [] : [draft]
    let next = nextId(c.rules) + additions.length
    for (const a of selected) {
      const rule: Rule = { ...draft, id: next++, match: 'exact', path: a.path }
      const why = ruleError(rule, [...c.rules, ...additions], p.mode, p.mac)
      if (why) {
        setError(why)
        return
      }
      additions.push(rule)
    }
    setError('')
    if (await p.saveRules(additions, item ? draft : undefined)) close()
    else setError('Изменения не подтверждены. Проверь правило и попробуй ещё раз.')
  }
  if (deleting && item)
    return (
      <Question
        title="Удалить правило?"
        body="Для новых соединений будет действовать следующее подходящее правило или обычный маршрут системы."
        ok="Удалить"
        danger
        close={() => setDeleting(false)}
        confirm={async () => {
          if (await p.removeRule(item)) close()
          else setError('Не удалось удалить правило. Проверь состояние перехвата.')
        }}
      />
    )

  return (
    <Modal
      title={item ? 'Правило приложения' : 'Добавить приложение'}
      close={() => {
        if (p.busy !== 'rules') close()
      }}
    >
      <form
        className="rule-form"
        onSubmit={(e) => {
          e.preventDefault()
          void save()
        }}
      >
        {chosen ? (
          <>
            <div className="chosen">
              <AppIcon kind={current.key} />
              <div>
                <b>{current.name}</b>
                <span>{path}</span>
              </div>
              <button
                type="button"
                className="text-btn"
                onClick={() => {
                  setChosen(false)
                  chooseInput('list')
                  set('')
                }}
              >
                Изменить
              </button>
            </div>
            {!!suggestions.length && (
              <div className="related">
                <div className="picker-heading">
                  <strong>Связанные EXE · {suggestions.length}</strong>
                  <button
                    type="button"
                    disabled={!available.length}
                    className="text-btn"
                    onClick={() => select(all ? [] : available)}
                  >
                    {all ? 'Снять выбор' : 'Выбрать все'}
                  </button>
                </div>
                <div className="helper-list">
                  {suggestions.map((a) => {
                    const n = counts.get(a.path.toLowerCase())
                    const existing = taken(a)
                    return (
                      <label key={a.path} title={a.path}>
                        <input
                          type="checkbox"
                          checked={!!existing || picked(a.path)}
                          disabled={!!existing || !available.includes(a)}
                          aria-label={a.name}
                          onChange={(e) =>
                            select(
                              e.target.checked
                                ? [...selected, a]
                                : selected.filter((s) => s.path.toLowerCase() !== a.path.toLowerCase()),
                            )
                          }
                        />
                        <span className="names">
                          <b>{a.name}</b>
                          <small>{a.path}</small>
                        </span>
                        <small>
                          {existing ? 'Есть правило' : a.reason}
                          {!!n && <span>TCP · {n}</span>}
                        </small>
                      </label>
                    )
                  })}
                </div>
                <small>Выбранные EXE получат отдельные правила по полному пути.</small>
              </div>
            )}
          </>
        ) : (
          <>
            <div className="tabs" role="group" aria-label="Как выбрать приложение">
              {(Object.keys(labels) as Input[])
                .filter((x) => !p.mac || x === 'list' || x === 'exact')
                .map((x) => (
                  <button
                    type="button"
                    key={x}
                    aria-pressed={x === input}
                    onClick={() => {
                      if (x !== input) {
                        chooseInput(x)
                        set('')
                      }
                    }}
                  >
                    {labels[x]}
                  </button>
                ))}
            </div>
            {input === 'list' ? (
              <>
                <div className="search">
                  <Search size={16} />
                  <input
                    data-focus
                    aria-label="Поиск процессов"
                    placeholder="Поиск по имени или пути"
                    value={query}
                    onChange={(e) => search(e.target.value)}
                  />
                </div>
                <div className="picker" role="group" aria-label="Процессы">
                  {filtered.map((a) => {
                    const duplicate = taken(a)
                    const reason = pathError(a.path, [], id, p.mode, p.mac)
                    return (
                      <button
                        type="button"
                        key={a.path}
                        disabled={!!duplicate || !!reason}
                        title={reason ?? a.path}
                        onClick={() => pick(a.path)}
                      >
                        <AppIcon kind={application(a.path).key} />
                        <div>
                          <b>{a.name}</b>
                          <small>{a.path}</small>
                        </div>
                        <small>
                          {duplicate
                            ? 'Добавлено'
                            : reason
                              ? 'Недоступно'
                              : a.instances > 1
                                ? '×' + a.instances
                                : !a.instances
                                  ? 'Не запущено'
                                  : ''}
                        </small>
                      </button>
                    )
                  })}
                  {!filtered.length && <p>{!apps && !failed ? 'Загрузка…' : 'Приложения не найдены'}</p>}
                </div>
              </>
            ) : (
              <>
                <label>
                  {input === 'exact'
                    ? 'Полный путь'
                    : input === 'name'
                      ? 'Имя EXE в любой папке'
                      : 'Имя или путь содержит'}
                  <input
                    data-focus
                    autoFocus
                    maxLength={p.mac ? 1023 : 259}
                    value={path}
                    aria-label={input === 'exact' ? 'Полный путь' : labels[input]}
                    placeholder={
                      input === 'exact'
                        ? p.mac
                          ? '/Applications/Browser.app'
                          : 'C:\\Demo\\client.exe'
                        : input === 'name'
                          ? 'client.exe'
                          : 'Например, \\Browser\\ или client'
                    }
                    onChange={(e) => set(e.target.value)}
                  />
                </label>
                {pattern && (
                  <div className="matches">
                    <small>
                      Без учёта регистра.{' '}
                      {input === 'name'
                        ? 'Совпадут все файлы с таким именем.'
                        : 'Проверяется весь путь, включая имя файла.'}
                    </small>
                    {path.trim() &&
                      (valid ? (
                        <small className="warn">{valid}</small>
                      ) : (
                        <>
                          <b>Совпадений сейчас · {preview.length}</b>
                          <div>
                            {preview.map((a) => (
                              <small key={a.path}>{a.path}</small>
                            ))}
                          </div>
                        </>
                      ))}
                  </div>
                )}
              </>
            )}
            {p.mode !== 'demo' && (
              <button className="text-btn choose-file" type="button" onClick={choose}>
                <FolderOpen size={16} />
                {p.mac ? 'Выбрать приложение' : 'Выбрать EXE'}
              </button>
            )}
          </>
        )}
        {failed && <small className="warn">{failed}</small>}
        {shadow && (
          <small className="warn">
            Выше есть совпадение с правилом «{shadow.path}». Чтобы изменить приоритет, подними своё правило
            выше.
          </small>
        )}
        <div className="field">
          Выход {protocol === 'tcp' && !p.desktop ? ' · только TCP' : ''}
          <Target value={target} onChange={setTarget} />
          {target === 'proxy' && !p.current && <small>Провайдера можно добавить после сохранения.</small>}
        </div>
        {p.mac && (
          <div className="field">
            Протокол по IPv4
            <div className="tabs" role="group" aria-label="Протокол">
              {(['both', 'tcp', 'udp'] as const).map((value) => (
                <button
                  type="button"
                  key={value}
                  aria-pressed={protocol === value}
                  onClick={() => setProtocol(value)}
                >
                  {ruleProtocols[value]}
                </button>
              ))}
            </div>
            {target === 'proxy' && protocol !== 'tcp' && <small className="warn">{MAC_UDP_HINT}</small>}
          </div>
        )}
        <div className="option">
          Правило включено
          <Switch value={enabled} label="Включить правило" toggle={() => setEnabled(!enabled)} />
        </div>
        {p.mac && (
          <small>
            Путь к .app охватывает все программы внутри приложения. Для одного процесса укажи путь к
            исполняемому файлу.
          </small>
        )}
        {p.desktop && !p.mac && (
          <>
            <div className="option">
              <span>
                Только TCP<small>Выключи, чтобы включить и UDP.</small>
              </span>
              <Switch
                label="Только TCP"
                value={protocol === 'tcp'}
                toggle={() => setProtocol(protocol === 'tcp' ? undefined : 'tcp')}
              />
            </div>
            {p.interceptionEnabled && enabled && target === 'proxy' && (
              <small>
                {p.bridge === 'active'
                  ? 'Перехват обновится при сохранении.'
                  : 'Правило применится автоматически, когда будет доступен перехват.'}{' '}
                Для новых соединений по IPv4, кроме DNS и локальных адресов.
              </small>
            )}
            {match === 'contains' && (
              <small>
                Учитываются только запущенные совпадения. Для новых программ примени правила заново.
              </small>
            )}
          </>
        )}
        {(error || over) && (
          <p role="alert">{over ? 'Лимит в 64 правила превышен.' : p.bridgeProblem || error}</p>
        )}
        <footer>
          {item && (
            <button
              className="icon-btn delete"
              title="Удалить правило"
              aria-label="Удалить правило"
              type="button"
              disabled={!!p.busy || p.rulesLocked}
              onClick={() => setDeleting(true)}
            >
              <Trash2 size={18} />
            </button>
          )}
          <button className="secondary" type="button" disabled={p.busy === 'rules'} onClick={close}>
            Отмена
          </button>
          <button
            className="primary"
            type="submit"
            disabled={!path.trim() || over || p.rulesLocked || !!p.busy}
          >
            {item ? 'Сохранить' : selected.length ? 'Добавить правила · ' + count : 'Добавить правило'}
          </button>
        </footer>
      </form>
    </Modal>
  )
}
