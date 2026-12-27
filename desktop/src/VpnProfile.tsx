import { useState } from 'react'
import { BadgeCheck, Download, LockKeyhole, Pencil, ShieldCheck, Trash2 } from 'lucide-react'
import { Modal, Question } from './Forms'
import type { Cisco } from './model'
import { problem, type Pilot } from './usePilot'

type Settings = { p: Pilot; oc: NonNullable<Cisco['openconnect']> }

function ManualProfile({ p, oc, close }: Settings & { close: () => void }) {
  const [host, setHost] = useState('')
  const [group, setGroup] = useState('')
  const [error, setError] = useState('')
  const locked = p.ciscoBusy || !!p.busy || oc.running
  const save = async () => {
    if (locked) return
    setError('')
    try {
      await p.saveVpn({ kind: 'configure', host, group })
      close()
    } catch (e) {
      setError(problem(e))
    }
  }
  return (
    <Modal title="Настройки OpenConnect" close={() => !p.ciscoBusy && close()}>
      <p className="explain">
        Укажи шлюз, который выдал администратор.{' '}
        {p.mac
          ? 'Если в Связке ключей macOS несколько подходящих сертификатов, выбери нужный в отдельном окне.'
          : 'WirePilot выберет единственный подходящий личный сертификат Windows.'}{' '}
        {oc.configured && 'Новые настройки заменят сохранённые.'}
      </p>
      <form
        autoComplete="off"
        onSubmit={(e) => {
          e.preventDefault()
          void save()
        }}
      >
        <label>
          DNS-имя шлюза
          <input
            data-focus
            required
            disabled={locked}
            autoComplete="off"
            spellCheck={false}
            placeholder="vpn.example.org"
            maxLength={253}
            value={host}
            onChange={(e) => setHost(e.target.value)}
          />
        </label>
        <label>
          Группа подключения
          <input
            disabled={locked}
            autoComplete="off"
            spellCheck={false}
            placeholder="Необязательно"
            maxLength={128}
            value={group}
            onChange={(e) => setGroup(e.target.value)}
          />
        </label>
        {error && <p role="alert">{error}</p>}
        <footer>
          <button type="button" className="secondary" disabled={p.ciscoBusy} onClick={close}>
            Отмена
          </button>
          <button type="submit" className="primary" disabled={locked || !host.trim()}>
            {p.ciscoBusy ? 'Сохраняю…' : oc.configured ? 'Заменить настройки' : 'Сохранить'}
          </button>
        </footer>
      </form>
    </Modal>
  )
}

export function VpnProfile({ p, oc }: Settings) {
  const [dialog, show] = useState<'import' | 'configure' | 'forget'>()
  const close = () => show(undefined)
  const locked = !!p.busy || p.ciscoBusy || oc.running
  const cisco = p.vpnClient === 'cisco'
  return (
    <section className="panel notes vpn-profile">
      <div className="panel-title">
        <h2>Профиль OpenConnect</h2>
        {oc.configured && (
          <button
            className="icon-btn delete"
            disabled={locked}
            aria-label="Удалить настройки OpenConnect"
            title="Удалить настройки OpenConnect"
            onClick={() => show('forget')}
          >
            <Trash2 size={17} />
          </button>
        )}
      </div>
      <div className="info">
        {oc.configured ? <BadgeCheck size={20} /> : <Download size={20} />}
        <div>
          <b>{oc.configured ? 'Настройки сохранены' : 'Настрой подключение'}</b>
          <p>
            {oc.running
              ? 'Для изменения настроек отключи OpenConnect.'
              : oc.configured
                ? 'WirePilot хранит зашифрованные настройки для твоей учётной записи.'
                : oc.importable
                  ? p.mac
                    ? 'Из Cisco можно перенести шлюз и группу. Для входа нужен личный сертификат в Связке ключей.'
                    : 'Перенеси шлюз, группу и выбор сертификата до удаления Cisco. Действующее подключение сохранится.'
                  : 'Введи имя шлюза и группу, если она нужна. Устанавливать Cisco не требуется.'}
          </p>
          {!oc.running && (
            <div className="vpn-actions">
              {oc.importable && (
                <button
                  className={oc.configured ? 'secondary' : 'primary'}
                  disabled={locked}
                  onClick={() => show('import')}
                >
                  <Download size={16} />
                  Из Cisco
                </button>
              )}
              <button
                className={oc.importable || oc.configured ? 'secondary' : 'primary'}
                disabled={locked}
                onClick={() => show('configure')}
              >
                <Pencil size={15} />
                {oc.configured ? 'Заменить вручную' : 'Ввести вручную'}
              </button>
            </div>
          )}
        </div>
      </div>
      <div className="info">
        <LockKeyhole size={20} />
        <div>
          <b>{p.mac ? 'Сертификат из Связки ключей' : 'Сертификат Windows'}</b>
          <p>
            Закрытый ключ остаётся в {p.mac ? 'Связке ключей macOS' : 'личном хранилище Windows'}. WirePilot
            не запрашивает файл ключа или пароль.
          </p>
          {p.mac && oc.configured && (
            <p>
              Если macOS запрашивает пароль для «dev.wirepilot.desktop.work-vpn.v1», это доступ к настройкам
              профиля. Для проверенной копии WirePilot выбери «Разрешать всегда», чтобы macOS запомнила выбор.
              После обновления запрос может повториться.
            </p>
          )}
        </div>
      </div>
      <div className="info">
        <ShieldCheck size={20} />
        <div>
          <b>{cisco ? 'Как перейти с Cisco' : 'Управление туннелем'}</b>
          <p>
            {p.mac
              ? cisco
                ? 'Для перехода отключи VPN в Cisco и выбери OpenConnect.'
                : 'При закрытии окна туннель продолжит работать. Выход из WirePilot отключит VPN.'
              : cisco
                ? 'Для перехода отключи VPN в Cisco и выбери OpenConnect. Чтобы управлять самой Cisco из WirePilot, выйди из клиента через трей. Службу оставь включённой.'
                : 'OpenConnect запускается вручную с правами администратора. В трее туннель продолжит работать. Выход из WirePilot отключит VPN.'}
          </p>
        </div>
      </div>
      {dialog === 'configure' && <ManualProfile p={p} oc={oc} close={close} />}
      {dialog === 'import' && (
        <Question
          title="Перенести настройки Cisco?"
          body={
            (p.mac
              ? 'WirePilot сохранит шлюз и группу из Cisco. Если в Связке ключей несколько разных сертификатов, выбери нужный. Копии одного сертификата считаются за один. '
              : 'WirePilot сохранит параметры последнего подключения Cisco для OpenConnect. ') +
            (oc.configured ? 'Текущий профиль OpenConnect будет заменён. ' : '') +
            'Туннель и настройки самой Cisco останутся без изменений.'
          }
          ok={oc.configured ? 'Заменить настройки' : 'Перенести'}
          close={close}
          confirm={() => p.saveVpn({ kind: 'import' })}
        />
      )}
      {dialog === 'forget' && (
        <Question
          title="Удалить настройки OpenConnect?"
          body="Чтобы подключиться снова, понадобится импорт или ручная настройка. Сертификат и настройки Cisco сохранятся."
          ok="Удалить"
          danger
          close={close}
          confirm={() => p.saveVpn({ kind: 'forget' })}
        />
      )}
    </section>
  )
}
