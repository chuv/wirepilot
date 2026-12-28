import { invoke } from '@tauri-apps/api/core'
import { ExternalLink } from 'lucide-react'
import { useState } from 'react'
import pages from '../src-tauri/smartproxy.json'
import type { SmartProxyStore } from './browser'
import { t } from './i18n.ts'
import type { Pilot } from './usePilot'

export function SmartProxyHint({ p, store }: { p: Pilot; store?: SmartProxyStore }) {
  const [failed, setFailed] = useState(false)
  const page = store ?? 'home'
  // A saved port can belong to another application if WirePilot couldn't bind it.
  const port = p.mode === 'demo' ? p.port : p.published
  const title = t('Открыть страницу SmartProxy в браузере')
  const name = (
    <>
      SmartProxy <ExternalLink size={12} aria-hidden="true" />
    </>
  )
  async function open() {
    setFailed(false)
    try {
      await invoke('open_smartproxy', { page })
    } catch {
      setFailed(true)
    }
  }
  return (
    <small className="smartproxy-hint">
      {store ? t('Для отдельных сайтов используй расширение') : t('Рекомендуем расширение')}{' '}
      {p.env.native ? (
        <button type="button" role="link" title={title} onClick={open}>
          {name}
        </button>
      ) : (
        <a href={pages[page]} target="_blank" rel="noopener noreferrer" title={title}>
          {name}
        </a>
      )}
      {store ? (
        <>
          {' ' + t('без перехвата браузера.') + ' '}
          {!port ? (
            t('Сначала настрой локальный прокси на вкладке «Обзор».')
          ) : (
            <>
              {t('В расширении выбери SOCKS5 и укажи адрес')}{' '}
              <span className="proxy-address">127.0.0.1:{port}</span>.
            </>
          )}
        </>
      ) : (
        ' ' + t('для правил по сайтам в браузере.')
      )}
      {failed && <span role="alert">{t('Не удалось открыть страницу SmartProxy.')}</span>}
    </small>
  )
}
