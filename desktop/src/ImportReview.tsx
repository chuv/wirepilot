import { useEffect, useRef, useState } from 'react'
import { invoke } from '@tauri-apps/api/core'
import { Modal } from './Forms'
import { t, numbered } from './i18n.ts'
import { countryName, type ServerNode } from './model'
import type { Stored } from './ConfigEditor'

type Review = { title: string; node?: ServerNode }

// Keep the pending encrypted copies in the import transaction. Going back
// rolls them all back, without repeating earlier downloads or registrations.
export function useImportReview() {
  const [review, setReview] = useState<Review>()
  const [checked, setChecked] = useState(false)
  const pending = useRef<(accepted: boolean) => void>(undefined)
  useEffect(() => () => pending.current?.(false), [])

  function ask(title: string, node?: ServerNode) {
    return new Promise<boolean>((resolve) => {
      pending.current = resolve
      setChecked(false)
      setReview({ title, node })
    })
  }
  function finish(accepted: boolean) {
    pending.current?.(accepted)
    pending.current = undefined
    setReview(undefined)
  }
  async function register(stored: Stored, title: string) {
    if (!stored.id.startsWith('preview:') || !stored.device_required || stored.servers)
      throw Error('source_missing')
    if (!(await ask(title))) {
      await invoke('discard_source', { id: stored.id }).catch(() => {})
      throw Error('import_cancelled')
    }
    return invoke<Stored>('save_source', { source: stored.id, confirmDevice: true })
  }

  const node = review?.node
  const dialog = review && (
    <Modal title={review.title} close={() => finish(false)}>
      <div className="source-review">
        {node ? (
          <>
            <p className="warn">{t('Прежний сервер или его параметры изменились. Сохранить новый выбор?')}</p>
            <strong>
              {[
                numbered(node.index + 1),
                node.country && countryName(node.country),
                node.label,
                node.protocol === 'VLESS · no TLS' ? t('VLESS без TLS') : node.protocol,
              ]
                .filter(Boolean)
                .join(' · ')}
            </strong>
          </>
        ) : (
          <>
            <div className="notice import-warning">
              <strong>{t('Провайдер требует идентификатор устройства (HWID)')}</strong>
              <span>
                {t(
                  'WirePilot создаст для этого сервера постоянный ID без серийного номера компьютера. Регистрация может занять место в лимите устройств даже при отмене импорта.',
                )}
              </span>
            </div>
            <label className="import-consent">
              <input type="checkbox" checked={checked} onChange={(e) => setChecked(e.target.checked)} />
              {t('Отправлять ID при загрузке и обновлении этой подписки.')}
            </label>
          </>
        )}
        <footer>
          <button type="button" className="secondary" data-focus onClick={() => finish(false)}>
            {t('Отмена')}
          </button>
          <button type="button" className="primary" disabled={!node && !checked} onClick={() => finish(true)}>
            {node ? t('Сохранить') : t('Отправить ID и загрузить')}
          </button>
        </footer>
      </div>
    </Modal>
  )
  return { ask, register, dialog }
}
