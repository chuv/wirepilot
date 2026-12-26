export interface Release {
  version: string
  size: number
}

// The native updater owns release selection and trust. Keep only the two display
// fields here and never round-trip an arbitrary manifest or a download URL.
export function newerRelease(value: unknown, current: string): Release | null {
  if (value === null) return null
  const { version, size } = (value ?? {}) as Partial<Release>
  const stable = /^(?:0|[1-9]\d*)(?:\.(?:0|[1-9]\d*)){2}$/
  if (
    typeof version !== 'string' ||
    !stable.test(version) ||
    !stable.test(current) ||
    typeof size !== 'number' ||
    !Number.isSafeInteger(size) ||
    size <= 0
  )
    throw Error('update_invalid')
  const next = version.split('.').map(Number)
  const previous = current.split('.').map(Number)
  if (![...next, ...previous].every(Number.isSafeInteger)) throw Error('update_invalid')
  const i = next.findIndex((part, index) => part !== previous[index])
  return i >= 0 && next[i] > previous[i] ? { version, size } : null
}
