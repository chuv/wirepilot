import { english } from './english.ts'

export const languageKey = 'wirepilot.language'
export type Language = 'ru' | 'en'
export const russianLabel = 'Русский'

// One WebView, one live session. Changing language re-renders Shell in
// place without resetting the provider controller or the active VPN.
export let language: Language = 'ru'

export function supportedLanguage(locale: string): Language {
  return /^ru(?:[-_]|$)/i.test(locale) ? 'ru' : 'en'
}

export function setLanguage(next: Language) {
  language = next
  document.documentElement.lang = next
}

export type Message = keyof typeof english
export function t(message: Message): string {
  return language === 'ru' ? message : english[message]
}

export function numbered(value: number) {
  return (language === 'ru' ? '№ ' : '#') + value
}

export function quote(text: string) {
  return language === 'ru' ? '«' + text + '»' : '“' + text + '”'
}
