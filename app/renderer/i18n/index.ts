import { useAppStore } from '../store/useAppStore'
import enUS from './en-US.json'
import zhCN from './zh-CN.json'

export type Locale = 'zh-CN' | 'en-US'
export type I18nKey = keyof typeof zhCN

const DICTIONARIES: Record<Locale, Record<I18nKey, string>> = {
  'zh-CN': zhCN,
  'en-US': enUS,
}

export function translate(locale: Locale, key: I18nKey, params?: Record<string, string | number>): string {
  const raw = DICTIONARIES[locale]?.[key] ?? DICTIONARIES['zh-CN'][key] ?? key
  if (!params) return raw
  return raw.replace(/\{\{(\w+)\}\}/g, (_, k: string) => String(params[k] ?? ''))
}

export function useI18n() {
  const locale = useAppStore((s) => s.locale)
  const setLocale = useAppStore((s) => s.setLocale)
  const t = (key: I18nKey, params?: Record<string, string | number>) => translate(locale, key, params)
  return { locale, setLocale, t }
}
