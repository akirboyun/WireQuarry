import {createContext, useContext, useEffect, useMemo, useState, type ReactNode} from 'react'
import {english, turkish} from './translations'

export type Language = 'tr' | 'en'
export type Translate = (message: string, values?: Record<string, string | number>) => string

function settings(language: Language) {
  const locale = language === 'en' ? 'en-US' : 'tr-TR'
  const integers = new Intl.NumberFormat(locale)
  const decimals = new Intl.NumberFormat(locale, {maximumFractionDigits: 1})
  const clock = new Intl.DateTimeFormat(locale, {hour: '2-digit', minute: '2-digit', second: '2-digit'})
  const t: Translate = (message, values) => {
    const status = /^İstek başarısız \((\d+)\)\.$/.exec(message)
    if (status) return t('İstek başarısız ({status}).', {status: status[1]})
    let text = message
    if (language === 'en' && Object.hasOwn(english, message)) text = english[message]
    else if (Object.hasOwn(turkish, message)) text = turkish[message]
    else if (Object.hasOwn(english, message)) text = message.replace(/^\p{Ll}(?!\p{Ll}*\p{Lu})/u, letter => letter.toLocaleUpperCase('tr-TR'))
    return values ? text.replace(/\{(\w+)\}/g, (token, key) => String(values[key] ?? token)) : text
  }
  return {
    language, locale, t,
    number: (value: number) => integers.format(value),
    time: (value: number) => clock.format(new Date(value * 1000)),
    bytes: (value: number) => {
      const unit = value < 1024 ? 0 : Math.min(3, Math.floor(Math.log(value) / Math.log(1024)))
      const format = unit === 0 ? integers : decimals
      return `${format.format(value / 1024 ** unit)} ${['B', 'KB', 'MB', 'GB'][unit]}`
    },
    duration: (value: number) => {
      const seconds = Math.floor(value)
      if (seconds < 60) return `${decimals.format(value)} ${language === 'en' ? 's' : 'sn'}`
      return [Math.floor(seconds / 3600), Math.floor(seconds / 60) % 60, seconds % 60]
        .map(part => String(part).padStart(2, '0')).join(':')
    },
  }
}

const Context = createContext<ReturnType<typeof settings> & {setLanguage: (language: Language) => void}>({
  ...settings('tr'), setLanguage: () => {},
})

export function LanguageProvider({children}: {children: ReactNode}) {
  const [language, setLanguage] = useState<Language>(() => (localStorage.getItem('wirequarry.language') ?? localStorage.getItem('packetlens.language')) === 'en' ? 'en' : 'tr')
  useEffect(() => {
    document.documentElement.lang = language
    localStorage.setItem('wirequarry.language', language)
  }, [language])
  const value = useMemo(() => ({...settings(language), setLanguage}), [language])
  return <Context.Provider value={value}>{children}</Context.Provider>
}

export const useLanguage = () => useContext(Context)

export function alertDescription(t: Translate, message: string) {
  const arp = /^(.+) birden fazla MAC adresiyle bildirildi\.$/.exec(message)
  if (arp) return t('{ip} birden fazla MAC adresiyle bildirildi.', {ip: arp[1]})
  const port = /^Dış hedefte sınıflandırılmamış port (\d+) kullanıldı\.$/.exec(message)
  if (port) return t('Dış hedefte sınıflandırılmamış port {port} kullanıldı.', {port: port[1]})
  return t(message)
}
