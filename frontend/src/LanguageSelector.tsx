import {ChevronDown} from 'lucide-react'
import {useLanguage, type Language} from './i18n'

const flags = {tr: '🇹🇷', en: '🇬🇧'}

export default function LanguageSelector() {
  const {language, setLanguage, t} = useLanguage()
  return <span className="language-control">
    <span aria-hidden="true">{flags[language]} <ChevronDown size={12}/></span>
    <select className="language-select" aria-label={t('Dil / Language')} value={language}
      onChange={event => setLanguage(event.target.value as Language)}>
      <option value="tr" lang="tr">{flags.tr} Türkçe</option>
      <option value="en" lang="en">{flags.en} English</option>
    </select>
  </span>
}
