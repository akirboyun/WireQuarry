import {useMemo} from 'react'
import {ChevronDown} from 'lucide-react'
import {useLanguage, type Language} from './i18n'

// ISO 3166-1 alpha-2 country and territory codes. Intl provides the localized names.
const countryCodes = `
  AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ
  CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR
  GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT
  JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN
  MO MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY
  QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR
  TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW
`.trim().split(/\s+/)

const countryNames = {
  tr: new Intl.DisplayNames('tr', {type: 'region'}),
  en: new Intl.DisplayNames('en', {type: 'region'}),
}

// Job titles adapted from O*NET occupations and work covered by the NIST NICE Framework.
const positions: Record<string, [tr: string, en: string]> = {
  'soc-analyst': ['SOC analisti', 'SOC analyst'],
  'security-analyst': ['Siber güvenlik analisti', 'Cybersecurity analyst'],
  'security-engineer': ['Siber güvenlik mühendisi', 'Cybersecurity engineer'],
  'network-security-engineer': ['Ağ güvenliği mühendisi', 'Network security engineer'],
  'security-architect': ['Güvenlik mimarı', 'Security architect'],
  'incident-responder': ['Olay müdahale uzmanı', 'Incident responder'],
  'digital-forensics-analyst': ['Dijital adli bilişim analisti', 'Digital forensics analyst'],
  'threat-intelligence-analyst': ['Tehdit istihbaratı analisti', 'Threat intelligence analyst'],
  'penetration-tester': ['Sızma testi uzmanı', 'Penetration tester'],
  'security-consultant': ['Güvenlik danışmanı', 'Security consultant'],
  'grc-specialist': ['Yönetişim, risk ve uyum uzmanı', 'Governance, risk and compliance specialist'],
  'security-researcher': ['Güvenlik araştırmacısı', 'Security researcher'],
  'network-engineer': ['Ağ mühendisi', 'Network engineer'],
  'network-administrator': ['Ağ yöneticisi', 'Network administrator'],
  'systems-administrator': ['Sistem yöneticisi', 'Systems administrator'],
  'it-support-specialist': ['BT destek uzmanı', 'IT support specialist'],
  'cloud-engineer': ['Bulut mühendisi', 'Cloud engineer'],
  'devops-engineer': ['DevOps mühendisi', 'DevOps engineer'],
  'site-reliability-engineer': ['Site güvenilirliği mühendisi (SRE)', 'Site reliability engineer (SRE)'],
  'software-engineer': ['Yazılım mühendisi', 'Software engineer'],
  'data-analyst': ['Veri analisti', 'Data analyst'],
  'it-manager': ['BT yöneticisi', 'IT manager'],
  'security-manager': ['Bilgi güvenliği yöneticisi', 'Information security manager'],
  ciso: ['Bilgi güvenliği direktörü (CISO)', 'Chief information security officer (CISO)'],
  educator: ['Akademisyen veya eğitmen', 'Academic or educator'],
  student: ['Öğrenci', 'Student'],
  other: ['Diğer', 'Other'],
}

export function countryLabel(value: string, language: Language) {
  return countryCodes.includes(value) ? countryNames[language].of(value) ?? value : value
}

export function positionLabel(value: string, language: Language) {
  return Object.hasOwn(positions, value) ? positions[value][language === 'tr' ? 0 : 1] : value
}

type Option = {value: string; label: string}

export function ProfileSelect({label, value, options, change, empty, autoComplete}: {
  label: string; value: string; options: readonly Option[]; change: (value: string) => void;
  empty?: string; autoComplete?: string;
}) {
  return <label className="profile-select">{label}
    <span className="profile-select-control">
      <select value={value} autoComplete={autoComplete} onChange={event => change(event.target.value)}>
        {empty !== undefined && <option value="">{empty}</option>}
        {value && !options.some(option => option.value === value) && <option value={value}>{value}</option>}
        {options.map(option => <option key={option.value} value={option.value}>{option.label}</option>)}
      </select>
      <ChevronDown size={16} aria-hidden="true"/>
    </span>
  </label>
}

export function ProfileLocationAndPosition({country, position, changeCountry, changePosition}: {
  country: string; position: string; changeCountry: (value: string) => void; changePosition: (value: string) => void;
}) {
  const {language, t} = useLanguage()
  const choices = useMemo(() => {
    const collator = new Intl.Collator(language)
    const alphabetical = (left: Option, right: Option) => collator.compare(left.label, right.label)
    return {
      countries: countryCodes.map(value => ({value, label: countryLabel(value, language)})).sort(alphabetical),
      positions: Object.keys(positions).filter(value => value !== 'other')
        .map(value => ({value, label: positionLabel(value, language)})).sort(alphabetical)
        .concat({value: 'other', label: positionLabel('other', language)}),
    }
  }, [language])
  return <>
    <ProfileSelect label={t('Ülke')} value={country} options={choices.countries}
      empty={t('Ülke seçin')} autoComplete="country" change={changeCountry}/>
    <ProfileSelect label={t('Pozisyon')} value={position} options={choices.positions}
      empty={t('Pozisyon seçin')} change={changePosition}/>
  </>
}
