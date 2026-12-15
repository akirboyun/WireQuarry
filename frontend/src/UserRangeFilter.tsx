import {useState} from 'react'
import {FilterControl, FilterDialog} from './FilterPicker'
import {useLanguage} from './i18n'

export type UserRange = {from: string; to: string; never: boolean}

export function inUserRange(value: number | string | null, range?: UserRange) {
  if (!range) return true
  if (range.never) return value === null
  if (value === null) return false
  if (typeof value === 'number') {
    return (!range.from || value >= Number(range.from)) && (!range.to || value <= Number(range.to))
  }
  // Use the same local calendar day as the last sign-in column.
  const date = new Date(value)
  const day = [date.getFullYear(), date.getMonth() + 1, date.getDate()].map(n => String(n).padStart(2, '0')).join('-')
  return (!range.from || day >= range.from) && (!range.to || day <= range.to)
}

type Props = {label: string; date?: boolean; value?: UserRange; change: (value?: UserRange) => void}
const empty = {from: '', to: '', never: false}

export default function UserRangeFilter(props: Props) {
  const {t} = useLanguage()
  const {label, value, change} = props
  const summary = value?.never ? t('Hiç giriş yapmamış') : value && [value.from || '…', value.to || '…'].join(' – ')
  return <FilterControl compact label={label} active={!!value} clear={() => change()} summary={summary}>
    {close => <RangeDialog {...props} close={close}/>}
  </FilterControl>
}

function RangeDialog({label, date, value, change, close}: Props & {close: () => void}) {
  const {t} = useLanguage()
  const [draft, setDraft] = useState(value ?? empty)
  const {from, to, never} = draft
  const type = date ? 'date' : 'number'
  return <FilterDialog title={label} guide="user-range" close={close} clear={() => setDraft(empty)}
    clearDisabled={!from && !to && !never} apply={() => {
      change(never ? {...empty, never} : from || to ? draft : undefined)
      close()
    }}>
    <div className="user-range-fields">
      <label>{t(date ? 'Başlangıç' : 'En az')}
        <input type={type} min={date ? undefined : 0} max={to || undefined} value={from} disabled={never}
          onChange={event => setDraft({...draft, from: event.target.value})}/>
      </label>
      <label>{t(date ? 'Bitiş' : 'En fazla')}
        <input type={type} min={from || (date ? undefined : 0)} value={to} disabled={never}
          onChange={event => setDraft({...draft, to: event.target.value})}/>
      </label>
      {date && <label className="user-range-never"><input type="checkbox" checked={never}
        onChange={event => setDraft({...draft, never: event.target.checked})}/>{t('Hiç giriş yapmamış')}</label>}
    </div>
  </FilterDialog>
}
