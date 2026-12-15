import type {GuidePage} from './pageTours'
import {useState, type ReactNode, type Ref} from 'react'
import {createPortal} from 'react-dom'
import {Filter, X} from 'lucide-react'
import {useLanguage} from './i18n'
import {Button, Dialog} from './ui'

export function FilterControl({label, active, clear, children, disabled, triggerRef, id, compact, clearLabel, summary, onOpen}: {
  label: string; active: boolean; clear: () => void; children: (close: () => void) => ReactNode
  onOpen?: () => void; disabled?: boolean; triggerRef?: Ref<HTMLButtonElement>; id?: string; compact?: boolean; clearLabel?: string; summary?: string
}) {
  const {t} = useLanguage()
  const [open, setOpen] = useState(false)
  return <div className={compact ? 'filter-picker filter-picker-compact' : 'filter-picker'}>
    <Button id={id} ref={triggerRef} type="button" aria-label={label} aria-haspopup="dialog" aria-expanded={open}
      title={summary ? label + ' · ' + summary : label} data-filter-active={active} disabled={disabled} onClick={() => {onOpen?.(); setOpen(true)}}>
      <Filter size={15}/>{!compact && <span className="filter-picker-label">{label}</span>}{!compact && summary &&
        <span className="filter-picker-summary" aria-hidden="true">{summary}</span>}
    </Button>
    {active && <Button type="button" className="icon-btn" aria-label={clearLabel ?? t('{name} temizle', {name: label})}
      disabled={disabled} onClick={clear}><X size={15}/></Button>}
    {open && children(() => setOpen(false))}
  </div>
}

export function FilterDialog({title, close, hint, children, apply, clear, clearDisabled, extras, guide}: {
  title: string; close: () => void; hint?: string; children: ReactNode; apply: () => void
  clear: () => void; clearDisabled?: boolean; extras?: ReactNode; guide?: GuidePage
}) {
  const {t} = useLanguage()
  return createPortal(<Dialog guide={guide} title={title} close={close} className="filter-dialog">
    <form className="filter-dialog-form" onSubmit={event => {event.preventDefault(); event.stopPropagation(); apply()}}>
      {hint && <p className="muted">{t(hint)}</p>}
      {children}
      <div className="dialog-actions">
        {extras}
        <Button type="button" disabled={clearDisabled} onClick={clear}>{t('Seçimi temizle')}</Button>
        <Button type="submit" variant="primary">{t('Filtreyi uygula')}</Button>
      </div>
    </form>
  </Dialog>, document.body)
}

export type Choice<T extends string> = {value: T; label: string}
export type FilterValue<T extends string = string> = T | T[]
export const choicesOf = <T extends string>(value?: FilterValue<T>): T[] => Array.isArray(value) ? value : value ? [value] : []
export function compactChoice<T extends string>(values: T[]): FilterValue<T> | undefined {
  return values.length > 1 ? values : values[0]
}

export function ChoiceFilter<T extends string>({id, label, options, value, change, single, disabled, compact}: {
  label: string; options: readonly Choice<T>[]; value?: FilterValue<T>; change: (value?: FilterValue<T>) => void
  id?: string; single?: boolean; disabled?: boolean; compact?: boolean
}) {
  const {t, number} = useLanguage()
  const title = t(label)
  const selected = choicesOf(value)
  const summary = selected.length > 1 ? number(selected.length)
    : options.find(item => item.value === selected[0])?.label
  return <FilterControl compact={compact} id={id} label={title} active={selected.length > 0} clear={() => change()} disabled={disabled} summary={summary}>
    {close => <ChoicesDialog title={title} options={options} selected={selected} single={single} close={close}
      apply={next => {change(compactChoice(next)); close()}}/>}
  </FilterControl>
}

export function ChoicesDialog<T extends string>({title, options, selected, single, close, apply}: {
  title: string; options: readonly Choice<T>[]; selected: T[]; single?: boolean
  close: () => void; apply: (next: T[]) => void
}) {
  const {t, locale} = useLanguage()
  const [draft, setDraft] = useState(selected)
  const [search, setSearch] = useState('')
  const normalized = search.trim().toLocaleLowerCase(locale)
  const matches = options.filter(item => item.label.toLocaleLowerCase(locale).includes(normalized))
  const selectedSet = new Set(draft)
  const all = options.length > 0 && options.every(item => selectedSet.has(item.value))
  function toggle(value: T, checked: boolean) {
    setDraft(current => checked ? single ? [value] : [...current, value] : current.filter(item => item !== value))
  }
  return <FilterDialog title={title} close={close} clear={() => setDraft([])} clearDisabled={!draft.length}
    apply={() => apply(draft)} extras={!single && <Button type="button" disabled={all || !options.length}
      onClick={() => setDraft(options.map(item => item.value))}>{t('Tüm seçenekleri seç')}</Button>}>
    <input className="filter-picker-search" data-dialog-focus type="search" aria-label={t('Seçenek ara')} placeholder={t('Seçenek ara')}
      value={search} onChange={event => setSearch(event.target.value)}/>
    {!!draft.length && <div className="chips filter-picker-selected" aria-label={t('Seçilen değerler')}>
      {draft.map(value => {
        const label = options.find(item => item.value === value)?.label ?? value
        return <Button type="button" key={value} data-filter-active="true"
          aria-label={t('{name} seçimini kaldır', {name: label})} onClick={() => toggle(value, false)}>
          {label}<X size={13}/>
        </Button>
      })}
    </div>}
    <div className="filter-picker-options" role="group" aria-label={title}>
      {matches.length ? matches.map(item => <label key={item.value} className="filter-picker-option">
        <input type={single ? 'radio' : 'checkbox'} name={single ? 'filter-choice' : undefined} checked={selectedSet.has(item.value)}
          onChange={event => toggle(item.value, event.target.checked)}/><span>{item.label}</span>
      </label>) : <p>{t('Eşleşen seçenek bulunamadı.')}</p>}
    </div>
  </FilterDialog>
}

export function TextFilter({label, value, change, placeholder, compact, triggerRef, id, type, min}: {
  label: string; value: string; change: (value: string) => void; placeholder?: string; compact?: boolean
  triggerRef?: Ref<HTMLButtonElement>; id?: string; type?: 'text' | 'number'; min?: number
}) {
  return <FilterControl label={label} active={!!value} clear={() => change('')} compact={compact} triggerRef={triggerRef} id={id} summary={value}>
    {close => <TextDialog label={label} value={value} placeholder={placeholder} close={close} type={type} min={min}
      apply={next => {change(next); close()}}/>}
  </FilterControl>
}

function TextDialog({label, value, placeholder, close, apply, type, min}: {
  label: string; value: string; placeholder?: string; close: () => void; apply: (next: string) => void
  type?: 'text' | 'number'; min?: number
}) {
  const {t} = useLanguage()
  const [draft, setDraft] = useState(value)
  return <FilterDialog title={label} close={close} apply={() => apply(draft.trim())}
    clear={() => setDraft('')} clearDisabled={!draft}>
    <input className="filter-picker-search" data-dialog-focus aria-label={t('Filtre değeri')} placeholder={placeholder} type={type} min={min}
      value={draft} maxLength={250} onChange={event => setDraft(event.target.value)}/>
  </FilterDialog>
}
