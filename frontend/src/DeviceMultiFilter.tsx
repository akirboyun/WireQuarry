import {useEffect, useState} from 'react'
import {useInfiniteQuery} from '@tanstack/react-query'
import {X} from 'lucide-react'
import {deviceOptions, devicesKey} from './api'
import {FilterControl, FilterDialog} from './FilterPicker'
import {useLanguage} from './i18n'
import {Button} from './ui'

export type DeviceChoice = {id: number; label?: string}
export type DeviceSelection = DeviceChoice[] | 'all' | {excluded: DeviceChoice[]}

export function deviceScope(selection?: DeviceSelection) {
  const sortedIds = (choices: DeviceChoice[]) => choices.map(device => device.id).sort((a, b) => a - b)
  return {
    deviceIds: Array.isArray(selection) ? sortedIds(selection) : undefined,
    allDevices: (selection !== undefined && !Array.isArray(selection)) || undefined,
    excludedDeviceIds: selection && selection !== 'all' && !Array.isArray(selection) ? sortedIds(selection.excluded) : undefined,
  }
}

function toggleDevice(selection: DeviceSelection, item: DeviceChoice, checked: boolean): DeviceSelection {
  if (Array.isArray(selection)) return checked ? [...selection, item] : selection.filter(device => device.id !== item.id)
  const current = selection === 'all' ? [] : selection.excluded
  const excluded = checked ? current.filter(device => device.id !== item.id) : [...current, item]
  return excluded.length ? {excluded} : 'all'
}

const MAX_DEVICES = 40

export default function DeviceMultiFilter({session, hidden, selected, change, title, hint}: {
  session: number; hidden: boolean; selected: DeviceSelection; change: (devices: DeviceSelection) => void;
  title: string; hint: string;
}) {
  const {t, number} = useLanguage()
  const active = !Array.isArray(selected) || selected.length > 0
  const label = Array.isArray(selected) ? selected.length ? t('{count} cihaz seçili', {count: number(selected.length)}) : t('Cihazları filtrele')
    : selected === 'all' ? t('Tüm cihazlar seçili') : t('{count} cihaz hariç', {count: number(selected.excluded.length)})
  return <FilterControl label={label} active={active} clear={() => change([])} clearLabel={t('Cihaz filtresini temizle')}>
    {close => <DevicePicker session={session} hidden={hidden} selected={selected} title={title} hint={hint}
      close={close} apply={next => {change(next); close()}}/>}
  </FilterControl>
}

function DevicePicker({session, hidden, selected, title, hint, apply, close}: {
  session: number; hidden: boolean; selected: DeviceSelection; title: string; hint: string;
  apply: (next: DeviceSelection) => void; close: () => void;
}) {
  const {t, number} = useLanguage()
  const [draft, setDraft] = useState(selected)
  const [input, setInput] = useState('')
  const [search, setSearch] = useState('')
  useEffect(() => {
    const timeout = setTimeout(() => setSearch(input.trim()), 200)
    return () => clearTimeout(timeout)
  }, [input])
  const options = useInfiniteQuery({
    queryKey: [...devicesKey(session, hidden), 'multi-options', search], initialPageParam: 1,
    queryFn: ({signal, pageParam}) => deviceOptions(session, hidden, signal, {filter: search, page: pageParam, include_risk: false}),
    getNextPageParam: page => page.has_more ? page.page + 1 : undefined,
  })
  const choices = options.data?.pages.flatMap(page => page.items) ?? []
  const manual = Array.isArray(draft)
  const chips = manual ? draft : draft === 'all' ? [] : draft.excluded
  const listed = new Set(chips.map(device => device.id))
  return <FilterDialog title={t(title)} close={close} hint={hint} apply={() => apply(draft)} clear={() => setDraft([])}
    clearDisabled={manual && !chips.length} extras={<Button type="button" onClick={() => setDraft('all')}
      disabled={draft === 'all'}>{t('Tüm cihazları seç')}</Button>}>
    <input className="filter-picker-search" data-dialog-focus aria-label={t('Cihaz ara')}
      placeholder={t('Cihaz adı, IP veya MAC')} maxLength={250} value={input} onChange={event => setInput(event.target.value)}/>
    {!!chips.length && <div className="chips filter-picker-selected" aria-label={t(manual ? 'Seçilen cihazlar' : 'Hariç tutulan cihazlar')}>
      {chips.map(device => {
        const label = choices.find(item => item.id === device.id)?.label || device.label || t('Cihaz #{id}', {id: device.id})
        return <Button key={device.id} type="button" aria-label={t(manual ? '{name} seçimini kaldır' : '{name} cihazını tekrar seç', {name: label})}
          data-filter-active="true" onClick={() => setDraft(current => toggleDevice(current, device, !manual))}>
          {label}<X size={13}/>
        </Button>
      })}
    </div>}
    <div className="filter-picker-options" role="group" aria-label={t('Cihazlar')}>
      {options.isPending ? <p role="status">{t('Yükleniyor…')}</p> : options.isError ? <p role="alert">{t('Veri alınamadı')}</p> :
        choices.length ? choices.map(device => {
          const checked = manual ? listed.has(device.id) : !listed.has(device.id)
          return <label key={device.id} className="filter-picker-option">
            <input type="checkbox" checked={checked} disabled={manual && !checked && chips.length >= MAX_DEVICES}
              onChange={event => {
                const enabled = event.target.checked
                setDraft(current => toggleDevice(current, {id: device.id, label: device.label}, enabled))
              }}/>
            <span>{device.label}</span><small>{device.address} · #{device.id}</small>
          </label>
        }) : <p>{t('Eşleşen cihaz yok.')}</p>}
      {options.hasNextPage && <Button type="button" disabled={options.isFetchingNextPage} onClick={() => void options.fetchNextPage()}>
        {t('Daha fazla cihaz göster')}
      </Button>}
    </div>
    {manual && chips.length >= MAX_DEVICES && <small role="status">{t('En fazla {count} cihaz seçilebilir.', {count: number(MAX_DEVICES)})}</small>}
  </FilterDialog>
}
