import {useEffect, useState} from 'react'
import {useInfiniteQuery} from '@tanstack/react-query'
import {X} from 'lucide-react'
import {api, path, type Page} from './api'
import {deviceScope, type DeviceSelection} from './DeviceMultiFilter'
import {FilterControl, FilterDialog, type FilterValue} from './FilterPicker'
import {useLanguage} from './i18n'
import {Button} from './ui'

export type WebFilterSelection = string[] | {excluded: string[]}
const MAX_CHOICES = 40
type Facet = 'server' | 'method'

const captions = {
  server: {
    filter: 'Sunucuları filtrele', clear: 'Sunucu filtresini temizle', selected: '{count} sunucu seçili',
    excluded: '{count} sunucu hariç', all: 'Tüm sunucular seçili', selectAll: 'Tüm sunucuları seç',
    title: 'HTTP / HTTPS için sunucu seç', missing: 'Sunucu bilgisi yok', search: 'Sunucu ara',
    placeholder: 'Sunucu adı veya IP adresi', selectedList: 'Seçilen sunucular', excludedList: 'Hariç tutulan sunucular',
    reselect: '{name} sunucusunu tekrar seç', empty: 'Eşleşen sunucu bulunamadı.', more: 'Daha fazla sunucu göster',
    limit: 'En fazla {count} sunucu seçilebilir veya hariç tutulabilir.',
  },
  method: {
    filter: 'Yöntemleri filtrele', clear: 'Yöntem filtresini temizle', selected: '{count} yöntem seçili',
    excluded: '{count} yöntem hariç', all: 'Tüm yöntemler seçili', selectAll: 'Tüm yöntemleri seç',
    title: 'HTTP / HTTPS için yöntem seç', missing: 'Yöntem bilgisi yok', search: 'Yöntem ara',
    placeholder: 'Örn. GET veya POST', selectedList: 'Seçilen yöntemler', excludedList: 'Hariç tutulan yöntemler',
    reselect: '{name} yöntemini tekrar seç', empty: 'Eşleşen yöntem bulunamadı.', more: 'Daha fazla yöntem göster',
    limit: 'En fazla {count} yöntem seçilebilir veya hariç tutulabilir.',
  },
}
type OptionsScope = {session: number; hidden: boolean; protocol?: FilterValue; devices: DeviceSelection; domain?: string; facet: Facet}

export default function HttpFacetFilter({selected, change, ...scope}: OptionsScope & {
  selected?: WebFilterSelection; change: (selection?: WebFilterSelection) => void
}) {
  const {t, number} = useLanguage()
  const strings = captions[scope.facet]
  const label = !selected ? t(strings.filter) : Array.isArray(selected)
    ? t(strings.selected, {count: number(selected.length)})
    : selected.excluded.length ? t(strings.excluded, {count: number(selected.excluded.length)}) : t(strings.all)
  return <FilterControl label={label} active={!!selected} clear={() => change()} clearLabel={t(strings.clear)}>
    {close => <FacetPicker {...scope} selected={selected} close={close}
      apply={next => {change(next); close()}}/>}
  </FilterControl>
}

function FacetPicker({session, hidden, protocol, devices, domain, facet, selected, close, apply}: OptionsScope & {
  selected?: WebFilterSelection; close: () => void; apply: (selection?: WebFilterSelection) => void
}) {
  const {t, number} = useLanguage()
  const strings = captions[facet]
  const [draft, setDraft] = useState<WebFilterSelection>(selected ?? [])
  const [input, setInput] = useState('')
  const [search, setSearch] = useState('')
  useEffect(() => {
    const timer = setTimeout(() => setSearch(input.trim()), 200)
    return () => clearTimeout(timer)
  }, [input])
  const {deviceIds, allDevices, excludedDeviceIds} = deviceScope(devices)
  const scope = {include_hidden: hidden, protocol, domain, filter: search, device_ids: deviceIds,
    all_devices: allDevices, excluded_device_ids: excludedDeviceIds}
  const options = useInfiniteQuery({
    queryKey: ['session', session, 'http-filter-options', facet, scope],
    initialPageParam: 1,
    queryFn: ({signal, pageParam}) => api<Page<Record<Facet, string>>>(path(session, 'http/' + facet + '-options', {...scope, page: pageParam}), {signal}),
    getNextPageParam: page => page.has_more ? page.page + 1 : undefined,
    staleTime: 30_000,
  })
  const values = options.data?.pages.flatMap(page => page.items.map(item => item[facet])) ?? []
  const manual = Array.isArray(draft)
  const entries = manual ? draft : draft.excluded
  const listed = new Set(entries)
  const atLimit = entries.length >= MAX_CHOICES
  const title = t(strings.title)
  const label = (value: string) => value === '~' ? t(strings.missing) : value
  const hint = facet === 'method' ? undefined : domain
    ? 'Bu alan adının sunucu IP adresleri listelenir. Seçim paketlere ve HTTP / HTTPS kayıtlarına uygulanır.'
    : 'Sunucular bu yakalamadaki HTTP Host ve TLS sunucu adlarından gelir. Ad yoksa belirlenebilen sunucu IP adresi kullanılır.'

  function toggle(value: string) {
    const next = listed.has(value) ? entries.filter(entry => entry !== value) : [...entries, value]
    setDraft(manual ? next : {excluded: next})
  }

  return <FilterDialog title={title} close={close}
    hint={hint}
    apply={() => apply(manual && !entries.length ? undefined : draft)} clear={() => setDraft([])}
    clearDisabled={manual && !entries.length} extras={<Button type="button" onClick={() => setDraft({excluded: []})}
      disabled={!manual && !entries.length}>{t(strings.selectAll)}</Button>}>
    <input className="filter-picker-search" data-dialog-focus type="search" aria-label={t(strings.search)}
      placeholder={t(strings.placeholder)} value={input} maxLength={250} onChange={event => setInput(event.target.value)}/>
    {!!entries.length && <div className="chips filter-picker-selected" aria-label={t(manual ? strings.selectedList : strings.excludedList)}>
      {entries.map(value => <Button type="button" key={value} data-filter-active="true"
        aria-label={t(manual ? '{name} seçimini kaldır' : strings.reselect, {name: label(value)})}
        onClick={() => toggle(value)}>{label(value)}<X size={13}/></Button>)}
    </div>}
    <div className="filter-picker-options" role="group" aria-label={title}>
      {options.isPending ? <p role="status">{t('Yükleniyor…')}</p> : options.isError ? <p role="alert">{t('Veri alınamadı')}</p>
        : values.length ? values.map(value => <label className="filter-picker-option" key={value}>
          <input type="checkbox" checked={listed.has(value) === manual} disabled={atLimit && !listed.has(value)}
            onChange={() => toggle(value)}/><span>{label(value)}</span>
        </label>) : <p>{t(strings.empty)}</p>}
      {options.hasNextPage && <Button type="button" disabled={options.isFetchingNextPage} onClick={() => void options.fetchNextPage()}>
        {t(strings.more)}
      </Button>}
    </div>
    {atLimit && <small role="status">{t(strings.limit, {count: number(MAX_CHOICES)})}</small>}
  </FilterDialog>
}
