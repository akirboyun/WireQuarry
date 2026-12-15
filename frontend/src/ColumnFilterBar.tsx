import {useEffect, useRef, useState, type ReactNode, type Ref} from 'react'
import {ChevronLeft, ChevronRight, ListFilter, X} from 'lucide-react'
import {ChoiceFilter, TextFilter, type FilterValue} from './FilterPicker'
import {useLanguage} from './i18n'
import {Button} from './ui'

export function ProtocolFilter({protocols, value, change}: {
  protocols: string[]; value?: FilterValue; change: (protocol?: FilterValue) => void;
}) {
  return <ChoiceFilter label="Protokol filtresi" options={protocols.map(protocol => ({value: protocol, label: protocol}))}
    value={value} change={change}/>
}

export function ColumnFilterHeader({title, value, change, fieldRef, placeholder}: {
  title: string; value?: string; change?: (value: string) => void; fieldRef?: Ref<HTMLButtonElement>; placeholder?: string;
}) {
  const {t} = useLanguage()
  return <div role="columnheader" aria-label={title}>
    <div className="column-filter" data-filter-active={!!value?.trim()}>
      <span>{title}</span>
      {change && <TextFilter label={t('{name} sütun filtresi', {name: title})} value={value ?? ''} change={change}
        placeholder={placeholder} compact triggerRef={fieldRef}/>}
    </div>
  </div>
}

export default function ColumnFilterBar({count, focusFilters, clearFilters, scopeControls}: {
  count: number; focusFilters: () => void; clearFilters: () => void; scopeControls?: ReactNode;
}) {
  const {t, number} = useLanguage()
  const strip = useRef<HTMLDivElement>(null)
  const content = useRef<HTMLDivElement>(null)
  const [edges, setEdges] = useState({left: false, right: false})

  function updateEdges() {
    const element = strip.current
    if (!element) return
    const left = element.scrollLeft > 2
    const right = element.scrollLeft + element.clientWidth < element.scrollWidth - 2
    setEdges(previous => previous.left === left && previous.right === right ? previous : {left, right})
  }

  useEffect(() => {
    const observer = new ResizeObserver(updateEdges)
    if (strip.current) observer.observe(strip.current)
    if (content.current) observer.observe(content.current)
    return () => observer.disconnect()
  }, [])

  function move(direction: number) {
    const element = strip.current
    if (element) element.scrollBy({left: element.clientWidth * .75 * direction})
  }

  return <div className="filter-strip" role="group" aria-label={t('Tablo filtreleri')}>
    <Button className="filter-icon icon-btn" type="button" title={t('Sütun filtreleri')}
      aria-label={t('Sütun filtreleri')} onClick={focusFilters}>
      <ListFilter size={17}/>{count > 0 && <span className="column-filter-count">{number(count)}</span>}
    </Button>
    {scopeControls && <div ref={strip} className="filter-strip-scroll" onScroll={updateEdges}>
      <div ref={content} className="filter-strip-content">{scopeControls}</div>
    </div>}
    {count > 0 && <Button type="button" variant="ghost" title={t('Sütun filtrelerini temizle')}
      aria-label={t('Sütun filtrelerini temizle')} className="filter-clear icon-btn" onClick={clearFilters}><X size={14}/></Button>}
    {scopeControls && <div className="filter-strip-navigation">
      <Button type="button" variant="ghost" className="icon-btn" disabled={!edges.left} aria-label={t('Filtreleri sola kaydır')}
        onClick={() => move(-1)}><ChevronLeft size={15}/></Button>
      <Button type="button" variant="ghost" className="icon-btn" disabled={!edges.right} aria-label={t('Filtreleri sağa kaydır')}
        onClick={() => move(1)}><ChevronRight size={15}/></Button>
    </div>}
  </div>
}
