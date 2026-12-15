import {useEffect, useRef, useState, type ReactNode} from 'react'
import type {ColumnFilters} from './api'
import ColumnFilterBar, {ColumnFilterHeader} from './ColumnFilterBar'
import {ChoiceFilter, type FilterValue} from './FilterPicker'
import {useDetailRows} from './DetailRows'
import {useLanguage} from './i18n'
import TablePagination, {PAGE_SIZES} from './TablePagination'
import {Placeholder} from './ui'

const CATALOG_PAGE_SIZES = [5, 10, 25, ...PAGE_SIZES]

export type CatalogColumn<Row> = {
  key: string; title: string; width: string; text?: (row: Row) => string;
  render?: (row: Row) => ReactNode; className?: string;
}

function fold(text: string) {
  return text.normalize('NFC').toLowerCase().replace(/[ı\u0307]/g, letter => letter === 'ı' ? 'i' : '')
}

export default function CatalogTable<Row>({title, titleId, rows, columns, rowKey, emptyTitle, detailKey, isEnabled}: {
  title: string; titleId: string; rows: Row[]; columns: CatalogColumn<Row>[]; rowKey: (row: Row) => string | number; emptyTitle: string;
  detailKey?: string | number; isEnabled?: (row: Row) => boolean;
}) {
  const {t} = useLanguage()
  const [filters, setFilters] = useState<ColumnFilters>({})
  const [status, setStatus] = useState<FilterValue<'active' | 'inactive'>>()
  const [page, setPage] = useState(1)
  const [pageSize, setPageSize] = useState(10)
  const [clicked, setClicked] = useState<string | number>()
  const {viewed, markDetail} = useDetailRows(titleId)
  const firstFilter = useRef<HTMLButtonElement>(null)
  const scroll = useRef<HTMLDivElement>(null)
  const predicates = columns.flatMap(column => {
    const value = fold(filters[column.key]?.trim() ?? '')
    const text = column.text
    return text && value ? [(row: Row) => fold(text(row)).includes(value)] : []
  })
  if (isEnabled && status) predicates.push(row => isEnabled(row) === (status === 'active'))
  const matches = rows.filter(row => predicates.every(predicate => predicate(row)))
  const lastPage = Math.max(1, Math.ceil(matches.length / pageSize))
  const activePage = Math.min(page, lastPage)
  const visibleRows = matches.slice((activePage - 1) * pageSize, activePage * pageSize)
  const style = {gridTemplateColumns: columns.map(column => column.width).join(' ')}
  const firstColumn = columns.findIndex(column => column.text !== undefined)

  useEffect(() => {scroll.current?.scrollTo({top: 0})}, [activePage, pageSize, filters, status])
  useEffect(() => {
    if (detailKey !== undefined) markDetail(detailKey)
  }, [detailKey, markDetail])

  function changeFilter(key: string, value: string) {
    setFilters(current => ({...current, [key]: value}))
    setPage(1)
  }

  return <section className="catalog-table" aria-labelledby={titleId}>
    <h2 id={titleId}>{t(title)}</h2>
    <ColumnFilterBar count={predicates.length} focusFilters={() => firstFilter.current?.click()}
      scopeControls={isEnabled && <ChoiceFilter label="Kural durumu" single value={status}
        options={[{value: 'active', label: t('Aktif')}, {value: 'inactive', label: t('Pasif')}]}
        change={value => {setStatus(value); setPage(1)}}/>}
      clearFilters={() => {setFilters({}); setStatus(undefined); setPage(1)}}/>
    <div className="panel table-panel">
      <div ref={scroll} className="table-scroll" role="table" aria-labelledby={titleId} aria-rowcount={matches.length}>
        <div className="table-head data-row" role="row" style={style}>
          {columns.map((column, index) => <ColumnFilterHeader key={column.key}
            title={t(column.title)} value={filters[column.key]} fieldRef={index === firstColumn ? firstFilter : undefined}
            change={column.text ? value => changeFilter(column.key, value) : undefined}/>)}
        </div>
        {visibleRows.map(row => {
          const key = rowKey(row)
          return <div className="data-row catalog-row stateful-row" role="row" key={key} style={style}
            data-selected={clicked === key || undefined} data-detail={detailKey === key || viewed?.has(key) || undefined} tabIndex={0}
            onClick={() => setClicked(key)} onKeyDown={event => {
              if (event.target === event.currentTarget && (event.key === 'Enter' || event.key === ' ')) {
                event.preventDefault(); setClicked(key)
              }
            }}>
            {columns.map(column => <span role="cell" key={column.key} className={column.className}>
              {column.render ? column.render(row) : column.text?.(row)}
            </span>)}
          </div>
        })}
        {!visibleRows.length && <div className="table-state"><Placeholder title={t(
          rows.length ? 'Eşleşen kayıt bulunamadı' : emptyTitle
        )}/></div>}
      </div>
      <TablePagination total={matches.length} page={activePage} size={pageSize} sizes={CATALOG_PAGE_SIZES}
        hasMore={activePage < lastPage} changePage={setPage} changeSize={size => {setPageSize(size); setPage(1)}}/>
    </div>
  </section>
}
