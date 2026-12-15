import {Network} from 'lucide-react'
import {ProtocolFilter} from './ColumnFilterBar'
import DeviceMultiFilter, {deviceScope, type DeviceSelection} from './DeviceMultiFilter'
import type {ColumnFilters} from './api'
import type {FilterValue} from './FilterPicker'
import HttpFacetFilter, {type WebFilterSelection} from './HttpFacetFilter'
import {useLanguage} from './i18n'
import TrafficTable, {type Selection} from './TrafficTable'
import {Button} from './ui'

type Mode = 'packets' | 'http'
type TableFilters = {columns: ColumnFilters; protocol?: FilterValue}
export type DomainDetailsState = {mode: Mode; devices: DeviceSelection; servers?: WebFilterSelection; filters: Record<Mode, TableFilters>}

export default function DomainDetailsPage({session, hidden, domain, filter, state, changeState, select, selected, openGraph}: {
  state: DomainDetailsState; changeState: (state: DomainDetailsState) => void;
  session: number; hidden: boolean; domain: string; filter: string; select: (record?: Selection) => void;
  selected?: Selection; openGraph: () => void;
}) {
  const {t} = useLanguage()
  const {mode, devices, servers, filters} = state
  const {protocol, columns} = filters[mode]
  function update(next: Partial<DomainDetailsState>) {
    changeState({...state, ...next})
    select()
  }
  function changeFilters(next: Partial<TableFilters>) {
    update({filters: {...filters, [mode]: {...filters[mode], ...next}}})
  }

  return <article aria-labelledby="domain-details-title">
    <div className="dashboard-heading">
      <div>
        <h1 id="domain-details-title" className="domain-details-title">{domain}</h1>
        <p>{t('Bu alan adına ait HTTP / HTTPS kayıtlarını ve ilişkili paketleri inceleyin.')}</p>
      </div>
      <Button onClick={openGraph}><Network size={16}/>{t('İlişki ağını görüntüle')}</Button>
    </div>
    <div className="table-controls" role="group" aria-label={t('Alan adı verileri')}>
      {(['packets', 'http'] as const).map(value => <Button key={value} aria-pressed={mode === value}
        variant={mode === value ? 'primary' : 'secondary'} onClick={() => {
          if (mode !== value) update({mode: value})
        }}>{t(value === 'packets' ? 'Alan adı paketleri' : 'HTTP / HTTPS kayıtları')}</Button>)}
    </div>
    <TrafficTable key={mode} tab={mode} session={session} domain={domain} hidden={hidden} filter={filter} alertView="active"
      {...deviceScope(devices)} httpServers={servers}
      protocol={protocol} columnFilters={columns} changeColumnFilters={value => changeFilters({columns: value})}
      scopeControls={<>
        <DeviceMultiFilter session={session} hidden={hidden} selected={devices} title="Alan adı için cihaz seç"
          hint="Seçilen cihazlardan herhangi birinin kaynak veya hedef olduğu kayıtlar gösterilir."
          change={value => update({devices: value})}/>
        <HttpFacetFilter facet="server" session={session} hidden={hidden} domain={domain} devices={devices}
          selected={servers} change={value => update({servers: value})}/>
        <ProtocolFilter protocols={mode === 'packets' ? ['HTTP', 'HTTPS', 'DNS'] : ['HTTP', 'HTTPS']}
          value={protocol} change={value => changeFilters({protocol: value})}/>
      </>}
      select={select} activeId={selected?.kind === (mode === 'packets' ? 'packet' : 'http') ? selected?.item.id : undefined}/>
  </article>
}
