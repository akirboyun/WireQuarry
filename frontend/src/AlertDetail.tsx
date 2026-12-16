import {useEffect, useRef, useState} from 'react'
import {useMutation, useQuery, useQueryClient} from '@tanstack/react-query'
import {ArrowLeft, ArrowRight, ArrowUpRight} from 'lucide-react'
import {api, root, path, type Alert, type AlertAction, type ColumnFilters, type DnsAlertEvidence, type Flow, type Packet} from './api'
import {alertActionNames, allowedAlertActions} from './alertActions'
import {ProtocolFilter} from './ColumnFilterBar'
import DeviceMultiFilter, {deviceScope, type DeviceSelection} from './DeviceMultiFilter'
import type {FilterValue} from './FilterPicker'
import {alertStatusNames, alertText, alertTitle} from './format'
import {useLanguage} from './i18n'
import TrafficTable, {ProtocolBadge, Risk, type Selection} from './TrafficTable'
import {Button, Fields, Loading} from './ui'

type DhcpEvidence = {
  source_name: string | null; source_mac: string | null; source_ip: string | null
  client_mac: string | null; requested_ip: string | null; message_type: string
  previous_hostname: string | null; previous_packet_id: number | null; hostname: string | null
}

export type AlarmPacketScope = {filter: string; columnFilters: ColumnFilters; protocol?: FilterValue; trafficDevices?: DeviceSelection}

export default function AlertDetail({alert, session, hidden, close, update, selectRecord, activePacketId, search, reportScope}: {
  alert: Alert; session: number; hidden: boolean; close: () => void;
  update: (alert: Alert, action: AlertAction | 'view') => Promise<void>;
  selectRecord: (selection?: Selection) => void; activePacketId?: number;
  search: string; reportScope: (scope: AlarmPacketScope) => void;
}) {
  const {t, language, number, time} = useLanguage()
  const openPacket = useAlertPacket(session, hidden, selectRecord)
  const packetLink = (id: number) => <button key={id} type="button" className="packet-evidence-button"
    aria-label={t('Paket #{id} aç', {id: number(id)})} disabled={openPacket.isPending}
    onClick={() => openPacket.mutate(id)}>#{number(id)}</button>
  const [scope, setScope] = useState<Omit<AlarmPacketScope, 'filter'>>({columnFilters: {}})
  const filter = search.trim()
  useEffect(() => {reportScope({...scope, filter})}, [scope, filter, reportScope])

  const flow = useQuery({
    queryKey: ['session', session, 'flow-detail', alert.flow_id, hidden],
    queryFn: ({signal}) => api<Flow>(path(session, `flows/${alert.flow_id}`, {include_hidden: hidden}), {signal}),
  })
  const timing = useQuery({
    queryKey: ['session', session, 'alert-timing', alert.id, hidden],
    queryFn: ({signal}) => api<{dhcp?: DhcpEvidence | null; timing: {start: number; end: number; samples: number; mean: number;
      cv_percent: number | null; packet_ids: number[]; limited: boolean} | null}>(
      path(session, `alerts/${alert.id}/timing`, {include_hidden: hidden}), {signal}),
  })
  const mutation = useMutation({mutationFn: (action: AlertAction | 'view') => update(alert, action)})
  const {mutate} = mutation
  const requestedView = useRef(false)
  useEffect(() => {
    if (alert.status === 'new' && !requestedView.current) {
      requestedView.current = true
      mutate('view')
    }
  }, [alert.status, mutate])
  const actions = allowedAlertActions(alert)
  const dhcp = timing.data?.dhcp
  const linked = flow.data
  const hasRelation = linked?.src_device_id != null && linked.dst_device_id != null && linked.src_device_id !== linked.dst_device_id

  return <article className="alert-detail-page" aria-labelledby="alert-detail-title">
    <Button variant="ghost" onClick={close}><ArrowLeft size={16}/>{t('Alarmlara dön')}</Button>
    <div className="dashboard-heading">
      <h1 id="alert-detail-title">{t('Alarm ayrıntısı')}</h1>
    </div>
    <section className="panel alert-detail-section" aria-labelledby="alert-summary-title">
      <h2 id="alert-summary-title">{alertTitle(alert, t, language)}</h2>
      <div className="chips">
        <Risk level={alert.severity}/><ProtocolBadge name={alert.app_protocol}/>
        <span className="alert-state">{t(alertStatusNames[alert.status] ?? alertStatusNames.new)}</span>
        {alert.hidden && <span className="alert-state">{t(alertStatusNames.hidden)}</span>}
      </div>
      <div className="alert-detail-notes"><Fields items={[
        ['Açıklama', alertText(alert, t, language)],
        ['Etki', alert.explanation?.[`impact_${language}`] || t('Eklenmemiş')],
        ['Çözüm', alert.explanation?.[`solution_${language}`] || t('Eklenmemiş')],
      ]}/></div>
      <Fields items={[['Alarm numarası', alert.alert_number], ['Zaman', time(alert.ts)], ['Paket', alert.packet_id ? packetLink(alert.packet_id) : '—'],
        ...(alert.saved_rule_id != null ? [['Eşleşen paket', number(alert.match_count)] as [string, string]] : [])]}/>
      {openPacket.isError && <p className="form-error" role="alert">{t(openPacket.error.message)}</p>}
      {dhcp && <section className="alert-detail-section" aria-labelledby="dhcp-evidence">
        <h3 id="dhcp-evidence">{t('DHCP ayrıntıları')}</h3>
        <Fields items={[
          ['Kaynak cihaz', dhcp.source_name],
          ['Kaynak MAC', dhcp.source_mac],
          ...(dhcp.client_mac && dhcp.source_mac !== dhcp.client_mac ? [['İstemci MAC', dhcp.client_mac] as [string, string]] : []),
          ['DHCP mesaj türü', dhcp.message_type],
          ['Kaynak IP', dhcp.source_ip],
          ['Talep edilen IP adresi', dhcp.requested_ip],
          ['Önceki hostname', dhcp.previous_hostname],
          ['Yeni hostname', dhcp.hostname],
          ['Önceki hostname paketi', dhcp.previous_packet_id ? packetLink(dhcp.previous_packet_id) : null],
        ]}/>
        {dhcp.source_ip === '0.0.0.0' && <small className="muted">{t('İstemci henüz IP adresi almamış olabilir. Talep edilen adres DHCP seçeneklerinden okunur.')}</small>}
      </section>}
      {timing.data?.dhcp === null && <small>{t('DHCP paket ayrıntıları alınamadı.')}</small>}
      {timing.data?.timing && <section className="alert-detail-section">
        <h3>{t('Zaman düzenliliği')}</h3>
        <Fields items={[
          ['Ortalama aralık', `${timing.data.timing.mean.toFixed(3)} s`],
          ['Örnek sayısı', number(timing.data.timing.samples)],
          ['Zaman aralığı', `${time(timing.data.timing.start)}–${time(timing.data.timing.end)}`],
          ['Paket aralığı değişim katsayısı (%)', timing.data.timing.cv_percent?.toFixed(2) ?? '—'],
          ['Kanıt', <div className="chips">{timing.data.timing.packet_ids.map(packetLink)}</div>],
        ]}/>
        {timing.data.timing.limited && <small>{t('Sonuçlar örneklemle sınırlıdır.')}</small>}
      </section>}
      {!!alert.packet_id && <div className="chips">
        <a className="btn secondary" href={`${root}/v1/evidence/${session}/packet/${alert.packet_id}/pcapng?include_hidden=${hidden}`}>
          {t('Kanıt paketini indir')}
        </a>
        <Button title={t('Filtre indirilen tek paketli kanıt dosyası içindir')}
          onClick={() => void navigator.clipboard.writeText('frame.number == 1')}>{t('Wireshark filtresini kopyala')}</Button>
      </div>}
      {actions.length > 0 && <div className="chips" data-tour="alert-status-actions">
        {actions.map(action => <Button key={action} variant={action === 'review' ? 'primary' : 'secondary'}
          disabled={mutation.isPending} onClick={() => mutation.mutate(action)}>{t(alertActionNames[action])}</Button>)}
      </div>}
      {mutation.isError && <div className="chips">
        <p className="form-error" role="alert">{t(mutation.error.message)}</p>
        {mutation.variables === 'view' && <Button onClick={() => mutate('view')}>{t('Tekrar dene')}</Button>}
      </div>}
    </section>
    {alert.rule === 'dns_hostlist_match' && <DnsEvidence alert={alert} session={session} hidden={hidden} selectRecord={selectRecord}/>}
    <section className="alarm-flow-section" aria-labelledby="alarm-flows">
      <h2 id="alarm-flows">{t('İlgili akışlar')}</h2>
      <h3 className="applied-flow-scope">{t('Akış #{id}', {id: alert.flow_id})}</h3>
      <TrafficTable tab="packets" session={session} hidden={hidden} flowId={alert.flow_id}
        filter={filter} columnFilters={scope.columnFilters}
        changeColumnFilters={columnFilters => {setScope(previous => ({...previous, columnFilters})); selectRecord(undefined)}}
        alertView="active" protocol={scope.protocol} {...deviceScope(scope.trafficDevices)}
        select={selectRecord} activeId={activePacketId}
        scopeControls={<>
          <DeviceMultiFilter session={session} hidden={hidden} selected={scope.trafficDevices ?? []}
            title="Paket listesi için cihaz seç" hint="Seçilen cihazlardan herhangi birinin kaynak veya hedef olduğu kayıtlar gösterilir."
            change={trafficDevices => {setScope(previous => ({...previous, trafficDevices})); selectRecord(undefined)}}/>
          <ProtocolFilter protocols={[alert.app_protocol]} value={scope.protocol} change={protocol => {
            setScope(previous => ({...previous, protocol})); selectRecord(undefined)
          }}/>
        </>}/>
    </section>
    {hasRelation && <section className="panel alert-detail-section" aria-labelledby="alarm-network">
      <h2 id="alarm-network">{t('İlişki ağı')}</h2>
      <div className="alert-relation">
        <div><small>{t('Kaynak cihaz')}</small><strong>{linked.src_device_name ?? linked.src_ip}</strong></div>
        <div className="alert-relation-link"><ProtocolBadge name={linked.app_protocol}/><ArrowRight aria-hidden="true" size={20}/></div>
        <div><small>{t('Hedef cihaz')}</small><strong>{linked.dst_device_name ?? linked.dst_ip}</strong></div>
      </div>
    </section>}
  </article>
}

function useAlertPacket(session: number, hidden: boolean, selectRecord: (selection: Selection) => void) {
  const client = useQueryClient()
  return useMutation({
    mutationFn: (id: number) => client.fetchQuery({queryKey: ['session', session, 'packet', id, hidden],
      queryFn: ({signal}) => api<Packet>(path(session, `packets/${id}`, {include_hidden: hidden}), {signal})}),
    onSuccess: item => selectRecord({kind: 'packet', item}),
  })
}

function DnsEvidence({alert, session, hidden, selectRecord}: {
  alert: Alert; session: number; hidden: boolean; selectRecord: (selection: Selection) => void;
}) {
  const {t, number} = useLanguage()
  const openPacket = useAlertPacket(session, hidden, selectRecord)
  const evidence = useQuery({
    queryKey: ['session', session, 'alerts', alert.id, 'dns-evidence', hidden],
    queryFn: ({signal}) => api<DnsAlertEvidence>(path(session, `alerts/${alert.id}/dns-evidence`, {include_hidden: hidden}), {signal}),
  })
  const data = evidence.data
  const device = data?.device
  const deviceId = device?.src_device_id
  const deviceName = device?.src_device_name || device?.src_ip || device?.src_mac || '—'
  return <section className="panel alert-detail-section" aria-labelledby="dns-evidence-title">
    <h2 id="dns-evidence-title">{t('DNS eşleşme kanıtı')}</h2>
    {evidence.isPending && <Loading/>}
    {evidence.isError && <p className="form-error" role="alert">{t(evidence.error.message)}{' '}
      <Button onClick={() => void evidence.refetch()}>{t('Tekrar dene')}</Button></p>}
    {data && <>
      <Fields items={[
        ['Alan adı', <span className="mono">{data.domain}</span>],
        ['Kaynak cihaz', deviceId != null ? <Button variant="ghost" onClick={() => selectRecord({kind: 'device', item: {id: deviceId}})}>{deviceName}</Button> : deviceName],
        ['Kaynak IP', device?.src_ip || '—'], ['Kaynak MAC', device?.src_mac || '—'],
        ['Paket', <Button variant="ghost" disabled={openPacket.isPending} onClick={() => openPacket.mutate(data.packet_id)}>{t('Paket #{id} aç', {id: number(data.packet_id)})}</Button>],
        ['Eşleşen sorgular', number(data.match_count)],
      ]}/>
      {openPacket.isError && <p className="form-error" role="alert">{t(openPacket.error.message)}</p>}
      <h3>{t('Liste kaynakları')}</h3>
      <ul className="dns-evidence-sources">{data.sources.map(source => <li key={source.url}>
        <a href={source.url} target="_blank" rel="noreferrer">{source.name}<ArrowUpRight size={13}/></a>
        <span>{t('Sürüm {version}', {version: source.version})} · <span className="mono">{source.matched_domain}</span></span>
      </li>)}</ul>
    </>}
  </section>
}
