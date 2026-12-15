import {lazy, Suspense, useState} from 'react'
import {useQuery} from '@tanstack/react-query'
import {CircleHelp, Network, Pencil, X} from 'lucide-react'
import type {ReactNode} from 'react'
import {api, devicesKey, path, type Device, type DeviceProfile, type DeviceRiskEvidence, type Flow, type HttpTransaction,
  type SensitiveRecord} from './api'
import {FlowFields, RelatedEvidencePackets} from './EvidenceDetails'
import {DeviceDiscovery} from './NetworkReview'
import type {FilterValue} from './FilterPicker'
import DeviceProfileDialog from './DeviceProfileDialog'
import {deviceTypeName, nameOf} from './format'
import HttpDetails from './HttpDetails'
import {PacketDetails, PacketEvidenceButton} from './PacketDetails'
import {useLanguage} from './i18n'
import {ProtocolBadge, Risk, type Selection} from './TrafficTable'
import {Button, DeviceIcon, Dialog, Fields, Loading} from './ui'
import WebMatches from './WebMatches'

const FlowTools = lazy(() => import('./FlowTools'))

export type Detail = Selection
const titles = {device: 'Cihaz ayrıntısı', packet: 'Paket ayrıntısı', flow: 'Akış ayrıntısı', http: 'HTTP / TLS ayrıntısı'}

export default function Details({selection, session, hidden, close, openFlow, deviceProtocol, openDevice, openGraph, openDomainGraph, packetHidden, updateDevice, onHexShown, embedded = false}: {
  selection: Exclude<Detail, {kind: 'alert'}>; session: number; hidden: boolean; close: () => void;
  deviceProtocol?: FilterValue; openFlow?: (id: number) => void; openDevice: (id: number, target: 'packets' | 'flows') => void;
  openGraph: (device: Device) => void;
  openDomainGraph: (domain: string) => void;
  packetHidden: () => Promise<void>;
  updateDevice: (device: Device, profile: DeviceProfile) => Promise<void>;
  onHexShown?: (record: SensitiveRecord) => void;
  embedded?: boolean;
}) {
  const {t, bytes, number, time, language} = useLanguage()
  const [showDiscovery, setShowDiscovery] = useState(false)
  const device = useQuery({
    queryKey: [...devicesKey(session, hidden), 'detail', selection.item.id],
    enabled: selection.kind === 'device',
    queryFn: ({signal}) => api<Device & {risk_evidence: DeviceRiskEvidence}>(path(session, `devices/${selection.item.id}`, {include_hidden: hidden}), {signal}),
  })
  const http = useQuery({
    queryKey: ['session', session, 'http-detail', selection.item.id, hidden],
    enabled: selection.kind === 'http',
    queryFn: ({signal}) => api<HttpTransaction>(path(session, `http/${selection.item.id}`, {include_hidden: hidden}), {signal}),
  })
  const [editDevice, setEditDevice] = useState(false)
  const [showAddresses, setShowAddresses] = useState(false)
  const [showRisk, setShowRisk] = useState(false)

  let content: ReactNode
  if (selection.kind === 'packet') {
    content = <PacketDetails packetId={selection.item.id} session={session} hidden={hidden} preview={selection.item}
      maskedHex={selection.maskedHex} renderFlow={openFlow && (id => <RelatedEvidencePackets
        item={{capture_id: session, kind: 'flow', id}} hidden={hidden} openList={openFlow} packetsOnly nested={embedded}/>)} packetHidden={packetHidden} onHexShown={onHexShown}/>
  } else if (selection.kind === 'device') {
    const d = device.data
    content = !d ? device.error ? <p role="alert">{t(device.error.message)}</p> : <Loading/> :
      <><div className="device-detail-heading"><span className={`device-icon ${d.device_type}`}><DeviceIcon type={d.device_type} size={20}/></span><div><h3>{nameOf(d)}</h3><span>{deviceTypeName(d, t, language)}</span></div></div>
      <Fields items={[[ 'MAC', d.mac], ['Üretici', d.vendor === 'Yerel MAC' || d.vendor === 'Bilinmiyor' ? t(d.vendor) : d.vendor],
        ['IP adresleri', d.ip_addresses.length < 3 ? d.ip_addresses.join(', ') || '—' : <div className="device-address-preview">
          <span className="mono">{d.ip_addresses.slice(0, 2).join(', ')}</span>
          <Button variant="ghost" type="button" aria-haspopup="dialog" onClick={() => setShowAddresses(true)}>
            {t('Tüm IP adreslerini göster ({count})', {count: number(d.ip_addresses.length)})}
          </Button>
        </div>],
        ['Host adları', d.hostnames.join(', ') || '—'], ['İlk görüldü', time(d.first_seen)], ['Son görüldü', time(d.last_seen)],
        ['Trafik', bytes(d.byte_count)], ['Paket', number(d.packet_count)], ['Risk puanı', <span className="device-risk-score">
          {number(d.risk_score)}/100
          <Button className="risk-help" variant="ghost" aria-haspopup="dialog" aria-label={t('Risk puanı açıklaması')}
            onClick={() => setShowRisk(true)}><CircleHelp size={15}/></Button>
        </span>]]}/>
      <div className="chips">{d.protocols.map(name => <ProtocolBadge key={name} name={name}/>)}</div>
      <div className="chips" data-tour="device-actions">
        <Button aria-haspopup="dialog" onClick={() => setShowDiscovery(true)}>{t('Keşif kaynağı ve IP geçmişi')}</Button>
        {showDiscovery && <DeviceDiscovery session={session} device={d.id} hidden={hidden}
          addresses={d.ip_addresses} close={() => setShowDiscovery(false)}/>}
        <Button onClick={() => setEditDevice(true)}><Pencil size={15}/>{t('Cihazı düzenle')}</Button>
        <Button onClick={() => openDevice(d.id, 'flows')}>{t('Cihaz akışlarını göster')}</Button>
        <Button onClick={() => openGraph(d)}><Network size={15}/>{t('İlişki ağı')}</Button>
      </div>
      <RelatedEvidencePackets item={{capture_id: session, kind: 'device', id: d.id}} hidden={hidden}
        protocol={deviceProtocol} nested={embedded} openList={id => openDevice(id, 'packets')}/>
      {editDevice && <DeviceProfileDialog device={d} close={() => setEditDevice(false)} save={updateDevice}/>}
      {showAddresses && <Dialog title={t('{device} IP adresleri', {device: nameOf(d)})} guide="device-addresses" close={() => setShowAddresses(false)}>
        <ul className="device-address-list mono">{d.ip_addresses.map(address => <li key={address}>{address}</li>)}</ul>
      </Dialog>}
      {showRisk && <RiskDialog device={d} close={() => setShowRisk(false)}/>}</>
  } else if (selection.kind === 'flow') {
    const f = selection.item
    content = <><h3>#{number(f.id)}</h3><FlowFields flow={f}/>
      <RelatedEvidencePackets item={{capture_id: session, kind: 'flow', id: f.id}} hidden={hidden}
        openList={openFlow} nested={embedded}/>
      <Suspense fallback={<Loading/>}><FlowTools key={f.id} session={session} flow={f} hidden={hidden}/></Suspense>
      {f.protocol === 'TCP' && <FlowDiagnostics session={session} flow={f.id} hidden={hidden}/>}</>
  } else {
    const tx = http.data ?? selection.item
    content = <><h3>{tx.host || t('HTTP işlemi')}</h3><ProtocolBadge name={tx.app_protocol}/>
      <WebMatches transaction={tx} details/>
      <HttpDetails transaction={tx}/>
      {tx.observed_domain && <Button onClick={() => openDomainGraph(tx.observed_domain!)}><Network size={15}/>{t('İlişki ağını görüntüle')}</Button>}
      <RelatedEvidencePackets item={{capture_id: session, kind: 'http', id: tx.id}} httpProtocol={tx.app_protocol} hidden={hidden}
        flowId={tx.flow_id} openList={openFlow} nested={embedded}/></>
  }
  if (embedded) return <div className="detail-content">{content}</div>
  const title = t(titles[selection.kind])
  return <aside className={`detail-panel panel${selection.kind === 'http' ? ' http-detail-panel' : ''}`} aria-label={title}>
    <header><h2>{title}</h2>
      <Button variant="ghost" className="icon-btn" aria-label={t('Ayrıntıyı kapat')} onClick={close}><X size={19}/></Button></header>
    <div className="detail-content">{content}</div>
  </aside>
}

function FlowDiagnostics({session, flow, hidden}: {session: number; flow: number; hidden: boolean}) {
  const {t, number} = useLanguage()
  const [open, setOpen] = useState(false)
  const query = useQuery({queryKey: ['session', session, 'flow-diagnostics', flow, hidden], enabled: open,
    queryFn: ({signal}) => api<{sampled: boolean; packets: Record<string, number>;
      handshake_samples: {ms: number; syn: {id: number}; syn_ack: {id: number}}[]; repeated_evidence: {id: number}[]}>(
      `/v1/captures/${session}/flows/${flow}/diagnostics?include_hidden=${hidden}`, {signal})})
  return <>
    <Button aria-haspopup="dialog" onClick={() => setOpen(true)}>{t('TCP teşhisi')}</Button>
    {open && <Dialog title={t('TCP teşhisi')} guide="tcp-diagnostics" close={() => setOpen(false)}>
      {query.isPending ? <Loading/> : query.error ? <p role="alert">{t(query.error.message)}</p> : query.data && <>
        {query.data.sampled && <p>{t('Sınırlı örneklem')}</p>}
        <Fields items={[[ 'TCP paketleri', number(query.data.packets.tcp ?? 0)], ['TCP sıfırlamaları', number(query.data.packets.resets ?? 0)],
          ['Tekrarlanan TCP segmentleri', number(query.data.packets.repeated_segments ?? 0)]]}/>
        <p>{t('SYN ve SYN-ACK aralığı')}</p>
        {query.data.handshake_samples.map(row => <div className="chips" key={row.syn_ack.id}>{number(row.ms)} ms ·
          <PacketEvidenceButton session={session} packetId={row.syn.id} hidden={hidden}/> →
          <PacketEvidenceButton session={session} packetId={row.syn_ack.id} hidden={hidden}/></div>)}
        {!query.data.handshake_samples.length && <p>—</p>}
        <div className="chips">{query.data.repeated_evidence.map(row => <PacketEvidenceButton key={row.id}
          session={session} packetId={row.id} hidden={hidden}/>)}</div>
      </>}
    </Dialog>}
  </>
}

function RiskDialog({device, close}: {device: Device & {risk_evidence: DeviceRiskEvidence}; close: () => void}) {
  const {t, number} = useLanguage()
  const levels = device.risk_evidence ?? []
  return <Dialog title={t('Risk puanı açıklaması')} guide="device-risk" close={close}>
    <p><strong>{nameOf(device)} · {number(device.risk_score)}/100</strong></p>
    <p>{t('Bu yakalamada cihazla ilişkili açık alarmlar.')}</p>
    {levels.length ? <table className="device-risk-table">
      <thead><tr><th>{t('Önem')}</th><th>{t('Alarm sayısı')}</th></tr></thead>
      <tbody>{levels.map(row => <tr key={row.severity}><td><Risk level={row.severity}/></td>
        <td>{number(row.count)}</td></tr>)}</tbody>
    </table> : <p>{t('Açık alarm bulunamadı.')}</p>}
  </Dialog>
}
