import {useState} from 'react'
import {Activity, Boxes, Cable, Clock3, Database, ShieldAlert} from 'lucide-react'
import {Area, AreaChart, CartesianGrid, Cell, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis} from 'recharts'
import type {AlertStatus, Severity, Summary} from './api'
import {trafficDetailScope, useDetailRows} from './DetailRows'
import {alertStatusNames, colorFor, deviceNames, localizedTypeName, nameOf, severityNames} from './format'
import {useLanguage} from './i18n'
import {Button, DeviceIcon, Placeholder} from './ui'
import {webCategoryNames} from './WebMatches'
import SensitiveOverview from './SensitiveOverview'
import type {SensitiveFindingFilter} from './sensitiveData'

const severityOrder = Object.keys(severityNames) as Severity[]
const PROTOCOL_LIMIT = 5
const deviceTypes = ['pc', 'phone', 'router', 'server', 'iot', 'unknown'] as const
type DeviceType = typeof deviceTypes[number]
const deviceTypeLabels: Record<string, string> = {...deviceNames, unknown: 'Tanımlanamayan'}
const englishPlural: Partial<Record<string, string>> = {
  pc: 'Computers', phone: 'Phones', router: 'Routers', server: 'Servers', iot: 'IoT devices', unknown: 'Unidentified',
}

export default function Dashboard({summary, hidden, selectDevice, openProtocol, openTab, openSensitive, severityFilter, statusFilter, webCategory}: {
  summary: Summary; hidden: boolean;
  selectDevice: (id: number) => void; openProtocol: (p: string) => void;
  openTab: (tab: 'packets' | 'alerts' | 'flows') => void; openSensitive: (filter?: SensitiveFindingFilter) => void;
  severityFilter: (level?: Severity) => void;
  statusFilter: (state: AlertStatus | 'hidden') => void;
  webCategory: (category: string) => void;
}) {
  const {t, language, locale, number, bytes, duration, time} = useLanguage()
  const {viewed: viewedDevices} = useDetailRows(trafficDetailScope(summary.id, 'devices'))
  const [metric, setMetric] = useState<'packets' | 'bytes'>('packets')
  const alertCount = Object.values(summary.alerts).reduce((a, b) => a + b, 0)
  const counts = summary.device_types
  const categories = Object.entries(summary.web_categories ?? {}).filter(([, count]) => count > 0)
  const customTypes = Object.entries(summary.device_type_labels ?? {}).sort(([, a], [, b]) =>
    localizedTypeName(a, language).localeCompare(localizedTypeName(b, language), locale))
  const types = [...deviceTypes, ...customTypes.map(([key]) => key)]
  const cards = [
    {label: 'Toplam paket', value: number(summary.total_packets), note: t('{count} akış incelendi', {count: number(summary.flow_count)}), icon: Boxes, color: 'purple', action: () => openTab('packets')},
    {label: 'Trafik hacmi', value: bytes(summary.total_bytes), note: t('{count} aktif protokol', {count: number(summary.protocols.length)}), icon: Database, color: 'teal', action: () => openTab('flows')},
    {label: 'Aktif cihaz', value: number(summary.device_count), note: 'MAC adresine göre', icon: Cable, color: 'blue'},
    {label: 'Risk alarmları', value: number(alertCount), note: severityOrder.map(level =>
      t('{count} {level} önem', {count: number(summary.alerts[level] ?? 0), level: t(severityNames[level])})
    ).join(' · '), icon: ShieldAlert, color: 'rose', action: () => severityFilter()},
  ]
  const chartColors = summary.protocols.slice(0, PROTOCOL_LIMIT).map(item => ({...item, color: colorFor(item.protocol)}))
  if (summary.protocols.length > PROTOCOL_LIMIT) {
    chartColors.push({protocol: 'Diğer', color: '#596881',
      bytes: 0, packets: summary.protocols.slice(PROTOCOL_LIMIT).reduce((n, item) => n + item.packets, 0)})
  }
  const renderMetric = (value: number) => metric === 'bytes' ? bytes(value) : number(value)
  const maxTalker = summary.top_talkers[0]?.byte_count || 1
  return <>
    <div className="dashboard-heading">
      <div><h1>{t('Oturum özeti')}</h1><p>{t('Yakalanan trafiği, cihazları ve risk alarmlarını inceleyin.')}</p></div>
      <span className="duration"><Clock3 size={15}/>{t('{duration} yakalama süresi', {duration: duration(summary.duration_sec)})}</span>
    </div>
    <div className="metrics">
      {cards.map(({label, value, note, icon: Icon, color, action}) => {
        const content = <><span className="metric-top"><span>{t(label)}</span><span className={`card-icon ${color}`}><Icon size={17}/></span></span>
          <strong>{value}</strong><span className="metric-note">{t(note)}</span></>
        return action ? <button key={label} className="panel metric metric-button" onClick={action}>{content}</button>
          : <div key={label} className="panel metric">{content}</div>
      })}
    </div>
    <section className="panel device-type-summary web-category-summary" aria-labelledby="web-category-heading">
      <h2 id="web-category-heading">{t('Web trafik kategorileri')}</h2>
      {categories.length ? <ul>{categories.map(([category, count]) =>
        <li key={category}><Button onClick={() => webCategory(category)}>
          <strong>{number(count)}</strong> {t(webCategoryNames[category] ?? category)}
        </Button></li>,
      )}</ul> : <p className="muted">{t(summary.web_categories ? 'Etiketlenen web kaydı bulunamadı.' : 'Web kategorileri henüz hazırlanmadı.')}</p>}
    </section>
    {summary.device_count > 0 && <section className="panel device-type-summary" aria-labelledby="device-type-summary-label">
      <h2 id="device-type-summary-label">{t('Cihaz türleri')}</h2>
      <ul>{types.map(type => {
        const count = counts[type]
        if (!count) return null
        const custom = summary.device_type_labels?.[type]
        const label = custom ? localizedTypeName(custom, language) :
          t((language === 'en' && count > 1 && englishPlural[type]) || deviceTypeLabels[type] || type)
        return <li key={type}>
          <span className={`device-icon ${type}`} aria-hidden="true"><DeviceIcon type={type} size={14}/></span>
          <span><strong>{number(count)}</strong> {label}</span>
        </li>
      })}</ul>
    </section>}
    <section className="panel device-type-summary alarm-status-summary" aria-labelledby="alarm-status-summary-label">
      <h2 id="alarm-status-summary-label">{t('Alarm durumları')}</h2>
      <ul>{(Object.keys(alertStatusNames) as Array<AlertStatus | 'hidden'>).map(state => <li key={state}>
        <Button onClick={() => statusFilter(state)}>
          <strong>{number(summary.alert_states?.[state] ?? 0)}</strong> {t(alertStatusNames[state])}
        </Button>
      </li>)}</ul>
    </section>
    <SensitiveOverview key={summary.id} session={summary.id} hidden={hidden} open={openSensitive}/>
    <div className="dashboard-grid">
      <section className="panel chart-panel">
        <div className="panel-heading">
          <div><h2>{t('Trafik zaman çizelgesi')}</h2><p>{t('Yakalama süresince trafik dağılımı')}</p></div>
          <div className="segments" aria-label={t('Grafik ölçüsü')}>
            <button aria-pressed={metric === 'packets'} onClick={() => setMetric('packets')}>{t('Paket')}</button>
            <button aria-pressed={metric === 'bytes'} onClick={() => setMetric('bytes')}>{t('Bayt')}</button>
          </div>
        </div>
        {summary.timeline.length > 0 ? <div className="timeline" aria-label={t('Zaman içindeki trafik grafiği')}>
          <ResponsiveContainer width="100%" height="100%" minWidth={1} minHeight={1}>
            <AreaChart data={summary.timeline} margin={{left: 9, right: 18, bottom: 0, top: 12}}>
              <defs><linearGradient id="traffic-fill" x1="0" x2="0" y1="0" y2="1">
                <stop offset="0%" stopColor="#8d72ff" stopOpacity=".42"/><stop offset="100%" stopColor="#8d72ff" stopOpacity=".02"/>
              </linearGradient></defs>
              <CartesianGrid vertical={false} stroke="var(--line)" strokeDasharray="4 5"/>
              <XAxis dataKey="time" tickFormatter={time} tickLine={false} axisLine={false} minTickGap={29} tick={{fill: 'var(--muted)', fontSize: 11}} tickMargin={10}/>
              <YAxis width={51} tickFormatter={renderMetric} tickLine={false} axisLine={false} tick={{fill: 'var(--muted)', fontSize: 11}} tickMargin={7}/>
              <Tooltip labelFormatter={value => time(Number(value))} formatter={value => [renderMetric(Number(value)), t(metric === 'bytes' ? 'Trafik' : 'Paket')]}
                contentStyle={{background: 'var(--panel-raised)', borderColor: 'var(--line)', color: 'var(--text)', borderRadius: 10}}
                labelStyle={{color: 'var(--text)'}}/>
              <Area type="monotone" dataKey={metric} stroke="#9c86ff" strokeWidth={2.7} fill="url(#traffic-fill)" dot={summary.timeline.length === 1}
                isAnimationActive={false} activeDot={{r: 4, fill: '#d7caff', stroke: '#7b60e3'}}/>
            </AreaChart>
          </ResponsiveContainer>
        </div> : <Placeholder title={t('Trafik bulunamadı')}/>}
      </section>
      <section className="panel protocol-panel">
        <div className="panel-heading"><div><h2>{t('Protokol dağılımı')}</h2><p>{t('Paket sayısına göre')}</p></div></div>
        {chartColors.length > 0 ? <>
          <div className="pie-wrap" aria-label={t('Protokollerin paket payları')}>
            <ResponsiveContainer width="100%" height="100%" minWidth={1} minHeight={1}>
              <PieChart><Pie data={chartColors} dataKey="packets" nameKey="protocol" innerRadius={49} outerRadius={65} paddingAngle={chartColors.length > 1 ? 3 : 0} stroke="none" cornerRadius={4} isAnimationActive={false}>
                {chartColors.map(item => <Cell key={item.protocol} fill={item.color}/>)}
              </Pie></PieChart>
            </ResponsiveContainer>
            <div className="pie-center"><strong>{summary.protocols.length}</strong><span>{t('protokol')}</span></div>
          </div>
          <div className="protocol-legend">{chartColors.map(item => {
            const label = <><span className="legend-label"><i style={{background: item.color}}/>{item.protocol === 'Diğer' ? t(item.protocol) : item.protocol}</span>
              <span>{new Intl.NumberFormat(locale, {style: 'percent', maximumFractionDigits: 1}).format(item.packets / summary.total_packets)}</span></>
            return item.protocol === 'Diğer' ? <div key={item.protocol}>{label}</div> :
              <button key={item.protocol} onClick={() => openProtocol(item.protocol)}>{label}</button>
          })}</div>
        </> : <Placeholder title={t('Protokol bulunamadı')}/>}
      </section>
      <section className="panel talkers">
        <div className="panel-heading"><div><h2>{t('En çok trafik üreten cihazlar')}</h2><p>{t('Toplam trafik hacmine göre')}</p></div><Activity size={18} className="muted"/></div>
        {summary.top_talkers.length ? <div className="talker-list">
          {summary.top_talkers.map(item =>
            <button className="talker stateful-row" key={item.id} data-detail={viewedDevices?.has(item.id) || undefined}
              onClick={() => selectDevice(item.id)}>
              <span className={`device-icon ${item.device_type ?? ''}`}><DeviceIcon type={item.device_type}/></span>
              <span className="talker-name"><strong>{nameOf(item)}</strong><small>{item.ip_addresses[0] || item.mac}</small></span>
              <span className="talker-meter"><i style={{width: `${item.byte_count / maxTalker * 100}%`}}/></span>
              <span className="talker-volume">{bytes(item.byte_count)}</span>
            </button>)}
        </div> : <Placeholder title={t('Cihaz bulunamadı')}/>}
      </section>
      <section className="panel alert-panel">
        <div className="panel-heading"><div><h2>{t('Risk durumu')}</h2><p>{t('Önem seviyesine göre alarmlar')}</p></div><ShieldAlert size={18} className="muted"/></div>
        <div className="risk-list">{severityOrder.map(level => <button key={level} onClick={() => severityFilter(level)}>
          <span><i className={`risk-dot ${level}`}/>{t('{level} önem', {level: t(severityNames[level])})}</span><strong>{number(summary.alerts[level] ?? 0)}</strong>
        </button>)}</div>
        <Button variant="ghost" className="view-alerts" onClick={() => openTab('alerts')}>{t('Tüm alarmları incele')}</Button>
      </section>
    </div>
  </>
}
