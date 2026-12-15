import {useState} from 'react'
import {ArrowRight, ArrowUpRight, ShieldCheck} from 'lucide-react'
import type {SensitiveCategory, Severity} from './api'
import {sensitiveCategoryNames, sensitiveTypeName, severityNames} from './format'
import {useLanguage} from './i18n'
import {isSensitiveScanning, useSensitiveScan, useSensitiveStatistics, type SensitiveFindingFilter} from './sensitiveData'
import {Button, Loading} from './ui'

const dimensions = {type: 'Hassas veri türü', category: 'Kategori', severity: 'Önem'} as const
const visibleTypes = 5
type Dimension = keyof typeof dimensions
type ChartRow = {key: string; label: string; count: number; filter: SensitiveFindingFilter}

export default function SensitiveOverview({session, hidden, open}: {
  session: number; hidden: boolean; open: (filter?: SensitiveFindingFilter) => void;
}) {
  const {t, number, locale, language} = useLanguage()
  const [dimension, setDimension] = useState<Dimension>('type')
  const [expanded, setExpanded] = useState(false)
  const scan = useSensitiveScan(session)
  const summary = useSensitiveStatistics(session, hidden, true)
  const stats = summary.data
  const overview = stats?.overview
  const total = stats?.total ?? 0
  const byCategory = new Map<SensitiveCategory, number>()
  const byType: ChartRow[] = (stats?.counts_by_type ?? []).map(item => {
    byCategory.set(item.category, (byCategory.get(item.category) ?? 0) + item.count)
    return {key: item.category + ':' + item.type, label: item.type_label ?? sensitiveTypeName(item.type, t),
      count: item.count, filter: {dataType: item.type, category: item.category}}
  })
  const rows: ChartRow[] = dimension === 'severity' ? (Object.keys(severityNames) as Severity[]).map(severity => ({
    key: severity, label: t(severityNames[severity]), count: overview?.counts_by_severity[severity] ?? 0, filter: {severity},
  })) : dimension === 'category' ? Array.from(byCategory, ([category, count]) => ({
    key: category, label: t(sensitiveCategoryNames[category]), count, filter: {category},
  })).sort((a, b) => b.count - a.count || a.label.localeCompare(b.label, locale)) : byType
  const remainingTypes = dimension === 'type' ? Math.max(0, rows.length - visibleTypes) : 0
  const shown = remainingTypes && !expanded ? rows.slice(0, visibleTypes) : rows
  const percentages = new Intl.NumberFormat(locale, {style: 'percent', maximumFractionDigits: 1})

  return <section className="panel sensitive-overview" aria-labelledby="sensitive-overview-title">
    <header className="sensitive-overview-heading">
      <h2 id="sensitive-overview-title"><ShieldCheck size={18} aria-hidden="true"/>{t('Hassas veri bulguları')}</h2>
      <Button variant="ghost" onClick={() => open()}>{t('Bulguları aç')}<ArrowRight size={14}/></Button>
    </header>
    {summary.isPending ? <Loading/> : summary.error ? <p>{t('Veri alınamadı')}</p>
      : stats?.scan_status === 'not_scanned' ? <p>{t(isSensitiveScanning(scan.data)
        ? 'Hassas veri taraması sürüyor.' : 'Yakalama henüz taranmadı')}</p>
        : <div className="sensitive-overview-content">
          <div className="sensitive-overview-metrics">
            <p className="sensitive-overview-total"><strong>{number(total)}</strong> {t(language === 'en' && total !== 1 ? 'Bulgular' : 'Bulgu')}</p>
            {overview && <dl>
              <div><dt>{t('Bulgu içeren paket')}</dt><dd>{number(overview.packet_count)}</dd></div>
              <div><dt>{t('Yüksek veya kritik bulgu')}</dt><dd>{number(overview.counts_by_severity.high + overview.counts_by_severity.critical)}</dd></div>
            </dl>}
          </div>
          {total ? <div className="sensitive-overview-chart">
            <div className="sensitive-chart-heading">
              <h3 id="sensitive-distribution-title">{t('Bulgu dağılımı')}</h3>
              <div className="segments" role="group" aria-labelledby="sensitive-distribution-title">
                {(Object.keys(dimensions) as Dimension[]).filter(key => key !== 'severity' || overview).map(key =>
                  <button key={key} type="button" aria-pressed={dimension === key} onClick={() => {
                    setDimension(key); setExpanded(false)
                  }}>{t(dimensions[key])}</button>)}
              </div>
            </div>
            <ul aria-label={t(dimensions[dimension])}>{shown.map(item => {
              const share = item.count / total
              const formatted = share > 0 && share < .001 ? '< ' + percentages.format(.001) : percentages.format(share)
              return <li key={item.key}>
                <button type="button" className="sensitive-chart-row" data-severity={item.filter.severity}
                  onClick={() => open(item.filter)} disabled={!item.count}>
                  <span className="sensitive-chart-label">{item.label}</span>
                  <span className="sensitive-chart-bar" aria-hidden="true"><i style={{width: `${share * 100}%`}}/></span>
                  <strong>{number(item.count)}</strong><span className="sensitive-chart-share">{formatted}</span>
                  <ArrowUpRight size={13} aria-hidden="true"/>
                </button>
              </li>
            })}</ul>
            {!!remainingTypes && <Button variant="ghost" aria-expanded={expanded} onClick={() => setExpanded(value => !value)}>
              {expanded ? t('Daha az göster') : t('{count} tür daha göster', {count: number(remainingTypes)})}
            </Button>}
          </div> : <p className="sensitive-overview-empty">{t('Hassas veri bulgusu bulunamadı.')}</p>}
        </div>}
  </section>
}
