import {ArrowUpRight} from 'lucide-react'
import type {HttpTransaction, WebMatchType} from './api'
import {useLanguage} from './i18n'

export const webMatchNames = {request: 'İstek eşleşmesi', domain: 'Alan adı eşleşmesi'} as const
export const webCategoryNames: Record<string, string> = {
  "technology": "Teknoloji", "adult": "Yetişkin içeriği", "productivity": "Ofis uygulamaları", "identity": "Kimlik hizmetleri", "portal": "Portal", "search": "Arama motoru", "reference": "Başvuru kaynakları", "weather": "Meteoroloji", "jewelry": "Kuyumculuk", "health": "Sağlık", "sports": "Spor", "government": "Kamu", "cloud": "Bulut hizmetleri", "tickets": "Etkinlik biletleri",
  banking:'Bankacılık', chat:'Sohbet', webmail:'Webmail', vpn:'VPN', educational_games:'Eğitim oyunları',
  finance:'Finans', education:'Eğitim', storage:'Bulut depolama', crypto:'Kripto para', security:'Siber güvenlik',
  forums:'Forum', voip:'VoIP', network:'Ağ araçları', dns:'DNS', remote_access:'Uzaktan erişim',
  media:'Medya', entertainment:'Eğlence',
  ads: 'Reklam', tracking: 'Takip', shopping: 'Alışveriş', news: 'Haber', streaming: 'Yayın',
  social_network: 'Sosyal ağ', ai: 'Yapay zekâ', cdn: 'İçerik dağıtımı', dating: 'Tanışma',
  gambling: 'Bahis', gaming: 'Oyun', hosting: 'Barındırma', messenger: 'Mesajlaşma',
  privacy: 'Gizlilik araçları', software: 'Yazılım geliştirme',
}
const matchTypes: WebMatchType[] = ['request', 'domain']

export function CurlieCredit() {
  return <small className="muted">With content from <a href="https://curlie.org/" target="_blank" rel="noreferrer">Curlie.org</a> - the largest human-edited directory of the Web · <a href="https://creativecommons.org/licenses/by/3.0/" target="_blank" rel="noreferrer">CC BY 3.0</a></small>
}

export default function WebMatches({transaction, details = false}: {transaction: HttpTransaction; details?: boolean}) {
  const {t} = useLanguage()
  const tags = transaction.category_tags ?? []
  if (!transaction.request_matches?.length && !transaction.domain_matches?.length && !tags.length) return details ? null : <span>—</span>
  return <div className={`web-matches${details ? ' web-match-details' : ''}`}>
    {matchTypes.map(type => {
      const matches = type === 'request' ? transaction.request_matches : transaction.domain_matches
      if (!matches?.length) return null
      const category = [...new Set(matches.map(match => t(webCategoryNames[match.category])))].join(' / ')
      return <div key={type}>
        <span className={`web-match-badge ${type}`} title={matches.map(match => `${match.name} · ${match.rule}`).join('\n')}>
          {t(webMatchNames[type])}<small>{category}</small>
        </span>
        {details && <ul className="dns-evidence-sources">{matches.map(match => <li key={match.url}>
          <a href={match.url} target="_blank" rel="noreferrer">{match.name}<ArrowUpRight size={13}/></a>
          <span>{t('Sürüm {version}', {version: match.version})} · <span className="mono">{match.rule}</span></span>
        </li>)}</ul>}
      </div>
    })}
    {!!tags.length && <div>
      <span className="web-match-badge category" title={tags.map(tag => `${tag.name} · ${tag.domain}`).join('\n')}>
        {details && t('Alan adı kategorisi')}
        <small>{[...new Set(tags.map(tag => t(webCategoryNames[tag.category] ?? tag.category)))].join(' / ')}</small>
      </span>
      {details && tags.some(tag=>tag.name==="Curlie") && <CurlieCredit/>}
      {details && <ul className="dns-evidence-sources">{tags.map(tag => <li key={`${tag.category}:${tag.url}`}>
        <a href={tag.url} target="_blank" rel="noreferrer">{tag.name}<ArrowUpRight size={13}/></a>
        <span>{t(webCategoryNames[tag.category] ?? tag.category)} · {tag.domain}</span>
      </li>)}</ul>}
    </div>}
  </div>
}
