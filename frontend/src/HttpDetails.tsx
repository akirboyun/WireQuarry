import type {HttpTransaction} from './api'
import {useLanguage} from './i18n'

const PREVIEW_LIMIT = 512
const flags: Record<string, string> = {direct_ip: 'Doğrudan IP', high_entropy: 'Yüksek entropi', long_path: 'Uzun URL yolu'}

function Message({kind, seen, line, headers, preview, size, timestamp}: {
  kind: 'request' | 'response'; seen: boolean; line?: string | null;
  headers: Record<string, string> | null; preview?: string | null; size?: number | null; timestamp?: number | null;
}) {
  const {t, bytes, time} = useLanguage()
  const isRequest = kind === 'request'
  const chunked = /(?:^|,)\s*chunked\s*$/i.test(headers?.['transfer-encoding'] ?? '')
  const label = t(isRequest ? 'İstek' : 'Yanıt')
  return <section className="http-message" aria-label={label}>
    <h3>{label}</h3>
    {!seen ? <p>{t(isRequest ? 'Yakalamada istek görülmedi.' : 'Yakalamada yanıt görülmedi.')}</p> : <>
      {line && <div className="http-start-line" aria-label={t(isRequest ? 'İstek satırı' : 'Durum satırı')}>{line}</div>}
      <dl>
        {timestamp != null && <div><dt>{t('Yakalama zamanı')}</dt><dd>{time(timestamp)}</dd></div>}
        <div><dt>{t('Gövde boyutu')}</dt><dd>{size == null ? '—' : bytes(size)}</dd></div>
      </dl>
      <section className="code-block">
        <h4>{t('Başlıklar')}</h4>
        {headers && Object.keys(headers).length
          ? <pre>{Object.entries(headers).map(([key, value]) => `${key}: ${value}`).join('\n')}</pre>
          : <p>{t('Başlık yok.')}</p>}
      </section>
      <section className="code-block">
        <h4>{t('Gövde')}</h4>
        {preview ? <pre>{preview}</pre> : <p>{t(size === 0 && !chunked ? 'Gövde yok.' : 'Gövde önizlemesi yok.')}</p>}
        {preview && (size == null || size > PREVIEW_LIMIT) &&
          <p className="preview-note">{t('Gövde önizlemesi en fazla {bytes} bayt gösterir.', {bytes: PREVIEW_LIMIT})}</p>}
      </section>
    </>}
  </section>
}

export default function HttpDetails({transaction}: {transaction: HttpTransaction}) {
  const {t, number, time} = useLanguage()
  const tx = transaction
  const domainCount = tx.domain_packets == null ? null : <div><dt>{t('Paketlerde görülme')}</dt>
    <dd><strong>{number(tx.domain_packets)}</strong> · HTTP {number(tx.http_packets ?? 0)} · HTTPS {number(tx.https_packets ?? 0)} · DNS {number(tx.dns_packets ?? 0)}</dd></div>
  if (tx.method === 'TLS') {
    return <dl>
      <div><dt>{t('TLS SNI')}</dt><dd>{tx.host ?? '—'}</dd></div>
      <div><dt>{t('Zaman')}</dt><dd>{time(tx.ts)}</dd></div>
      <div><dt>{t('İçerik')}</dt><dd>{t('Şifreli')}</dd></div>
      {domainCount}
    </dl>
  }
  const elapsed = tx.method && tx.response_ts != null ? (tx.response_ts - tx.ts) * 1000 : null
  return <>
    <dl>
      <div><dt>URL</dt><dd>{tx.url || '—'}</dd></div>
      {domainCount}
      <div><dt>{t('Durum kodu')}</dt><dd>{tx.status_code ?? '—'}</dd></div>
      {elapsed != null && elapsed >= 0 && <div><dt>{t('Yanıt süresi')}</dt>
        <dd>{number(Math.round(elapsed))} ms</dd></div>}
      {!!tx.flags?.length && <div><dt>{t('İşaretler')}</dt><dd>{tx.flags.map(flag => t(flags[flag] ?? flag)).join(', ')}</dd></div>}
    </dl>
    <div className="http-messages">
      <Message kind="request" seen={tx.method != null} line={tx.req_line ?? (tx.method ? `${tx.method} ${tx.url}` : null)}
        headers={tx.req_headers} size={tx.req_size} preview={tx.req_preview} timestamp={tx.method ? tx.ts : null}/>
      <Message kind="response" seen={tx.status_code != null} line={tx.res_line ?? (tx.status_code == null ? null : String(tx.status_code))}
        headers={tx.res_headers} size={tx.res_size} preview={tx.res_preview} timestamp={tx.response_ts ?? (!tx.method ? tx.ts : null)}/>
    </div>
  </>
}
