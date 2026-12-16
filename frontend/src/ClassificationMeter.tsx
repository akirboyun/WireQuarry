import type {ClassificationProgress} from './api'
import {useLanguage} from './i18n'

export function ClassificationMeter({progress}: {progress: ClassificationProgress}) {
  const {t, locale} = useLanguage()
  const {completed_captures: done, total_captures: captures, processed_records: rows,
    total_records: total, failed_captures: failed} = progress
  const format = new Intl.NumberFormat(locale).format
  const fraction = total ? rows / total : done / Math.max(1, captures)
  const percent = done === captures ? 100 : Math.min(99, Math.floor(fraction * 100))
  const label = t('HTTP/HTTPS sınıflandırması')
  return <div className="classification-meter" role="status">
    <strong>{label}</strong>
    <span>{t('{done} / {total} yakalama', {done: format(done), total: format(captures)})}</span>
    <span>{t('{done} / {total} HTTP/HTTPS kaydı', {done: format(rows), total: format(total)})}</span>
    {!!failed && <span className="form-error">{t('{count} yakalama işlenemedi', {count: format(failed)})}</span>}
    <progress aria-label={label} value={percent} max={100}/>
    <strong>{new Intl.NumberFormat(locale, {style: 'percent'}).format(percent / 100)}</strong>
  </div>
}
