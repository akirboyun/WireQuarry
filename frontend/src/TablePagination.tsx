import {ChevronLeft, ChevronRight} from 'lucide-react'
import {useLanguage} from './i18n'
import {Button} from './ui'

export const PAGE_SIZES = [50, 100, 200, 500, 1000]

export default function TablePagination({total, page, size, sizes = PAGE_SIZES, hasMore, changePage, changeSize}: {
  total?: number | null; page: number; size: number; sizes?: number[]; hasMore: boolean;
  changePage: (page: number) => void; changeSize: (size: number) => void;
}) {
  const {t, number} = useLanguage()
  return <div className="table-footer">
    <span>{total == null ? '' : t('{count} kayıt', {count: number(total)})}</span>
    <div>
      <label className="page-size">{t('Sayfa başına satır')}
        <select value={size} onChange={event => changeSize(Number(event.target.value))}>
          {sizes.map(option => <option key={option} value={option}>{number(option)}</option>)}
        </select>
      </label>
      <Button variant="ghost" className="icon-btn" disabled={page === 1} aria-label={t('Önceki sayfa')}
        onClick={() => changePage(page - 1)}><ChevronLeft size={17}/></Button>
      <span>{t('Sayfa {page}', {page: number(page)})}</span>
      <Button variant="ghost" className="icon-btn" disabled={!hasMore} aria-label={t('Sonraki sayfa')}
        onClick={() => changePage(page + 1)}><ChevronRight size={17}/></Button>
    </div>
  </div>
}
