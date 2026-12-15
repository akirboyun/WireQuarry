import {useState} from 'react'
import {useQuery} from '@tanstack/react-query'
import {deviceTypesKey, listDeviceTypes} from './api'
import {localizedTypeName} from './format'
import {useLanguage} from './i18n'
import {Button, Dialog} from './ui'

export default function DeviceBulkTypeDialog({count, pending, close, apply}: {
  count: number; pending: boolean; close: () => void; apply: (type: string | null) => void;
}) {
  const {t, language, number} = useLanguage()
  const [type, setType] = useState('')
  const catalog = useQuery({queryKey: deviceTypesKey, queryFn: listDeviceTypes})
  const options = catalog.data?.filter(item => !item.archived) ?? []
  const canApply = !pending && (type === 'auto' || options.some(item => item.key === type))
  return <Dialog title={t('Cihaz türünü toplu değiştir')} guide="device-bulk-editor" close={close} dismissible={!pending}>
    <form className="device-profile-form" onSubmit={event => {
      event.preventDefault()
      if (canApply) apply(type === 'auto' ? null : type)
    }}>
      <p>{t('Seçilen {count} cihazın türü güncellenecek. Atamalar, cihazların göründüğü tüm yakalamalarda geçerlidir.', {count: number(count)})}</p>
      <label className="field">{t('Yeni cihaz türü')}
        <select value={type} disabled={pending} onChange={event => setType(event.target.value)}>
          <option value="" disabled>{t('Cihaz türü seçin')}</option>
          <option value="auto">{t('Otomatik algılama')}</option>
          {options.map(item => <option key={item.key} value={item.key}>{localizedTypeName(item, language)}</option>)}
        </select>
      </label>
      {catalog.isError && <p role="alert">{t('Cihaz türleri yüklenemedi.')}{' '}
        <Button type="button" onClick={() => void catalog.refetch()}>{t('Tekrar dene')}</Button></p>}
      <div className="dialog-actions">
        <Button type="button" disabled={pending} onClick={close}>{t('Vazgeç')}</Button>
        <Button type="submit" variant="primary" disabled={!canApply}>{t('Değişiklikleri uygula')}</Button>
      </div>
    </form>
  </Dialog>
}
