import {useState} from 'react'
import {useMutation, useQuery} from '@tanstack/react-query'
import type {Device, DeviceProfile} from './api'
import {deviceTypesKey, listDeviceTypes} from './api'
import {deviceNames, deviceTypeName, localizedTypeName, nameOf} from './format'
import {useLanguage} from './i18n'
import {Button, Dialog} from './ui'

export default function DeviceProfileDialog({device, close, save}: {
  device: Device; close: () => void; save: (device: Device, profile: DeviceProfile) => Promise<void>;
}) {
  const {t, language} = useLanguage()
  const [name, setName] = useState(device.custom_name ?? '')
  const [type, setType] = useState(device.custom_type ?? '')
  const detectedType = device.detected_type ?? device.device_type
  const automaticName = nameOf({...device, custom_name: null})
  const catalog = useQuery({queryKey: deviceTypesKey, queryFn: listDeviceTypes})
  const options = catalog.data?.filter(item => !item.archived || item.key === device.custom_type || item.key === type) ?? []
  const mutation = useMutation({
    mutationFn: () => save(device, {custom_name: name.trim() || null, custom_type: type || null}),
    onSuccess: close,
  })

  return <Dialog title={t('Cihazı düzenle')} guide="device-editor" close={close}>
    <form className="device-profile-form" onSubmit={event => {
      event.preventDefault()
      if (!mutation.isPending) mutation.mutate()
    }}>
      <label className="field">{t('Cihaz adı')}
        <input maxLength={80} placeholder={automaticName} value={name} onChange={event => setName(event.target.value)}/>
      </label>
      <label className="field">{t('Cihaz türü')}
        <select aria-label={t('Cihaz türü')} value={type} disabled={!catalog.data || mutation.isPending} onChange={event => setType(event.target.value)}>
          <option value="">{t('Otomatik ({type})', {type: t(deviceNames[detectedType] ?? detectedType)})}</option>
          {type && !options.some(item => item.key === type) && <option value={type}>{deviceTypeName(device, t, language)}</option>}
          {options.map(item => {
            const label = localizedTypeName(item, language)
            return <option key={item.key} value={item.key} disabled={item.archived && item.key !== device.custom_type}>
              {item.archived ? t('{type} (arşivde)', {type: label}) : label}
            </option>
          })}
        </select>
      </label>
      {catalog.isError && <p role="alert">{t('Cihaz türleri yüklenemedi.')}{' '}
        <Button type="button" onClick={() => void catalog.refetch()}>{t('Tekrar dene')}</Button></p>}
      <p className="muted">{t('Otomatik adı kullanmak için cihaz adını boş bırakın.')}</p>
      {mutation.isError && <p className="form-error" role="alert">{t(mutation.error.message)}</p>}
      <div className="dialog-actions">
        <Button type="button" onClick={close}>{t('Vazgeç')}</Button>
        <Button type="submit" variant="primary" disabled={mutation.isPending}>{t('Değişiklikleri kaydet')}</Button>
      </div>
    </form>
  </Dialog>
}
