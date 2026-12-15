import {useState} from 'react'
import {useMutation, useQueryClient} from '@tanstack/react-query'
import {KeyRound, Pencil} from 'lucide-react'
import {FactorCodeField} from './AccountSecurity'
import {api, json} from './api'
import {useLanguage} from './i18n'
import {characterRules, policyKey, usePasswordPolicy, type PasswordPolicy} from './passwordPolicy'
import {Button, Dialog} from './ui'

export default function PasswordPolicySettings({factor}: {factor: boolean}) {
  const {t} = useLanguage()
  const query = usePasswordPolicy()
  const current = query.data
  const [draft, setDraft] = useState<PasswordPolicy>()
  const [saved, setSaved] = useState(false)
  return <>
    <dl className="registration-statuses password-policy">
      <div>
        <dt id="policy-title"><span className="registration-icon" aria-hidden="true"><KeyRound size={17}/></span>
          {t('Parola politikası')}</dt>
        <dd>
          {query.error ? <Button type="button" onClick={() => void query.refetch()}>{t('Tekrar dene')}</Button> :
            <Button type="button" aria-haspopup="dialog" aria-describedby="policy-title" disabled={!current}
              onClick={() => {setSaved(false); setDraft(current)}}>
              <Pencil size={15} aria-hidden="true"/>{t('Düzenle')}
            </Button>}
        </dd>
      </div>
    </dl>
    {saved && <p role="status" className="registration-notice">{t('Parola politikası kaydedildi.')}</p>}
    {draft && <Editor initial={draft} factor={factor} close={() => setDraft(undefined)}
      saved={() => {setDraft(undefined); setSaved(true)}}/>}
  </>
}

function Editor({initial, factor, close, saved}: {
  initial: PasswordPolicy; factor: boolean; close: () => void; saved: () => void
}) {
  const {t} = useLanguage()
  const client = useQueryClient()
  const [policy, setPolicy] = useState(initial)
  const [password, setPassword] = useState('')
  const [code, setCode] = useState('')
  const save = useMutation({
    gcTime: 0,
    mutationFn: () => api<PasswordPolicy>('/auth/users/password-policy',
      json({policy, current_password: password, ...(factor && {code})}, 'PUT')),
    onSuccess: result => {client.setQueryData(policyKey, result); saved()},
  })
  const invalid = policy.minimum > policy.maximum
  return <Dialog title={t('Parola politikası')} guide="password-policy" close={close}
    dismissible={!save.isPending} className="registration-dialog">
    <form className="account-form registration-edit policy-edit" onSubmit={event => {
      event.preventDefault()
      if (!invalid && !save.isPending) save.mutate()
    }}>
      <fieldset disabled={save.isPending}>
        <legend>{t('Parola uzunluğu')}</legend>
        <div className="admin-profile-fields">
          {(['minimum', 'maximum'] as const).map(key => <label key={key}>
            {t(key === 'minimum' ? 'En az karakter' : 'En fazla karakter')}
            <input type="number" required min={key === 'minimum' ? 8 : 64} max={128}
              value={policy[key] || ''} onChange={event => setPolicy({...policy, [key]: Number(event.target.value)})}/>
          </label>)}
        </div>
        <small className="muted">{t('Alt sınır 8–128, üst sınır 64–128 karakter olabilir.')}</small>
        {invalid && <p className="form-error" role="alert">{t('Alt sınır üst sınırı aşamaz.')}</p>}
      </fieldset>
      <fieldset disabled={save.isPending}>
        <legend>{t('Zorunlu karakterler')}</legend>
        <div className="registration-scopes">
          {characterRules.map(([key, label]) => <label className="check" key={key}>
            <input type="checkbox" checked={policy[key]} onChange={e => setPolicy({...policy, [key]: e.target.checked})}/>
            {t(label)}</label>)}
        </div>
        <small className="muted">{t('Seçilen her türden en az bir karakter gerekir. Boşluk özel karakter sayılmaz.')}</small>
        <small className="muted">{t('Yaygın parolalar her zaman engellenir. Mevcut parolalar değişmez.')}</small>
      </fieldset>
      <fieldset disabled={save.isPending}>
        <legend>{t('Yönetici doğrulaması')}</legend>
        <label>{t('Mevcut parola')}<input type="password" autoComplete="current-password" required maxLength={256}
          value={password} onChange={e => setPassword(e.target.value)}/></label>
        {factor && <FactorCodeField value={code} change={setCode}/>}
      </fieldset>
      {save.error && <p role="alert" className="form-error">{t(save.error.message)}</p>}
      <div className="dialog-actions">
        <Button type="button" disabled={save.isPending} onClick={close}>{t('Vazgeç')}</Button>
        <Button variant="primary" disabled={invalid || save.isPending}>{t('Kaydet')}</Button>
      </div>
    </form>
  </Dialog>
}
