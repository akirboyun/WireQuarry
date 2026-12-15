import {useState} from 'react'
import {useMutation, useQuery} from '@tanstack/react-query'
import {Download, FileBox} from 'lucide-react'
import {api, download, path} from './api'
import {useLanguage} from './i18n'
import {PacketEvidenceButton} from './PacketDetails'
import {Button, Dialog, Fields, Loading} from './ui'

const statuses = {
  empty: 'HTTP yanıtında dosya içeriği yok.',
  incomplete: 'HTTP yanıtının tamamı doğrulanamadı.',
  missing_request: 'Yanıtın hangi isteğe ait olduğu doğrulanamadı.',
  no_response: 'Bu işleme ait HTTP yanıtı yakalanmamış.',
  unavailable: 'Saklanan paket baytları bulunamadı.',
  too_large: 'Dosya 32 MiB çıkarma sınırını aşıyor.',
  limit: 'Akış, dosya çıkarma için tarama sınırını aşıyor.',
  hidden: 'Bu akışta gizli paketler var. Dosya çıkarılamıyor.',
  partial: 'Sunucu dosyanın yalnızca bir aralığını döndürmüş.',
  unsupported: 'HTTP yanıtının aktarım biçimi desteklenmiyor.',
  no_upload: 'Bu istek multipart/form-data ile dosya göndermiyor.',
  encrypted: 'Şifreli TLS trafiğinden dosya çıkarılamaz.',
}

type FileInfo = {
  filename: string; content_type: string; content_encoding: string;
  size: number; sha256: string; packet_ids: number[]; packet_count: number;
}
type HttpArtifact = {status: keyof typeof statuses} | ({status: 'complete'} & FileInfo)
type UploadFile = Omit<FileInfo, 'sha256'> & {part: number; status: 'complete' | 'unsupported' | 'too_large'; sha256: string | null}
type Uploads = {status: 'complete' | keyof typeof statuses; files: UploadFile[]}

export default function HttpFile({session, transaction, hidden}: {session: number; transaction: number; hidden: boolean}) {
  const {t, bytes, number} = useLanguage()
  const [open, setOpen] = useState(false)
  const [direction, setDirection] = useState<'response' | 'request'>('response')
  const [part, setPart] = useState<number>()
  const responseUrl = path(session, `http/${transaction}/file`, {include_hidden: hidden})
  const uploadUrl = path(session, `http/${transaction}/uploads`, {include_hidden: hidden})
  const uploading = direction === 'request'
  const response = useQuery({queryKey: ['http-file', responseUrl], enabled: open && !uploading, staleTime: 0, gcTime: 0, retry: false,
    queryFn: ({signal}) => api<HttpArtifact>(responseUrl, {signal})})
  const uploads = useQuery({queryKey: ['http-uploads', uploadUrl], enabled: open && uploading, staleTime: 0, gcTime: 0, retry: false,
    queryFn: ({signal}) => api<Uploads>(uploadUrl, {signal})})
  const save = useMutation({mutationFn: ({url, sha256}: {url: string; sha256: string}) => download(url, {sha256})})
  const query = uploading ? uploads : response
  const list = uploading && uploads.data?.status === 'complete' ? uploads.data.files : []
  const upload = list.find(file => file.part === part) ?? list[0]
  const file = uploading ? upload : response.data?.status === 'complete' ? response.data : undefined
  const status = file?.status ?? query.data?.status
  const resource = upload ? path(session, `http/${transaction}/uploads/${upload.part}`, {include_hidden: hidden}) : responseUrl
  function statusMessage(value: keyof typeof statuses) {
    if (uploading && value === 'incomplete') return t('HTTP isteğinin tamamı doğrulanamadı.')
    if (uploading && value === 'empty') return t('İstekte dosya parçası bulunamadı.')
    if (uploading && value === 'too_large' && !file) return t('Form, dosya çıkarma sınırını aşıyor.')
    return t(statuses[value])
  }
  return <>
    <Button type="button" aria-haspopup="dialog" data-tour="http-file-open" onClick={() => {save.reset(); setOpen(true)}}>
      <FileBox size={15}/>{t('Dosyalar')}
    </Button>
    {open && <Dialog title={t('HTTP dosyası')} guide="http-file" className="http-artifact-dialog" close={() => setOpen(false)}>
      <div className="chips flow-tool-segment" role="group" aria-label={t('HTTP dosya yönü')} data-tour="http-file-direction">
        {(['response', 'request'] as const).map(value => <Button key={value} aria-pressed={direction === value}
          variant={direction === value ? 'primary' : 'secondary'}
          onClick={() => {save.reset(); setPart(undefined); setDirection(value)}}>
          {t(value === 'response' ? 'Yanıt dosyası' : 'Yüklenen dosyalar')}
        </Button>)}
      </div>
      <div className="http-artifact-details" data-tour="http-file-details">
        {query.isFetching ? <Loading/> : query.error ? <p className="form-error" role="alert">
          {t(query.error.message)}{' '}<Button onClick={() => void query.refetch()}>{t('Tekrar dene')}</Button>
        </p> : <>
          {!!list.length && <label className="field">{t('Yüklenen dosyalar')}
            <select value={upload?.part} onChange={event => {save.reset(); setPart(Number(event.target.value))}}>
              {list.map(entry => <option key={entry.part} value={entry.part}>{entry.filename} · #{number(entry.part)}</option>)}
            </select>
          </label>}
          {status && status !== 'complete' && <p role="status">{statusMessage(status)}</p>}
          {file?.status === 'complete' && <>
            <Fields items={[
              ['Dosya adı', file.filename], ['İçerik türü', file.content_type || '—'],
              ['Boyut', bytes(file.size)], ['SHA-256', <code>{file.sha256}</code>],
              ['İçerik kodlaması', file.content_encoding || '—'],
            ]}/>
            <p className="muted">{t('İndirilen içerik hassas veri veya zararlı dosya içerebilir.')}</p>
            <div className="flow-file-evidence" data-tour="http-file-packets">
              <span>{t('Kaynak paketler')} · {number(file.packet_count)}
                {file.packet_ids.length < file.packet_count &&
                  ` · ${t('İlk {count} paket', {count: number(file.packet_ids.length)})}`}
              </span>
              <div className="chips">{file.packet_ids.map(id => <PacketEvidenceButton key={id} session={session} packetId={id} hidden={hidden}/>)}</div>
            </div>
            <div className="dialog-actions">
              <Button variant="primary" disabled={save.isPending} data-tour="http-file-download"
                onClick={() => {if (file.sha256) save.mutate({url: resource, sha256: file.sha256})}}>
                <Download size={15}/>{t(save.isPending ? 'Dosya hazırlanıyor…' : 'Dosyayı indir')}
              </Button>
            </div>
          </>}
          {save.error && <p className="form-error" role="alert">{t(save.error.message)}{' '}
            <Button onClick={() => {save.reset(); void query.refetch()}}>{t('Dosya bilgilerini yenile')}</Button>
          </p>}
        </>}
      </div>
    </Dialog>}
  </>
}
