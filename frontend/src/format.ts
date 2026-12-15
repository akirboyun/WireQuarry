import type {Alert, AlertStatus, Device, DeviceTypeLabels, SensitiveCategory, SensitiveRecord, Severity, Talker} from './api'
import {alertDescription, type Language, type Translate} from './i18n'

export const nameOf = (item: Pick<Talker, 'custom_name' | 'hostnames' | 'ip_addresses' | 'mac'>) =>
  item.custom_name || item.hostnames[0]?.replace(/\.local$/, '') || item.ip_addresses[0] || item.mac
export const deviceNames: Record<string, string> = {router: 'Yönlendirici', phone: 'Telefon', iot: 'IoT', server: 'Sunucu', pc: 'Bilgisayar', unknown: 'Bilinmiyor'}
export const localizedTypeName = (labels: DeviceTypeLabels, language: Language) =>
  (language === 'tr' && labels.name) || labels.name_en || labels.name
export const deviceTypeName = (device: Pick<Device, 'device_type' | 'device_type_name' | 'device_type_name_en'>, t: Translate, language: Language) => device.device_type_name || device.device_type_name_en
  ? localizedTypeName({name: device.device_type_name ?? '', name_en: device.device_type_name_en ?? null}, language)
  : t(deviceNames[device.device_type] ?? device.device_type)
export const severityNames: Record<Severity, string> = {critical: 'Kritik', high: 'Yüksek', medium: 'Orta', low: 'Düşük'}
export const sensitiveCategoryNames: Record<SensitiveCategory, string> = {
  financial: 'Finansal veri', identity: 'Kimlik bilgisi', auth: 'Kimlik doğrulama',
  apikey: 'API anahtarı veya token', pii: 'Kişisel veri', system: 'Sistem bilgisi',
}
export function maskedFindingValue(finding: SensitiveRecord['finding']) {
  if (finding.matched_value_masked !== '[REDACTED]') return finding.matched_value_masked
  const limit = 32
  return '*'.repeat(Math.min(limit, finding.match_length)) + (finding.match_length > limit ? '…' : '')
}
const sensitiveTypes: Record<string, string> = {
  credit_card: 'Ödeme kartı', iban: 'IBAN', cvv: 'CVV', email: 'E-posta',
  http_basic: 'HTTP Basic', http_bearer: 'HTTP Bearer', http_digest: 'HTTP Digest',
  form_password: 'Form parolası', json_password: 'JSON parolası', private_key: 'Özel anahtar',
  api_key: 'API anahtarı', turkish_identity: 'T.C. kimlik numarası', passport: 'Pasaport',
  turkish_mobile: 'Mobil telefon', international_phone: 'Uluslararası telefon', birth_date: 'Doğum tarihi',
  ipv4: 'IPv4', ipv6: 'IPv6', mac: 'MAC adresi', coordinate: 'Koordinat', jwt: 'JWT',
}
export const sensitiveTypeName = (type: string, t: Translate) => t(sensitiveTypes[type] ?? type.replaceAll('_', ' '))
export const alertStatusNames: Record<AlertStatus | 'hidden', string> = {
  new: 'Yeni', viewed: 'Görüldü', in_review: 'İncelemede', false_positive: 'Yanlış pozitif', closed: 'Kapalı', hidden: 'Gizlendi',
}
export const modeNames = {full: 'Tam takip', record_only: 'Yalnızca kayıt', ignore: 'Yoksay'}
export const protocolColor: Record<string, string> = {
  HTTPS: '#9a85ff', HTTP: '#54d7d1', DNS: '#72a3fc', SSH: '#f2b36a', ICMP: '#f082a9',
  NTP: '#7290b3', WireGuard: '#d38ce5', QUIC: '#7cdb9b', mDNS: '#6cbac8',
}
export const colorFor = (protocol: string) => protocolColor[protocol] ?? '#7887a1'

export const alertTitle = (alert: Alert, t: Translate, language: Language) =>
  alert.saved_rule_id != null ? alert.rule_name : t((language === 'en' && alert.name_en) || alert.rule_name || alert.rule)

export function alertText(alert: Alert, t: Translate, language: Language) {
  if (alert.explanation) return alert.explanation[`summary_${language}`] || t('Eklenmemiş')
  if (alert.rule === 'dns_hostlist_match') {
    return t('DNS sorgusu güvenlik listesiyle eşleşti ({domain}).', {domain: alert.description})
  }
  return alertDescription(t, (language === 'en' && alert.description_en) || alert.description)
}
