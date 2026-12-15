import {useQuery} from '@tanstack/react-query'
import {api} from './api'
import type {Translate} from './i18n'

export const characterRules = [
  ['uppercase', 'Büyük harf', /\p{Lu}/u, 'Parolada en az bir büyük harf olmalı.'],
  ['lowercase', 'Küçük harf', /\p{Ll}/u, 'Parolada en az bir küçük harf olmalı.'],
  ['digit', 'Rakam', /\p{Nd}/u, 'Parolada en az bir rakam olmalı.'],
  ['special', 'Özel karakter', /[\p{P}\p{S}]/u, 'Parolada en az bir özel karakter olmalı.'],
] as const
export type PasswordPolicy = {minimum: number; maximum: number} & Record<typeof characterRules[number][0], boolean>
export const policyKey = ['password-policy'] as const

export function usePasswordPolicy(enabled = true) {
  return useQuery({queryKey: policyKey, enabled, staleTime: 0, refetchOnWindowFocus: true,
    queryFn: ({signal}) => api<PasswordPolicy>('/auth/password-policy', {signal})})
}

export function policySummary(policy: PasswordPolicy, t: Translate) {
  const {minimum, maximum} = policy
  const required = characterRules.filter(([key]) => policy[key]).map(([, label]) => t(label))
  const range = t('{minimum}–{maximum} karakter', {minimum, maximum})
  return [range, ...required].join(' · ')
}

export function policyError(password: string, policy: PasswordPolicy) {
  const value = password.normalize('NFC')
  const length = [...value].length
  if (length < policy.minimum || length > policy.maximum) return 'Parola uzunluğu izin verilen aralığın dışında.'
  return characterRules.find(([key, , pattern]) => policy[key] && !pattern.test(value))?.[3]
}
