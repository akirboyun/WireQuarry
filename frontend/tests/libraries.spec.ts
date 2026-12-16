import {expect, test, type Page} from '@playwright/test'
import type {HostlistStatus} from '../src/api'

test.use({ignoreHTTPSErrors: true})

async function openLibraries(page: Page) {
  await page.getByRole('tab', {name: 'Yönetim paneli'}).click()
  await page.getByRole('button', {name: 'Kütüphaneler', exact: true}).click()
}

async function login(page: Page) {
  await page.goto('/')
  await page.getByLabel('Kullanıcı adı', {exact: true}).fill('admin')
  await page.getByLabel('Parola', {exact: true}).fill(process.env.WIREQUARRY_ADMIN_PASSWORD!)
  await page.getByRole('button', {name: 'Oturum aç', exact: true}).click()
  const tour = page.getByRole('region', {name: 'İlk kullanım turu'})
  await page.addLocatorHandler(tour, () => tour.getByRole('button', {name: 'Tekrar gösterme'}).click())
}

test('an administrator can manage library downloads independently', async ({page}) => {
  await login(page)
  await openLibraries(page)
  const panel = page.getByRole('region', {name: 'Kütüphaneler', exact: true})
  const dns = panel.getByRole('switch', {name: /DNS güvenlik listeleri/})
  const web = panel.getByRole('switch', {name: /HTTP\/HTTPS reklam ve takip listeleri/})
  const categories = panel.getByRole('switch', {name: /AdGuard Services/})
  const update = panel.getByRole('button', {name: 'Kütüphaneleri güncelle'})
  const dnsUpdate = panel.getByRole('button', {name: 'Güncelle · DNS güvenlik listeleri', exact: true})
  const webUpdate = panel.getByRole('button', {name: 'Güncelle · HTTP/HTTPS reklam ve takip listeleri', exact: true})
  const categoriesUpdate = panel.getByRole('button', {name: 'Güncelle · AdGuard Services', exact: true})
  await expect(panel.getByRole('heading', {name: 'HTTP/HTTPS reklam ve takip listeleri'})).toBeVisible()
  await expect(panel.getByText('Kaynak URL', {exact: true})).toHaveCount(6)
  for (const card of await panel.locator('.library-catalog').all()) {
    const summary = card.locator('summary')
    const list = card.locator('.library-source-urls')
    await expect(list).toBeHidden()
    await summary.click()
    await expect(list).toBeVisible()
    await expect(card.locator('.library-count')).toHaveText(String(await list.getByRole('link').count()))
  }
  await expect(panel.locator('[data-tour="library-dns"]').getByRole('link')).toHaveAttribute(
    'href', 'https://adguardteam.github.io/HostlistsRegistry/assets/filters.json')
  const webSources = panel.locator('[data-tour="library-web"]').getByRole('link')
  await expect(webSources).toHaveCount(2)
  await expect(webSources.first()).toHaveAttribute('href', 'https://filters.adtidy.org/extension/ublock/filters/2.txt')
  await expect(webSources.last()).toHaveAttribute('target', '_blank')
  await expect(panel.locator('[data-tour="library-categories"]').getByRole('link')).toHaveCount(1)
  for (const [name, count] of [['ut1', 10], ['v2fly', 2], ['curlie', 1]] as const) {
    const card = panel.locator(`[data-tour="library-${name}"]`)
    await expect(card.getByRole('link')).toHaveCount(count)
    const toggle = card.getByRole('switch')
    const button = card.getByRole('button')
    if (!await toggle.isChecked()) await toggle.click()
    await expect(button).toBeEnabled()
    await toggle.click()
    await expect(toggle).not.toBeChecked()
    await expect(button).toBeDisabled()
  }
  for (const summary of await panel.locator('summary').all()) await summary.press('Enter')
  await expect(panel.locator('details[open]')).toHaveCount(0)
  for (const toggle of [dns, web, categories]) {
    await expect(toggle).toBeEnabled()
    if (!(await toggle.isChecked())) {
      await toggle.click()
      await expect(toggle).toBeChecked()
    }
  }
  await categories.click()
  await expect(categories).not.toBeChecked()
  await expect(dns).toBeChecked()
  await expect(web).toBeChecked()
  await expect(update).toBeEnabled()
  await expect(dnsUpdate).toBeEnabled()
  await expect(webUpdate).toBeEnabled()
  await expect(categoriesUpdate).toBeDisabled()
  await page.reload()
  await openLibraries(page)
  await expect(categories).not.toBeChecked()
  await expect(dns).toBeChecked()
  await expect(web).toBeChecked()
  await page.getByRole('combobox', {name: 'Dil / Language'}).selectOption('en')
  await expect(page.getByRole('heading', {name: 'HTTP/HTTPS ad and tracker lists'})).toBeVisible()
  await page.getByRole('combobox', {name: 'Language / Dil'}).selectOption('tr')
  await dns.click()
  await expect(dns).not.toBeChecked()
  await expect(web).toBeEnabled()
  await web.click()
  await expect(web).not.toBeChecked()
  await expect(update).toBeDisabled()
  await web.click()
  await expect(web).toBeChecked()
  await expect(update).toBeEnabled()
  await expect(dnsUpdate).toBeDisabled()
  await expect(categoriesUpdate).toBeDisabled()
  const updated = page.waitForResponse(response =>
    response.request().method() === 'POST' && new URL(response.url()).pathname === '/libraries/hostlists/update')
  await webUpdate.click()
  const response = await updated
  expect(response.status()).toBe(202)
  expect(new URL(response.url()).searchParams.get('library')).toBe('web')

  await page.getByRole('button', {name: 'Sayfa turu', exact: true}).click()
  const guide = page.getByRole('region', {name: 'Kütüphaneler turu'})
  await expect(guide.getByRole('heading', {name: 'İndirme erişimi'})).toBeVisible()
  for (let index = 0; index < 7; index += 1) await guide.getByRole('button', {name: 'Sonraki adım'}).click()
  await expect(guide.getByRole('heading', {name: 'Tek kütüphaneyi güncelle'})).toBeVisible()
  await expect(page.locator('.tour-spotlight')).toBeVisible()
  await guide.getByRole('button', {name: 'Sonraki adım'}).click()
  await expect(guide.getByRole('heading', {name: 'Güncelleme durumu'})).toBeVisible()
  await expect(page.locator('.tour-spotlight')).toBeVisible()
  await guide.getByRole('button', {name: 'Sonraki adım'}).click()
  await expect(guide.getByRole('heading', {name: 'Kaynak URL'})).toBeVisible()
  await expect(page.locator('.tour-spotlight')).toBeVisible()
  await guide.getByRole('button', {name: 'Turu bitir'}).click()
  await page.getByRole('combobox', {name: 'Dil / Language'}).selectOption('en')
  await page.getByRole('button', {name: 'Page tour', exact: true}).click()
  const englishGuide = page.getByRole('region', {name: 'Libraries tour'})
  for (let index = 0; index < 8; index += 1) await englishGuide.getByRole('button', {name: 'Next step'}).click()
  await expect(englishGuide.getByRole('heading', {name: 'Update status'})).toBeVisible()
  await englishGuide.getByRole('button', {name: 'Next step'}).click()
  await expect(englishGuide.getByRole('heading', {name: 'Source URL'})).toBeVisible()
  await expect(page.locator('.tour-spotlight')).toBeVisible()
})

test('cards publish isolated download progress and results', async ({page}) => {
  let trial: HostlistStatus | undefined
  await page.route('**/libraries/hostlists', async route => {
    if (!trial) {
      const response = await route.fetch()
      if (!response.ok()) return route.fulfill({response})
      const status: HostlistStatus = await response.json()
      trial = {...status, phase: 'idle', queued: false, errors: [], network_enabled: true,
        downloads_enabled: {...status.downloads_enabled, dns: true, web: true, categories: true},
        library_updates: {...status.library_updates, dns: {state: 'idle'}, web: {state: 'idle'}, categories: {state: 'idle'}}}
    }
    await route.fulfill({json: trial})
  })
  const requested: string[] = []
  await page.route('**/libraries/hostlists/update?*', async route => {
    const library = new URL(route.request().url()).searchParams.get('library')
    if (!trial || (library !== 'dns' && library !== 'web')) throw new Error('Unexpected library update')
    requested.push(library)
    trial.phase = 'updating'
    trial.library_updates[library] = {state: library === 'web' ? 'updating' : 'queued'}
    await route.fulfill({status: 202, json: trial})
  })
  await login(page)
  await openLibraries(page)
  const card = (library: string) => page.locator(`[data-tour="library-${library}"]`)
  const update = (library: string) => card(library).getByRole('button', {name: /^Güncelle/})
  await update('web').click()
  await expect(card('web').getByRole('progressbar')).toBeVisible()
  await expect(card('web').getByRole('status')).toHaveText('Liste indiriliyor…')
  await expect(update('web')).toBeDisabled()
  await expect(update('dns')).toBeEnabled()
  await expect(update('categories')).toBeEnabled()
  await update('dns').click()
  await expect(card('dns').getByRole('status')).toHaveText('Güncelleme sırada')
  await expect(update('dns')).toBeDisabled()
  await expect(update('categories')).toBeEnabled()
  expect(requested).toEqual(['web', 'dns'])

  trial!.phase = 'classifying'
  trial!.library_updates.web = {state: 'processing'}
  trial!.classification = {completed_captures: 1, total_captures: 2, processed_records: 6, total_records: 8, failed_captures: 0}
  const meter = page.getByRole('progressbar', {name: 'HTTP/HTTPS sınıflandırması'})
  await expect(meter).toHaveAttribute('value', '75')
  await expect(card('web').getByRole('status')).toHaveText('HTTP/HTTPS kayıtları eşleştiriliyor…')
  await expect(update('web')).toBeDisabled()
  trial!.classification!.processed_records = 8
  await expect(meter).toHaveAttribute('value', '99')
  trial!.classification!.completed_captures = 2
  trial!.library_updates.web = {state: 'success'}
  await expect(meter).toHaveAttribute('value', '100')
  trial!.library_updates.dns = {state: 'updating'}
  await expect(card('web').getByRole('status')).toHaveText('Liste güncellendi')
  await expect(update('web')).toBeEnabled()
  await expect(card('dns').getByRole('progressbar')).toBeVisible()
  const failure = 'Güvenlik listeleri güncellenemedi.'
  trial!.library_updates.dns = {state: 'error', error: failure}
  trial!.errors = [failure]
  trial!.phase = 'idle'
  await expect(card('dns').getByRole('status')).toHaveText(failure)
  await expect(update('dns')).toBeEnabled()
  await expect(page.getByText(failure, {exact: true})).toHaveCount(1)
})

