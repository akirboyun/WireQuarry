import {createHmac, randomUUID} from 'node:crypto'
import {expect, test, type Page} from '@playwright/test'

const adminPassword = process.env.WIREQUARRY_ADMIN_PASSWORD ?? 'fixture admin access phrase!'
const userPassword = 'amber clouds over green tiles'

async function login(page: Page, username: string, password: string) {
  await page.goto('/')
  await page.getByRole('textbox', {name: 'Kullanıcı adı'}).fill(username)
  await page.getByLabel('Parola', {exact: true}).fill(password)
  await page.getByRole('button', {name: 'Oturum aç', exact: true}).click()
}

test.describe('Profile selectors', () => {
  test.use({ignoreHTTPSErrors: true})

  test('create, localize, edit and preserve existing profile values', async ({page}) => {
    const username = 'profile-' + randomUUID().slice(0, 8)
    const tour = page.getByRole('region', {name: 'İlk kullanım turu'})
    await page.addLocatorHandler(tour, () => tour.getByRole('button', {name: 'Turu kapat'}).click())
    await login(page, 'admin', adminPassword)
    await page.getByRole('tab', {name: 'Yönetim paneli'}).click()
    await page.getByRole('button', {name: 'Kullanıcı ekle', exact: true}).click()
    const dialog = page.getByRole('dialog')
    await dialog.getByLabel('Kullanıcı adı', {exact: true}).fill(username)
    const country = dialog.getByRole('combobox', {name: 'Ülke', exact: true})
    await expect(country.locator('option')).toHaveCount(250)
    await country.selectOption({label: 'Türkiye'})
    await dialog.getByRole('combobox', {name: 'Pozisyon', exact: true}).selectOption({label: 'Ağ mühendisi'})
    const mailLanguage = dialog.getByRole('combobox', {name: 'E-posta dili'})
    await expect(mailLanguage).toHaveCSS('appearance', 'none')
    await mailLanguage.selectOption({label: 'English'})
    await dialog.getByRole('button', {name: 'Kullanıcı ekle', exact: true}).click()
    await expect(dialog.getByLabel('Hesap bağlantısı')).toBeVisible()
    await dialog.getByRole('button', {name: 'Kapat', exact: true}).click()
    await page.getByRole('button', {name: username + ' hesap ayrıntısı', exact: true}).click()
    await expect(page.getByText('Ağ mühendisi', {exact: true})).toBeVisible()
    await expect(page.getByText('İngilizce', {exact: true})).toBeVisible()
    await page.getByRole('combobox', {name: 'Dil / Language'}).selectOption('en')
    await expect(page.getByText('Network engineer', {exact: true})).toBeVisible()
    await page.getByRole('combobox', {name: 'Language / Dil'}).selectOption('tr')
    await page.getByRole('button', {name: 'Profili düzenle'}).click()
    await expect(country).toHaveValue('TR')
    await country.selectOption({label: 'Almanya'})
    await dialog.getByRole('combobox', {name: 'Pozisyon', exact: true}).selectOption({label: 'SOC analisti'})
    await dialog.getByRole('button', {name: 'Kaydet', exact: true}).click()
    await expect(dialog).toBeHidden()
    await expect(page.getByText('Almanya', {exact: true})).toBeVisible()
    await expect(page.getByText('SOC analisti', {exact: true})).toBeVisible()

    const legacy = 'legacy-' + randomUUID().slice(0, 8)
    const response = await page.request.post('/auth/users', {
      data: {username: legacy, country: 'Önceden girilen ülke', position: 'Kurum içi özel pozisyon'},
      headers: {'X-WireQuarry-Request': '1'},
    })
    expect(response.status()).toBe(201)
    await page.getByRole('button', {name: 'Kullanıcılara dön'}).click()
    await page.reload()
    await page.getByRole('tab', {name: 'Yönetim paneli'}).click()
    await page.getByRole('button', {name: legacy + ' hesap ayrıntısı', exact: true}).click()
    await page.getByRole('button', {name: 'Profili düzenle'}).click()
    await expect(country).toHaveValue('Önceden girilen ülke')
    await expect(dialog.getByRole('combobox', {name: 'Pozisyon', exact: true})).toHaveValue('Kurum içi özel pozisyon')
    await dialog.getByLabel('Ad', {exact: true}).fill('Deniz')
    await dialog.getByRole('button', {name: 'Kaydet', exact: true}).click()
    await expect(dialog).toBeHidden()
    await expect(page.getByText('Önceden girilen ülke', {exact: true})).toBeVisible()
    await expect(page.getByText('Kurum içi özel pozisyon', {exact: true})).toBeVisible()
  })
})

function totp(setupKey: string) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'
  const bits = Array.from(setupKey, letter => alphabet.indexOf(letter).toString(2).padStart(5, '0')).join('')
  const secret = Buffer.from(bits.match(/.{8}/g)!.map(byte => parseInt(byte, 2)))
  const step = Buffer.alloc(8)
  step.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30_000)))
  const hash = createHmac('sha1', secret).update(step).digest()
  const offset = hash.at(-1)! & 15
  return String((hash.readUInt32BE(offset) & 0x7fffffff) % 1_000_000).padStart(6, '0')
}

test('first sign-in offers page tours and opting out survives another browser', async ({page, browser, baseURL}) => {
  test.setTimeout(150_000)
  page.setDefaultTimeout(12_000)
  await page.goto('/')
  await page.getByRole('button', {name: 'Form turu', exact: true}).click()
  const loginGuide = page.getByRole('region', {name: 'Oturum açma turu'})
  await expect(loginGuide.getByRole('heading', {name: 'Hesap bilgileri'})).toBeVisible()
  await expect(page.locator('label.tour-inline-highlight')).toBeVisible()
  await loginGuide.getByRole('button', {name: 'Sonraki adım'}).click()
  await expect(page.getByRole('button', {name: 'Oturum aç', exact: true})).toHaveClass(/tour-inline-highlight/)
  await loginGuide.getByRole('button', {name: 'Turu bitir'}).click()
  await login(page, 'admin', adminPassword)
  const welcome = page.getByRole('region', {name: 'İlk kullanım turu'})
  await expect(welcome).toBeVisible()
  const preference = page.waitForResponse(response => response.url().endsWith('/workspace/tour') && response.request().method() === 'POST')
  await welcome.getByRole('button', {name: 'Tekrar gösterme'}).click()
  expect((await preference).status()).toBe(204)
  await expect(welcome).toHaveCount(0)
  const separateBrowser = await browser.newContext({baseURL})
  try {
    const other = await separateBrowser.newPage()
    await login(other, 'admin', adminPassword)
    await expect(other.getByRole('button', {name: 'Sayfa turu', exact: true})).toBeVisible()
    expect((await (await other.request.get('/workspace')).json()).tour_seen).toBe(true)
    await expect(other.getByRole('region', {name: 'İlk kullanım turu'})).toHaveCount(0)
  } finally {
    await separateBrowser.close()
  }

  const start = page.getByRole('button', {name: 'Sayfa turu', exact: true})
  async function guide(title: string, firstStep: string) {
    await start.click()
    const panel = page.getByRole('region', {name: title, exact: true})
    await expect(panel.getByRole('heading', {name: firstStep, exact: true})).toBeVisible()
    await expect(page.locator('.tour-spotlight')).toBeVisible()
    return panel
  }
  async function finish(panel: ReturnType<Page['getByRole']>, current = 1) {
    const progress = panel.getByRole('progressbar')
    const total = Number(await progress.getAttribute('max'))
    expect(total).toBeGreaterThan(1)
    for (let step = current; step < total; step += 1) {
      await expect(progress).toHaveAttribute('value', String(step))
      await panel.getByRole('button', {name: 'Sonraki adım'}).click()
    }
    await expect(progress).toHaveAttribute('value', String(total))
    await panel.getByRole('button', {name: 'Turu bitir'}).click()
    await expect(panel).toHaveCount(0)
  }
  async function dialogGuide(title: string, firstStep: string) {
    const dialog = page.getByRole('dialog').last()
    await dialog.getByRole('button', {name: 'Pencere turu'}).click()
    const panel = dialog.getByRole('region', {name: title, exact: true})
    await expect(panel.getByRole('heading', {name: firstStep, exact: true})).toBeVisible()
    await expect(dialog.locator('.tour-inline-highlight').first()).toBeVisible()
    await panel.getByRole('button', {name: 'Turu kapat'}).press('Escape')
    await expect(panel).toHaveCount(0)
    await expect(dialog).toBeVisible()
    await dialog.getByRole('button', {name: 'Kapat', exact: true}).click()
  }

  await expect(page.getByRole('heading', {name: 'Oturum özeti', exact: true})).toBeVisible()
  const summary = await guide('Oturum özeti turu', 'Yakalama seçimi')
  await summary.getByRole('button', {name: 'Sonraki adım'}).click()
  await expect(summary.getByRole('heading', {name: 'Yakalamanın özeti'})).toBeVisible()
  await expect(page.locator('.tour-spotlight')).toBeVisible()
  const metrics = await page.locator('.metrics').boundingBox()
  const highlight = await page.locator('.tour-spotlight').boundingBox()
  expect(Math.abs(metrics!.y - highlight!.y)).toBeLessThanOrEqual(5)
  await summary.getByRole('button', {name: 'Sonraki adım'}).press('ArrowRight')
  await expect(summary.getByRole('heading', {name: 'Cihaz türleri', exact: true})).toBeVisible()
  await summary.getByRole('button', {name: 'Önceki adım'}).press('ArrowLeft')
  await expect(summary.getByRole('heading', {name: 'Yakalamanın özeti'})).toBeVisible()
  await finish(summary, 2)
  const reopened = await guide('Oturum özeti turu', 'Yakalama seçimi')
  await page.getByRole('tab', {name: 'Cihazlar', exact: true}).click()
  await expect(reopened).toHaveCount(0)
  await expect(page.getByRole('region', {name: 'Cihazlar turu'})).toHaveCount(0)

  const menus = [
    ['Yakalamalar', 'Yakalamalar turu', 'Yeni yakalama ve inceleme'],
    ['Cihazlar', 'Cihazlar turu', 'Cihaz tablosunu daralt'],
    ['Paket listesi', 'Paket listesi turu', 'Cihaz ve protokol seç'],
    ['Akışlar', 'Akışlar turu', 'Akış kapsamını seç'],
    ['HTTP / HTTPS', 'HTTP / HTTPS turu', 'Cihaz, sunucu ve yöntem'],
    ['Protokol detayı', 'Protokol detayı turu', 'Protokolü ve cihazları seç'],
    ['Alarmlar', 'Alarmlar turu', 'Önem ve durum filtreleri'],
    ['Hassas veri bulguları', 'Hassas veri bulguları turu', 'Taramayı planla'],
    ['İlişki ağı', 'İlişki ağı turu', 'Cihaz ve zaman kapsamı'],
    ['Ağ incelemesi', 'Ağ incelemesi turu', 'Beklenen envanter ve referans'],
    ['Analiz çalışma alanı', 'Analiz çalışma alanı turu', 'Analiz araçları'],
    ['Yönetim paneli', 'Yönetim paneli turu', 'Hesap ve yükleme özeti'],
  ]
  for (const [name, title, first] of menus) {
    const menu = page.getByRole('tab', {name, exact: true})
    await menu.click()
    await finish(await guide(title, first))
    await expect(menu).toHaveAttribute('aria-selected', 'true')
  }
  await page.getByRole('button', {name: 'admin', exact: true}).click()
  await finish(await guide('Kullanıcı profili turu', 'Profil ve oturum özeti'))
  for (const [name, title, first] of [
    ['Güvenlik', 'Yönetim güvenliği turu', 'Güvenlik özeti'],
    ['Denetim kayıtları', 'Denetim kayıtları turu', 'Kayıtları filtrele'],
    ['E-posta / SMTP', 'SMTP ayarları turu', 'Sunucu ve gönderen'],
    ['Kütüphaneler', 'Kütüphaneler turu', 'İndirme erişimi'],
  ]) {
    await page.getByRole('button', {name, exact: true}).click()
    await finish(await guide(title, first))
  }
  await page.getByRole('button', {name: 'Kullanıcılar', exact: true}).click()
  await page.getByRole('button', {name: 'Kullanıcı ekle', exact: true}).click()
  await dialogGuide('Kullanıcı formu turu', 'Profil bilgileri ve e-posta dili')
  await page.getByRole('button', {name: 'Güvenlik', exact: true}).click()
  await page.getByRole('button', {name: 'Ayarları düzenle', exact: true}).click()
  await dialogGuide('Kayıt ve CAPTCHA ayarları turu', 'Kayıt ve e-posta doğrulaması')

  await page.getByRole('tab', {name: 'Analiz çalışma alanı', exact: true}).click()
  for (const [name, title, first] of [
    ['TLS parmak izleri', 'TLS parmak izleri turu', 'TLS parmak izleri'],
    ['Ayrıştırıcı karşılaştırması', 'Ayrıştırıcı karşılaştırması turu', 'Ayrıştırıcı karşılaştırması'],
    ['Akış ölçümleri', 'Akış ölçümleri turu', 'Akış ölçümleri'],
    ['Depolama karşılaştırması', 'Depolama karşılaştırması turu', 'Yakalama kapsamı'],
  ]) {
    await page.getByRole('button', {name, exact: true}).click()
    await finish(await guide(title, first))
  }

  for (const [menu, action, title, first] of [
    ['Yakalamalar', 'Yakalama incelemeleri', 'Yakalama incelemeleri turu', 'Yakalamaları karşılaştır'],
    ['Cihazlar', 'Cihaz türleri', 'Cihaz türleri turu', 'Yerleşik cihaz türleri'],
    ['Alarmlar', 'Alarm kuralları', 'Alarm kuralları turu', 'Yerleşik algılayıcılar'],
    ['Hassas veri bulguları', 'Yakalama kuralları', 'Yakalama kuralları turu', 'Yerleşik yakalama kuralları'],
  ]) {
    await page.getByRole('tab', {name: menu, exact: true}).click()
    await page.getByRole('button', {name: action, exact: true}).click()
    await finish(await guide(title, first))
  }
  await page.getByRole('tab', {name: 'Yakalamalar', exact: true}).click()
  await page.getByRole('button', {name: 'Yakalama incelemeleri', exact: true}).click()
  await page.getByRole('button', {name: 'Vakalar', exact: true}).click()
  await finish(await guide('Vakalar turu', 'Vaka seçimi ve erişim'))
  await page.getByRole('button', {name: 'Vaka anahtarıyla aç', exact: true}).click()
  await dialogGuide('Vaka anahtarı turu', 'Vaka numarası ve anahtar')
  await page.getByRole('tab', {name: 'Cihazlar', exact: true}).click()
  await page.locator('.devices-table .data-record').first().press('Enter')
  await finish(await guide('Cihaz ayrıntısı turu', 'Cihaz kimliği'))
  await page.getByRole('button', {name: 'Keşif kaynağı ve IP geçmişi', exact: true}).click()
  await dialogGuide('Cihaz keşfi turu', 'Keşif kaynağı ve kanıt')
  await page.getByRole('tab', {name: 'Paket listesi', exact: true}).click()
  await page.locator('.packet-table .data-record').first().press('Enter')
  await finish(await guide('Paket ayrıntısı turu', 'Paket başlıkları'))
  await page.getByRole('button', {name: 'HEX görünümü', exact: true}).click()
  await dialogGuide('HEX görünümü turu', 'Ofset, HEX ve ASCII')
  await page.getByRole('tab', {name: 'Akışlar', exact: true}).click()
  await page.locator('.flows-table .data-record').first().press('Enter')
  await finish(await guide('Akış ayrıntısı turu', 'Akışın iki ucu'))
  await page.getByRole('tab', {name: 'Alarmlar', exact: true}).click()
  const details = page.getByRole('button', {name: 'Alarm ayrıntısını aç', exact: true}).first()
  await details.click()
  await finish(await guide('Alarm ayrıntısı turu', 'Açıklama, etki ve çözüm'))
  await page.getByRole('tab', {name: 'HTTP / HTTPS', exact: true}).click()
  await page.locator('.http-table .data-record').first().press('Enter')
  await finish(await guide('HTTP / TLS ayrıntısı turu', 'İstek ve TLS bilgisi'))
  await page.getByRole('button', {name: 'Ayrıntı', exact: true}).first().click()
  await finish(await guide('Alan adı ayrıntısı turu', 'Seçili alan adı'))
  await page.getByRole('button', {name: 'İlişki ağını görüntüle', exact: true}).click()
  await finish(await guide('Alan adı ilişkileri turu', 'Ağın merkezi'))

  await page.getByRole('tab', {name: 'Yakalamalar', exact: true}).click()
  await expect(page.getByText('ornek-ag-trafigi.pcap', {exact: true}).last()).toBeAttached()
  await page.setViewportSize({width: 390, height: 844})
  await page.getByRole('combobox', {name: 'Dil / Language'}).selectOption('en')
  await page.getByRole('button', {name: 'Page tour', exact: true}).click()
  const mobile = page.getByRole('region', {name: 'Captures tour'})
  await expect(mobile.getByRole('heading', {name: 'Upload and investigate'})).toBeVisible()
  await expect(page.locator('.tour-spotlight')).toBeVisible()
  const popup = await mobile.boundingBox()
  expect(popup!.x + popup!.width).toBeLessThanOrEqual(390)
  await mobile.getByRole('button', {name: 'Next step'}).press('Escape')
  await expect(mobile).toHaveCount(0)

  await page.goto('/api-reference?lang=en')
  await page.getByText('API reference tour', {exact: true}).click()
  await page.getByRole('link', {name: /Search by HTTP method/}).click()
  await expect(page).toHaveURL(/#api-search$/)
})

test('admin creates a profile and enforces MFA while the user enrolls and uses a recovery code', async ({page, browser, baseURL}) => {
  const username = 'auth-' + randomUUID().slice(0, 8)
  await login(page, 'admin', adminPassword)
  await page.getByRole('tab', {name: 'Yönetim paneli'}).click()
  await page.getByRole('button', {name: 'Kullanıcı ekle', exact: true}).click()
  const creation = page.getByRole('dialog')
  await creation.getByRole('textbox', {name: 'Kullanıcı adı'}).fill(username)
  await creation.getByRole('textbox', {name: 'Ad', exact: true}).fill('Mina')
  await creation.getByRole('textbox', {name: 'Soyad', exact: true}).fill('Kaya')
  await creation.getByRole('textbox', {name: 'E-posta', exact: true}).fill(username + '@example.test')
  await creation.getByRole('textbox', {name: 'Kurum', exact: true}).fill('Çalışma alanı')
  await creation.getByRole('combobox', {name: 'E-posta dili'}).selectOption('en')
  await creation.getByRole('checkbox', {name: 'İki adımlı doğrulama zorunlu'}).check()
  await creation.getByRole('button', {name: 'Kullanıcı ekle', exact: true}).click()
  const link = await page.getByRole('textbox', {name: 'Hesap bağlantısı', exact: true}).inputValue()
  await creation.getByRole('button', {name: 'Kapat', exact: true}).click()
  const browserContext = await browser.newContext({baseURL})
  try {
    const user = await browserContext.newPage()
    await user.goto(link)
    await user.getByLabel('Yeni parola', {exact: true}).fill(userPassword)
    await user.getByLabel('Yeni parolayı doğrula').fill(userPassword)
    await user.getByRole('button', {name: 'Parolayı kaydet'}).click()
    await user.getByRole('button', {name: 'Girişe dön'}).click()
    await login(user, username, userPassword)
    await expect(user.getByRole('heading', {name: 'İki adımlı doğrulama'})).toBeVisible()
    await user.getByLabel('Mevcut parola').fill(userPassword)
    await user.getByRole('button', {name: 'Kurulum anahtarını oluştur'}).click()
    await expect(user.getByRole('img', {name: 'Doğrulama kurulumu için QR kodu'})).toBeVisible()
    const key = await user.getByLabel('Kurulum anahtarı').inputValue()
    await user.getByLabel('Doğrulama kodu', {exact: true}).fill(totp(key))
    await user.getByRole('button', {name: 'Doğrula ve aç'}).click()
    const code = await user.locator('.recovery-codes code').first().innerText()
    await user.getByRole('button', {name: 'Kodları kaydettim'}).click()
    await expect(user.getByRole('region', {name: 'İlk kullanım turu'})).toBeVisible()
    await user.getByRole('button', {name: 'Oturumu kapat'}).click()
    await login(user, username, userPassword)
    await user.getByLabel('Doğrulama veya kurtarma kodu').fill(code)
    await user.getByRole('button', {name: 'Oturum aç', exact: true}).click()
    await user.getByRole('button', {name: 'Hesap güvenliği'}).click()
    await expect(user.getByRole('dialog')).toContainText('Kalan kurtarma kodu: 9')
    await page.getByRole('button', {name: username + ' hesap ayrıntısı', exact: true}).click()
    await expect(page.getByText('Mina Kaya', {exact: true})).toBeVisible()
    await page.getByRole('button', {name: 'Hesabı askıya al', exact: true}).click()
    const suspended = page.getByRole('dialog')
    await suspended.getByLabel('Yönetici parolanız').fill(adminPassword)
    await suspended.getByRole('button', {name: 'Hesabı askıya al', exact: true}).click()
    await expect(page.getByRole('status')).toContainText('Hesap askıya alındı')
    await user.reload()
    await expect(user.getByRole('heading', {name: 'Oturum aç'})).toBeVisible()
    await page.getByRole('button', {name: 'Denetim kayıtları', exact: true}).click()
    const recoveryEvent = page.getByRole('table', {name: 'Denetim kayıtları'}).getByRole('row', {name: /Kurtarma kodu kullanıldı/})
      .filter({hasText: username})
    await expect(recoveryEvent).toBeVisible()
    await page.getByRole('combobox', {name: 'Dil / Language'}).selectOption('en')
    await page.getByRole('button', {name: 'Email / SMTP'}).click()
    await expect(page.getByRole('heading', {name: 'SMTP status'})).toBeVisible()
    await expect(page.getByRole('button', {name: 'Send test email'})).toBeDisabled()
  } finally {
    await browserContext.close()
  }
})

test('admin password policy controls new passwords and both localized tours', async ({page}) => {
  const welcome = page.getByRole('region', {name: 'İlk kullanım turu'})
  await login(page, 'admin', adminPassword)
  await page.locator('#tab-administration').waitFor()
  if (!(await (await page.request.get('/workspace')).json()).tour_seen) {
    await welcome.getByRole('button', {name: 'Tekrar gösterme'}).click()
  }
  await page.locator('#tab-administration').click()
  await page.locator('.administration-nav [data-tour=admin-security]').click()
  const policy = page.locator('.password-policy')
  const dialog = page.getByRole('dialog')
  const apiPath = '/auth/password-policy'
  const before = await (await page.request.get(apiPath)).json()
  for (const en of [true, false]) {
    await page.locator('.language-select').selectOption(en ? 'en' : 'tr')
    await page.locator('#workspace-tour-start').click()
    const tour = page.locator('.intro-tour')
    const next = en ? 'Next step' : 'Sonraki adım'
    for (let i = 0; i < 3; i++) await tour.getByRole('button', {name: next}).click()
    await expect(tour.getByRole('heading', {name: en ? 'Password policy' : 'Parola politikası'})).toBeVisible()
    await expect.poll(async () => {
      const panel = await policy.boundingBox()
      const spot = await page.locator('.tour-spotlight').boundingBox()
      return panel && spot ? Math.abs(panel.y - spot.y) : Infinity
    }).toBeLessThan(14)
    await page.keyboard.press('Escape')
    await expect(policy.locator('.registration-icon svg')).toHaveCount(1)
    await expect(policy.locator('dt')).toHaveText(en ? 'Password policy' : 'Parola politikası')
    await expect(policy.locator('dd')).toHaveText(en ? 'Edit' : 'Düzenle')
    await policy.getByRole('button', {name: en ? 'Edit' : 'Düzenle', exact: true}).click()
    await dialog.getByRole('button', {name: en ? 'Dialog tour' : 'Pencere turu'}).click()
    for (const target of ['fieldset:first-of-type', '.registration-scopes', 'fieldset:last-of-type']) {
      if (target !== 'fieldset:first-of-type') await dialog.getByRole('button', {name: next}).click()
      await expect(dialog.locator('.policy-edit ' + target + '.tour-inline-highlight')).toBeVisible()
    }
    await page.keyboard.press('Escape')
    if (en) await page.keyboard.press('Escape')
  }
  const min = dialog.getByLabel('En az karakter')
  const max = dialog.getByLabel('En fazla karakter')
  const save = dialog.getByRole('button', {name: 'Kaydet', exact: true})
  await min.fill('80')
  await max.fill('64')
  await expect(save).toBeDisabled()
  await min.fill('10')
  for (const name of ['Büyük harf', 'Küçük harf', 'Rakam', 'Özel karakter']) await dialog.getByLabel(name).check()
  await dialog.getByLabel('Mevcut parola').fill(randomUUID())
  await save.click()
  await expect(dialog.getByRole('alert')).toBeVisible()
  expect(await (await page.request.get(apiPath)).json()).toEqual(before)
  try {
    await dialog.getByLabel('Mevcut parola').fill(adminPassword)
    await save.click()
    await expect(dialog).toBeHidden()
    await expect(policy).not.toContainText('10–64 karakter')
    await policy.getByRole('button', {name: 'Düzenle'}).click()
    await expect(min).toHaveValue('10')
    await expect(max).toHaveValue('64')
    await expect(dialog.locator('input[type=checkbox]:checked')).toHaveCount(4)
    await page.keyboard.press('Escape')
    await page.reload()
    await page.getByRole('button', {name: 'Parolayı değiştir', exact: true}).click()
    await expect(dialog.getByTestId('password-requirements')).toContainText('10–64 karakter')
    await dialog.getByLabel('Mevcut parola').fill(adminPassword)
    await dialog.getByLabel('Yeni parola', {exact: true}).fill('OnlyLetters')
    await dialog.getByLabel('Yeni parolayı doğrula').fill('OnlyLetters')
    await dialog.getByRole('button', {name: 'Parolayı kaydet'}).click()
    await expect(dialog.getByRole('alert')).toContainText('rakam')
  } finally {
    const restored = await page.request.put('/auth/users/password-policy', {
      headers: {'X-WireQuarry-Request': '1'}, data: {current_password: adminPassword, policy: before},
    })
    expect(restored.ok()).toBeTruthy()
  }
})

test('user column filters combine across pages and highlight both localized tours', async ({page}) => {
  await login(page, 'admin', adminPassword)
  await page.locator('#tab-administration').waitFor()
  if (!(await (await page.request.get('/workspace')).json()).tour_seen) {
    await page.getByRole('region', {name: 'İlk kullanım turu'}).getByRole('button', {name: 'Tekrar gösterme'}).click()
  }
  const admin = (await (await page.request.get('/auth/users?include_removed=true')).json()).find((u: {role: string}) => u.role === 'admin')
  const rows = Array.from({length: 22}, (_, i) => ({...admin, id: admin.id + i + 1, username: 'qa-' + i,
    role: 'user', first_name: i === 20 ? 'İpek' : 'Ali', last_name: 'Test', email: 'qa' + i + '@example.org',
    last_login_at: null, active_sessions: 0, capture_count: i, packet_count: 100 * i, removed_at: i === 21 ? '2025-01-01' : null}))
  await page.route('**/auth/users?include_removed=true', route => route.fulfill({json: [
    {...admin, last_login_at: '2026-02-02T23:59:59'}, ...rows]}))
  await page.locator('#tab-administration').click()
  const table = page.locator('.admin-users')
  const body = table.locator('tbody tr')
  const filters = table.locator('thead button[aria-haspopup=dialog]')
  const dialog = page.getByRole('dialog')
  const apply = () => dialog.locator('button[type=submit]').click()
  const clear = () => page.getByRole('button', {name: 'Tüm filtreleri temizle'}).click()
  await expect(filters).toHaveCount(9)
  await table.getByLabel('Sonraki sayfa').click()
  await expect(body).toHaveCount(2)
  for (const [i, term] of ['QA-', 'ipek test', '20@EXAMPLE'].entries()) {
    await filters.nth(i).click()
    await dialog.getByLabel('Filtre değeri').fill(term)
    await apply()
    await expect(body).toHaveCount(i ? 1 : 20)
  }
  for (const [i, option] of ['Kullanıcı', 'Etkin'].entries()) {
    await filters.nth(i + 3).click()
    await dialog.getByRole('checkbox', {name: option, exact: true}).check()
    await apply()
  }
  await filters.nth(5).click()
  await dialog.getByLabel('Hiç giriş yapmamış').check()
  await apply()
  for (const [i, count] of ['20', '2000', '0'].entries()) {
    await filters.nth(i + 6).click()
    await dialog.getByLabel('En az').fill(count)
    await dialog.getByLabel('En fazla').fill(count)
    await apply()
  }
  await expect(body).toHaveCount(1)
  await expect(body).toContainText('qa-20')
  await expect(table.locator('thead button[data-filter-active=true]')).toHaveCount(9)
  await filters.nth(7).click()
  await dialog.getByLabel('En az').fill('2001')
  await apply()
  await expect(dialog.locator('input:invalid').first()).toBeVisible()
  await dialog.getByLabel('En fazla').fill('')
  await apply()
  await expect(body).toHaveCount(0)
  await table.locator('thead th').nth(7).locator('.icon-btn').click()
  await expect(body).toHaveCount(1)
  await expect(table.locator('thead button[data-filter-active=true]')).toHaveCount(8)
  await clear()
  await filters.nth(4).click()
  await dialog.getByRole('checkbox', {name: 'Erişimi kaldırılmış'}).check()
  await apply()
  await expect(body).toHaveCount(1)
  await expect(body).toContainText('qa-21')
  await clear()
  await filters.nth(5).click()
  for (const input of await dialog.locator('input[type=date]').all()) await input.fill('2026-02-02')
  await apply()
  await expect(body).toHaveCount(1)
  await body.locator('.device-cell-button').click()
  await page.getByRole('button', {name: 'Kullanıcılara dön'}).click()
  await expect(body).toHaveCount(1)
  await clear()
  for (const width of [360, 1440]) {
    await page.setViewportSize({width, height: 900})
    await filters.nth(5).click()
    await expect(dialog.getByLabel('Hiç giriş yapmamış')).toBeVisible()
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(width)
    expect(await dialog.evaluate(el => el.scrollWidth <= el.clientWidth)).toBeTruthy()
    await page.keyboard.press('Escape')
  }
  for (const en of [true, false]) {
    await page.locator('.language-select').selectOption(en ? 'en' : 'tr')
    await page.locator('#workspace-tour-start').click()
    const next = en ? 'Next step' : 'Sonraki adım'
    for (const target of ['.administration-filters', '.admin-users thead']) {
      await page.locator('.intro-tour').getByRole('button', {name: next}).click()
      await expect.poll(async () => {
        const rect = await page.locator(target).boundingBox()
        const spot = await page.locator('.tour-spotlight').boundingBox()
        return rect && spot ? Math.abs(rect.y - spot.y) : Infinity
      }).toBeLessThan(14)
    }
    await page.keyboard.press('Escape')
    await filters.nth(6).click()
    await dialog.getByRole('button', {name: en ? 'Dialog tour' : 'Pencere turu'}).click()
    await expect(dialog.locator('.user-range-fields.tour-inline-highlight')).toBeVisible()
    await dialog.getByRole('button', {name: next}).click()
    await expect(dialog.locator('.dialog-actions.tour-inline-highlight')).toBeVisible()
    await page.keyboard.press('Escape')
    await page.keyboard.press('Escape')
  }
})
