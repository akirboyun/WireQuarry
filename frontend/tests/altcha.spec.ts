import {randomUUID} from 'node:crypto'
import {expect, test, type Page} from '@playwright/test'

const adminPassword = process.env.WIREQUARRY_ADMIN_PASSWORD ?? 'fixture admin access phrase!'
const accountPassword = 'lilac mornings under silent hills!'

test.use({ignoreHTTPSErrors: true, actionTimeout: 12_000})

async function fillLogin(page: Page, username: string, password: string) {
  await page.getByLabel('Kullanıcı adı', {exact: true}).fill(username)
  await page.getByLabel('Parola', {exact: true}).fill(password)
}

async function solve(page: Page, action: 'login' | 'registration', label = 'Ben robot değilim') {
  const captcha = page.getByRole('group', {name: 'CAPTCHA', exact: true})
  await expect(captcha.getByRole('checkbox', {name: label, exact: true})).toBeVisible()
  await expect(captcha.locator('.altcha-logo')).toHaveCount(0)
  const [challenge] = await Promise.all([
    page.waitForResponse(response => response.url().includes(`/auth/captcha?action=${action}`), {timeout: 12_000}),
    captcha.getByRole('checkbox', {name: label, exact: true}).click(),
  ])
  expect(challenge.status()).toBe(200)
}

async function fillRegistration(page: Page, username: string) {
  await page.getByLabel('Kullanıcı adı', {exact: true}).fill(username)
  await page.getByLabel('Ad', {exact: true}).fill('Deniz')
  await page.getByLabel('Soyad', {exact: true}).fill('Kaya')
  await page.getByLabel('E-posta', {exact: true}).fill(`${username}@example.test`)
  const country = page.getByRole('combobox', {name: 'Ülke', exact: true})
  await country.selectOption({label: 'Türkiye'})
  await expect(country).toHaveValue('TR')
  await page.getByRole('combobox', {name: 'Pozisyon', exact: true}).selectOption({label: 'SOC analisti'})
}

async function fillPassword(page: Page) {
  await page.getByLabel('Yeni parola', {exact: true}).fill(accountPassword)
  await page.getByLabel('Yeni parolayı doğrula', {exact: true}).fill(accountPassword)
}

test('ALTCHA settings, direct registration and verified sign-up in a real browser', async ({page, browser, baseURL}, info) => {
  test.setTimeout(100_000)
  const inbox = process.env.WIREQUARRY_TEST_MAILPIT
  const externalRequests: string[] = []
  const browserErrors: string[] = []
  const challengeTimes: number[] = []
  const watch = (tab: Page) => {
    tab.on('request', request => {
      if (/altcha\.org|cloudflare\.com/.test(new URL(request.url()).hostname)) externalRequests.push(request.url())
    })
    tab.on('pageerror', error => browserErrors.push(error.message))
    tab.on('console', message => {
      if (message.type() === 'error' && /Content Security Policy|Refused to create a worker/.test(message.text())) {
        browserErrors.push(message.text())
      }
    })
  }
  watch(page)
  const guest = await browser.newContext({baseURL, ignoreHTTPSErrors: true})
  const other = await guest.newPage()
  watch(other)
  other.on('response', response => {
    if (response.url().includes('/auth/captcha?')) challengeTimes.push(response.request().timing().responseEnd)
  })
  const signIn = other.getByRole('button', {name: 'Oturum aç', exact: true})
  const signUp = other.getByRole('button', {name: 'Kayıt ol', exact: true})
  const widget = other.locator('altcha-widget')
  const registrationPanel = page.getByRole('region', {name: 'Kayıt ve giriş koruması'})
  const account = 'alta-' + randomUUID().slice(0, 8)
  const verified = 'altv-' + randomUUID().slice(0, 8)

  async function settings(scope: string, enabled: boolean, verifyEmail: boolean) {
    await registrationPanel.getByRole('button', {name: 'Ayarları düzenle'}).click()
    const dialog = page.getByRole('dialog', {name: 'Kayıt ve giriş ayarları'})
    await expect(dialog.getByRole('group', {name: 'CAPTCHA', exact: true})).toBeVisible()
    await dialog.getByLabel('Herkese açık kayda izin ver').setChecked(enabled)
    await dialog.getByLabel('Kayıtta e-posta doğrulamasını zorunlu tut').setChecked(verifyEmail)
    await dialog.getByRole('radio', {name: scope, exact: true}).check()
    await dialog.getByLabel('Mevcut parola').fill(adminPassword)
    await dialog.getByRole('button', {name: 'Kaydet', exact: true}).click()
    await expect(dialog).toHaveCount(0)
    await expect(registrationPanel.getByText('Kayıt ayarları kaydedildi.')).toBeVisible()
    await other.goto('/')
  }

  try {
    const tour = page.getByRole('region', {name: 'İlk kullanım turu'})
    await page.addLocatorHandler(tour, () => tour.getByRole('button', {name: 'Tekrar gösterme'}).click())
    const publicSettings = page.waitForResponse(response => response.url().endsWith('/auth/registration'))
    await page.goto('/')
    await fillLogin(page, 'admin', adminPassword)
    const initial = await (await publicSettings).json()
    if (['login', 'both'].includes(initial.captcha_mode)) await solve(page, 'login')
    await page.getByRole('button', {name: 'Oturum aç', exact: true}).click()
    await page.getByRole('tab', {name: 'Yönetim paneli'}).click()
    await page.getByRole('button', {name: 'Güvenlik', exact: true}).click()

    await settings('Kapalı', true, false)
    await expect(signIn).toBeEnabled()
    await expect(widget).toHaveCount(0)
    await signUp.click()
    await expect(other.getByRole('button', {name: 'Hesap oluştur'})).toBeEnabled()
    await expect(widget).toHaveCount(0)

    await settings('Yalnızca giriş', true, false)
    await fillLogin(other, 'admin', 'wrong password')
    await expect(signIn).toBeDisabled()
    await solve(other, 'login')
    await expect(signIn).toBeEnabled()
    const wrong = other.waitForResponse(response => response.url().endsWith('/auth/login'))
    await signIn.click()
    expect((await wrong).status()).toBe(401)
    await expect(signIn).toBeDisabled()
    await signUp.click()
    await expect(other.getByRole('button', {name: 'Hesap oluştur'})).toBeEnabled()
    await expect(widget).toHaveCount(0)

    await settings('Yalnızca hesap kaydı', true, false)
    await expect(signIn).toBeEnabled()
    await expect(widget).toHaveCount(0)
    await signUp.click()
    await fillRegistration(other, account)
    await fillPassword(other)
    const create = other.getByRole('button', {name: 'Hesap oluştur'})
    await expect(create).toBeDisabled()
    await solve(other, 'registration')
    await create.click()
    await expect(other.getByText('Hesabın oluşturuldu. Şimdi giriş yapabilirsin.')).toBeVisible()
    await other.getByRole('button', {name: 'Girişe dön'}).click()
    await fillLogin(other, account, accountPassword)
    await signIn.click()
    await expect(other.getByRole('tab', {name: 'Yönetim paneli'})).toHaveCount(0)
    await expect(other.getByRole('button', {name: 'Sayfa turu', exact: true})).toBeVisible()

    await guest.clearCookies()
    await other.setViewportSize({width: 390, height: 844})
    await settings('Giriş ve kayıt', true, Boolean(inbox))
    await expect(signIn).toBeDisabled()
    await other.getByRole('combobox', {name: 'Dil / Language'}).selectOption('en')
    await expect(other.getByRole('checkbox', {name: 'I’m not a robot', exact: true})).toBeVisible()
    await other.getByRole('combobox', {name: 'Language / Dil'}).selectOption('tr')
    await signUp.click()
    await fillRegistration(other, verified)
    if (!inbox) await fillPassword(other)
    const submit = other.getByRole('button', {name: inbox ? 'Doğrulama bağlantısı gönder' : 'Hesap oluştur'})
    await expect(submit).toBeDisabled()
    await solve(other, 'registration')
    await submit.click()
    if (inbox) {
      await expect(other.getByText(/Kayıt isteği alındı/)).toBeVisible()
      const findMessage = async () => {
        const result = await (await other.request.get(`${inbox}/api/v1/messages`)).json()
        const message = result.messages.find((item: {ID: string; To: {Address: string}[]}) =>
          item.To.some(recipient => recipient.Address === `${verified}@example.test`))
        return message?.ID as string | undefined
      }
      await expect.poll(findMessage).toBeTruthy()
      const mail = await (await other.request.get(`${inbox}/api/v1/message/${await findMessage()}`)).json()
      const link = String(mail.Text).match(/https:\/\/\S+#kayit-onayla=[\w-]+/)?.[0]
      expect(link).toBeTruthy()
      await other.goto(link!)
      await fillPassword(other)
      await other.getByRole('button', {name: 'Parolayı kaydet'}).click()
      await expect(other.getByText('Yeni parolanızla giriş yapabilirsiniz.')).toBeVisible()
      await other.getByRole('button', {name: 'Girişe dön'}).click()
    } else {
      await expect(other.getByText('Hesabın oluşturuldu. Şimdi giriş yapabilirsin.')).toBeVisible()
      await other.getByRole('button', {name: 'Girişe dön'}).click()
    }
    await fillLogin(other, verified, accountPassword)
    await expect(signIn).toBeDisabled()
    await solve(other, 'login')
    await signIn.click()
    await expect(other.getByRole('button', {name: 'Sayfa turu', exact: true})).toBeVisible()
    await expect(other.getByRole('tab', {name: 'Yönetim paneli'})).toHaveCount(0)

    await guest.clearCookies()
    await settings('Kapalı', false, true)
    await expect(signIn).toBeEnabled()
    await expect(signUp).toHaveCount(0)
    await expect(widget).toHaveCount(0)
    expect(externalRequests).toEqual([])
    expect(browserErrors).toEqual([])
  } finally {
    await info.attach('ALTCHA challenge timing', {body: JSON.stringify(challengeTimes), contentType: 'application/json'})
    await guest.close()
  }
})
