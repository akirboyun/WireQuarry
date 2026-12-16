import {expect, test, type Page} from '@playwright/test'
import {randomBytes, randomUUID} from 'node:crypto'

const permanent = randomBytes(24).toString('hex') + 'Aa1!'
const replacement = randomBytes(24).toString('hex') + 'Aa1!'
const adminPassword = process.env.WIREQUARRY_ADMIN_PASSWORD!

async function login(page: Page, username: string, password: string) {
  const welcome = page.getByRole('region', {name: 'İlk kullanım turu'})
  await page.addLocatorHandler(welcome, () => welcome.getByRole('button', {name: 'Tekrar gösterme'}).click())
  await page.goto('/')
  await page.getByRole('textbox', {name: "Kullanıcı adı"}).fill(username)
  await page.getByLabel('Parola', {exact: true}).fill(password)
  await page.getByRole('button', {name: "Oturum aç"}).click()
}

async function setPassword(page: Page, invitation: string, password: string) {
  await page.goto(invitation)
  await expect(page.getByRole('heading', {name: "Parolanızı belirleyin"})).toBeVisible()
  await expect(page).not.toHaveURL(/hesap-parolasi=/)
  await page.getByLabel("Yeni parola", {exact: true}).fill(password)
  await page.getByLabel("Yeni parolayı doğrula").fill(password)
  await page.getByRole('button', {name: "Parolayı kaydet"}).click()
  await expect(page.getByRole('heading', {name: "Parola kaydedildi"})).toBeVisible()
  await page.getByRole('button', {name: "Girişe dön"}).click()
}

function capture(filename: string) {
  const frame = Buffer.from('02000000000202000000000108004500001c0001000040110000c0a80001c0a800025001600100080000', 'hex')
  const buffer = Buffer.alloc(40 + frame.length)
  buffer.writeUInt32LE(0xa1b2c3d4)
  buffer.writeUInt16LE(2, 4)
  buffer.writeUInt16LE(4, 6)
  buffer.writeUInt32LE(65535, 16)
  buffer.writeUInt32LE(1, 20)
  buffer.writeUInt32LE(1_796_362_200, 24)
  buffer.writeUInt32LE(frame.length, 32)
  buffer.writeUInt32LE(frame.length, 36)
  frame.copy(buffer, 40)
  return {name: filename, mimeType: 'application/octet-stream', buffer}
}

test('the admin manages users and each browser account only sees its own uploads', async ({page, browser, baseURL}) => {
  test.setTimeout(120_000)
  const first = `analyst-${randomUUID().slice(0, 8)}`
  const second = `analyst-${randomUUID().slice(0, 8)}`
  const firstFile = `${first}.pcap`
  const secondFile = `${second}.pcap`
  const userOne = await browser.newContext({baseURL})
  const userTwo = await browser.newContext({baseURL})
  try {
    await page.setExtraHTTPHeaders({Authorization: `Basic ${Buffer.from('wirequarry:cached').toString('base64')}`})
    await login(page, 'admin', adminPassword)
    const adminTab = page.getByRole('tab', {name: "Yönetim paneli", exact: true})
    await adminTab.click()
    await expect(page.getByRole('heading', {name: "Yönetim paneli"})).toBeVisible()
    await page.reload()
    await expect(adminTab).toHaveAttribute('aria-selected', 'true')
    const invitations = new Map<string, string>()
    for (const username of [first, second]) {
      await page.getByRole('button', {name: "Kullanıcı ekle", exact: true}).click()
      const create = page.getByRole('dialog', {name: "Kullanıcı ekle"})
      await create.getByRole('textbox', {name: "Kullanıcı adı"}).fill(username)
      await create.getByRole('button', {name: "Kullanıcı ekle"}).click()
      const share = page.getByRole('dialog', {name: "Tek kullanımlık hesap bağlantısı"})
      invitations.set(username, await share.getByRole('textbox', {name: 'Hesap bağlantısı', exact: true}).inputValue())
      await share.getByRole('button', {name: 'Kapat'}).click()
      await expect(page.getByRole('row', {name: new RegExp(username)})).toContainText("Parola kurulumu bekleniyor")
    }

    const alice = await userOne.newPage()
    const bob = await userTwo.newPage()
    for (const [user, username, filename] of [[alice, first, firstFile], [bob, second, secondFile]] as const) {
      await setPassword(user, invitations.get(username)!, permanent)
      await login(user, username, permanent)
      await expect(user.getByRole('tab', {name: 'Yakalamalar', exact: true})).toBeVisible()
      await page.getByRole('button', {name: `${username} hesap ayrıntısı`, exact: true}).click()
      await expect(page.getByRole('button', {name: "Oturumları sonlandır", exact: true})).toBeEnabled()
      await page.getByRole('button', {name: "Kullanıcılara dön", exact: true}).click()
      await user.getByRole('button', {name: "PCAP içe aktar", exact: true}).first().click()
      const upload = user.getByRole('dialog', {name: "Yakalama içe aktar"})
      await upload.getByLabel("Yakalama dosyası").setInputFiles(capture(filename))
      await upload.getByRole('button', {name: "İçe aktar", exact: true}).click()
      await expect(user.getByRole('option', {name: filename, exact: true})).toHaveCount(1)
      await expect(user.getByText("1 görünür paket")).toBeVisible({timeout: 30_000})
      await user.getByRole('tab', {name: 'Yakalamalar'}).click()
      await expect(user.getByRole('cell', {name: filename, exact: true})).toBeVisible()
      await expect(user.getByRole('tab', {name: "Yönetim paneli"})).toHaveCount(0)
    }
    await expect(alice.getByRole('cell', {name: secondFile})).toHaveCount(0)
    await expect(bob.getByRole('cell', {name: firstFile})).toHaveCount(0)
    const firstCapture = (await (await alice.request.get('/captures')).json()).find((item: {filename: string}) => item.filename === firstFile)
    expect((await bob.request.get(`/sessions/${firstCapture.id}/packets`)).status()).toBe(404)

    await page.getByRole('tab', {name: 'Yakalamalar'}).click()
    await expect(page.getByRole('row', {name: new RegExp(firstFile)})).toContainText(first)
    await expect(page.getByRole('row', {name: new RegExp(secondFile)})).toContainText(second)
    await adminTab.click()
    await page.getByRole('button', {name: `${first} hesap ayrıntısı`, exact: true}).click()
    await expect(page.getByRole('heading', {name: first})).toBeVisible()
    await expect(page.getByText("Son başarılı giriş")).toBeVisible()
    await expect(page.getByRole('row', {name: new RegExp(firstFile)})).toContainText('1')
    await page.getByRole('button', {name: "Paket listesini aç"}).click()
    await expect(page.getByRole('heading', {name: "Paket listesi"})).toBeVisible()
    await adminTab.click()
    await page.getByRole('button', {name: `${first} hesap ayrıntısı`, exact: true}).click()
    await page.getByRole('button', {name: "Parolayı sıfırla"}).click()
    const reset = page.getByRole('dialog', {name: "Parolayı sıfırla"})
    await reset.getByLabel("Yönetici parolanız").fill(adminPassword)
    await reset.getByRole('button', {name: "Bağlantı oluştur"}).click()
    const share = page.getByRole('dialog', {name: "Tek kullanımlık hesap bağlantısı"})
    const resetUrl = await share.getByRole('textbox', {name: 'Hesap bağlantısı', exact: true}).inputValue()
    await share.getByRole('button', {name: 'Kapat'}).click()
    const openSession = await userOne.newPage()
    await setPassword(alice, resetUrl, replacement)
    expect((await openSession.request.get('/workspace')).status()).toBe(401)
    await login(alice, first, replacement)
    await expect(alice.getByRole('tab', {name: 'Yakalamalar'})).toBeVisible()
    await page.getByRole('button', {name: "Erişimi kaldır", exact: true}).click()
    await page.getByRole('dialog', {name: "Erişimi kaldır"}).getByRole('button', {name: "Erişimi kaldır", exact: true}).click()
    await expect(page.getByText("Erişimi kaldırılmış", {exact: true})).toBeVisible()
    expect((await alice.request.get('/workspace')).status()).toBe(401)
    await alice.reload()
    await expect(alice.getByRole('heading', {name: "Oturum aç"})).toBeVisible()
    await page.getByRole('tab', {name: 'Yakalamalar'}).click()
    await expect(page.getByRole('row', {name: new RegExp(firstFile)})).toContainText(first)

    await bob.getByRole('button', {name: "Oturumu kapat"}).click()
    await expect(bob.getByRole('heading', {name: "Oturum aç"})).toBeVisible()
  } finally {
    await userOne.close()
    await userTwo.close()
  }
})
