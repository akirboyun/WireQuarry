import {createHmac, randomBytes} from 'node:crypto'
import {expect, test, type Locator} from '@playwright/test'

const setupCode = process.env.WIREQUARRY_TEST_SETUP_CODE

function totp(key: string) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'
  const bits = Array.from(key, letter => alphabet.indexOf(letter).toString(2).padStart(5, '0')).join('')
  const bytes = Buffer.from(bits.match(/.{8}/g)!.map(byte => parseInt(byte, 2)))
  const counter = Buffer.alloc(8)
  counter.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30_000)))
  const hash = createHmac('sha1', bytes).update(counter).digest()
  return String((hash.readUInt32BE(hash.at(-1)! & 15) & 0x7fffffff) % 1_000_000).padStart(6, '0')
}

async function followGuide(guide: Locator, targets: Locator[], next: string, finish: string) {
  for (const [index, target] of targets.entries()) {
    await expect(target).toHaveClass(/tour-inline-highlight/)
    await guide.getByRole('button', {name: index === targets.length - 1 ? finish : next, exact: true}).click()
  }
  await expect(guide).not.toBeVisible()
}

test('the first administrator can finish both tours, claim the instance and enroll MFA', async ({page, browser, baseURL}) => {
  test.skip(!setupCode, 'Requires a fresh installation and a one-time setup code')
  const password = randomBytes(24).toString('base64url')
  await page.goto('/')
  await expect(page.getByRole('heading', {name: 'İlk kurulum'})).toBeVisible()
  const targets = ['language', 'code', 'profile', 'password', 'submit'].map(name => page.locator(`[data-tour="setup-${name}"]`))
  await page.getByRole('button', {name: 'Form turu'}).click()
  await followGuide(page.getByRole('region', {name: 'İlk kurulum turu'}), targets, 'Sonraki adım', 'Turu bitir')
  await page.getByRole('combobox', {name: 'Dil / Language'}).selectOption('en')
  await expect(page.getByRole('heading', {name: 'First-run setup'})).toBeVisible()
  await page.getByRole('button', {name: 'Form tour'}).click()
  await followGuide(page.getByRole('region', {name: 'First-run setup tour'}), targets, 'Next step', 'Finish tour')

  const code = page.getByLabel('Setup code', {exact: true})
  await code.fill('x'.repeat(43))
  await page.getByLabel('First name', {exact: true}).fill('Setup')
  await page.getByLabel('Last name', {exact: true}).fill('Operator')
  await page.getByLabel('Username', {exact: true}).fill('setup-operator')
  await page.getByLabel('Email', {exact: true}).fill('operator@example.test')
  await page.getByLabel('New password', {exact: true}).fill(password)
  await page.getByLabel('Confirm new password', {exact: true}).fill(password)
  const create = page.getByRole('button', {name: 'Create administrator account'})
  await create.click()
  await expect(page.getByRole('alert')).toHaveText('The setup code is invalid or expired.')
  await code.fill(setupCode!)
  await create.click()
  await expect(page.getByRole('heading', {name: 'Administrator account created'})).toBeVisible()

  const nextTargets = ['2fa', 'done'].map(name => page.locator(`[data-tour="setup-${name}"]`))
  await page.getByRole('button', {name: 'Form tour'}).click()
  await followGuide(page.getByRole('region', {name: 'Initial account security tour'}), nextTargets, 'Next step', 'Finish tour')
  await page.getByRole('combobox', {name: 'Language / Dil'}).selectOption('tr')
  await page.getByRole('button', {name: 'Form turu'}).click()
  await followGuide(page.getByRole('region', {name: 'İlk hesap güvenliği turu'}), nextTargets, 'Sonraki adım', 'Turu bitir')
  await page.getByRole('combobox', {name: 'Dil / Language'}).selectOption('en')
  await page.getByRole('button', {name: 'Set up two-step verification', exact: true}).click()
  await page.getByRole('button', {name: 'Turn on two-step verification', exact: true}).click()
  await page.getByLabel('Current password', {exact: true}).fill(password)
  await page.getByRole('button', {name: 'Create setup key'}).click()
  const key = await page.getByLabel('Setup key', {exact: true}).inputValue()
  await page.getByLabel('Verification code', {exact: true}).fill(totp(key))
  await page.getByRole('button', {name: 'Verify and turn on'}).click()
  await page.getByRole('button', {name: "I've saved the codes"}).click()
  await page.getByRole('button', {name: 'Open workspace'}).click()
  const account = await page.request.get('/auth/me')
  expect(await account.json()).toMatchObject({account: {username: 'setup-operator', role: 'admin', mfa_enabled: true}})
  await expect(page.getByRole('tab', {name: 'Admin panel'})).toBeVisible()

  const visitor = await browser.newPage({baseURL, extraHTTPHeaders: {'X-WireQuarry-Request': '1'}})
  try {
    await visitor.goto('/')
    await expect(visitor.getByRole('heading', {name: 'Oturum aç'})).toBeVisible()
    const replay = await visitor.request.post('/auth/setup', {data: {
      token: setupCode, username: 'second-admin', first_name: 'Setup', last_name: 'Check',
      email: 'check@example.test', password, locale: 'en',
    }})
    expect(replay.status()).toBe(409)
    await visitor.getByLabel('Kullanıcı adı', {exact: true}).fill('setup-operator')
    await visitor.getByLabel('Parola', {exact: true}).fill(password)
    await visitor.getByRole('button', {name: 'Oturum aç', exact: true}).click()
    await expect(visitor.getByLabel('Doğrulama veya kurtarma kodu')).toBeVisible()
  } finally {
    await visitor.close()
  }
})
