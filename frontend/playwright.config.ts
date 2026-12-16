import {randomBytes} from 'node:crypto'
import {mkdtempSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {defineConfig, devices} from '@playwright/test'

const testURL = process.env.WIREQUARRY_TEST_URL ?? process.env.PACKETLENS_TEST_URL
const baseURL = testURL ?? 'http://127.0.0.1:8768'
const external = Boolean(testURL)
// Playwright workers inherit the temporary server's password from this process.
if (!external) process.env.WIREQUARRY_ADMIN_PASSWORD ||= randomBytes(24).toString('hex') + 'Aa1!'
if (external && !process.env.WIREQUARRY_ADMIN_PASSWORD && !process.env.WIREQUARRY_TEST_SETUP_CODE) {
  throw new Error('Set WIREQUARRY_ADMIN_PASSWORD for the external test instance.')
}
const data = external ? undefined : mkdtempSync(join(tmpdir(), 'wirequarry-test-'))

export default defineConfig({
  testDir: './tests',
  timeout: 45_000,
  expect: {timeout: 12_000},
  workers: 1,
  use: {...devices['Desktop Chrome'], baseURL, extraHTTPHeaders: {'X-WireQuarry-Request': '1'},
    ...(process.env.WIREQUARRY_HEADED === '1' ? {headless: false, channel: 'chrome'} : {})},
  webServer: external ? undefined : {
    command: "${PACKETLENS_PYTHON:-../.venv/bin/python} -m uvicorn --app-dir ../backend wirequarry.main:app --host 127.0.0.1 --port 8768",
    url: baseURL + '/health',
    env: {WIREQUARRY_DATA_DIR: data!, WIREQUARRY_HOSTLIST_AUTO: '0', WIREQUARRY_PREPARE_SAMPLE: '1', WIREQUARRY_ADMIN_PASSWORD: process.env.WIREQUARRY_ADMIN_PASSWORD!},
    reuseExistingServer: false,
  },
})
