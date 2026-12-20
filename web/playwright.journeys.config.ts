import { defineConfig } from '@playwright/test'

export default defineConfig({
  testDir: './journeys',
  timeout: 180_000,
  expect: { timeout: 15_000 },
  workers: 1,
  use: {
    launchOptions: { executablePath: process.env.CHROMIUM_PATH },
    actionTimeout: 20_000,
    // These flows enter disposable credentials. Keep traces and recordings off.
    trace: 'off', video: 'off', screenshot: 'off',
  },
})
