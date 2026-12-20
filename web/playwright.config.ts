import { defineConfig } from '@playwright/test'

export default defineConfig({
  testDir: './tests',
  timeout: 60000,
  use: {
    baseURL: 'http://127.0.0.1:4173',
    launchOptions: { executablePath: process.env.CHROMIUM_PATH },
  },
  webServer: [
    { command: 'npm run preview -- --host 127.0.0.1 --port 4173 --strictPort --bypass-lock', port: 4173, reuseExistingServer: !process.env.CI },
    { command: 'npm run preview -- --host 127.0.0.1 --port 4174 --strictPort --bypass-lock', port: 4174, reuseExistingServer: !process.env.CI },
  ],
})
