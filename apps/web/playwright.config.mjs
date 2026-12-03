import { defineConfig } from '@playwright/test';

export default defineConfig({
  testDir: './e2e',
  use: {
    baseURL: 'http://127.0.0.1:4175',
    launchOptions: process.env.CHROMIUM_EXECUTABLE ? { executablePath: process.env.CHROMIUM_EXECUTABLE } : {},
    viewport: { width: 1280, height: 800 },
  },
  webServer: {
    command: 'node node_modules/next/dist/bin/next start -H 127.0.0.1 -p 4175',
    url: 'http://127.0.0.1:4175',
    reuseExistingServer: !process.env.CI,
    cwd: new URL('.', import.meta.url).pathname,
    timeout: 60_000,
  },
});
