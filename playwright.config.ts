import { defineConfig } from '@playwright/test';
export default defineConfig({testDir:'./tests/e2e',use:{baseURL:'http://127.0.0.1:3000',headless:true,launchOptions:process.env.CHROMIUM_PATH?{executablePath:process.env.CHROMIUM_PATH}:undefined},webServer:{command:'pnpm --filter @pqready/web start --hostname 127.0.0.1',url:'http://127.0.0.1:3000',reuseExistingServer:false,timeout:60000}});
