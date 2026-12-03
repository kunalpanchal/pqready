import {test,expect} from '@playwright/test';
test('homepage and documentation navigate',async({page})=>{await page.goto('/');await expect(page.locator('h1:visible')).toBeVisible();await page.goto('/docs');await expect(page.locator('h1:visible')).toBeVisible();await page.goto('/privacy');await expect(page.locator('h1:visible')).toBeVisible();});
test('public checker rejects restricted input',async({request})=>{const response=await request.post('/api/tls',{data:{hostname:'127.0.0.1'}});expect(response.status()).toBe(400);expect((await response.json()).ok).toBe(false);});
