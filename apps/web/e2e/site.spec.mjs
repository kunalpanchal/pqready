import {test,expect} from '@playwright/test';

test('report viewer filters sample and safely renders a local report',async({page})=>{
  await page.goto('/#viewer');
  await expect(page.getByRole('heading',{name:'Report viewer'})).toBeVisible();
  await expect(page.getByText('3 matching indicators · page 1 of 1')).toBeVisible();
  await page.getByLabel('Search findings').fill('X25519');
  await expect(page.getByText('1 matching indicators · page 1 of 1')).toBeVisible();
  const payload={filesScanned:1,errors:[],findings:[{algorithm:'<img src=x onerror=alert(1)>',file:'secret.ts',status:'migration-candidate'}]};
  await page.locator('input[type=file]').setInputFiles({name:'private.json',mimeType:'application/json',buffer:Buffer.from(JSON.stringify(payload))});
  await expect(page.getByRole('heading',{name:'private.json'})).toBeVisible();
  await expect(page.getByText('<img src=x onerror=alert(1)>',{exact:true})).toBeVisible();
  await expect(page.locator('img[src=x]')).toHaveCount(0);
  await page.getByRole('button',{name:'Load sample'}).click();
  await expect(page.getByText('3 matching indicators · page 1 of 1')).toBeVisible();
});

test('public TLS checker requires permission and handles unsupported runtime',async({page})=>{
  await page.route('**/api/tls',async route=>{
    expect(route.request().postDataJSON()).toEqual({hostname:'example.com'});
    await route.fulfill({status:503,contentType:'application/json',body:JSON.stringify({ok:false,error:'Public TLS unavailable.'})});
  });
  await page.goto('/');
  await page.getByLabel('Public hostname').fill('example.com');
  await expect(page.getByRole('button',{name:'Check TLS →'})).toBeDisabled();
  await page.getByRole('checkbox',{name:'I have permission to probe this endpoint.'}).check();
  await page.getByRole('button',{name:'Check TLS →'}).click();
  await expect(page.getByRole('alert').filter({hasText:'Public TLS unavailable.'})).toContainText('Public TLS unavailable.');
});

test('mobile viewport has no page overflow and docs are reachable',async({page})=>{
  await page.setViewportSize({width:375,height:812});
  await page.goto('/');
  expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBeLessThanOrEqual(375);
  await page.getByRole('link',{name:'Docs',exact:true}).click();
  await expect(page.getByRole('heading',{name:'Get started with pqready.'})).toBeVisible();
});

test('keyboard navigation reaches skip link and form has an accessible name',async({page})=>{
  await page.goto('/');
  await page.keyboard.press('Tab');
  await expect(page.getByRole('link',{name:'Skip to content'})).toBeFocused();
  await page.keyboard.press('Enter');
  await expect(page.locator('#main')).toBeVisible();
  await expect(page.getByLabel('Public hostname')).toBeVisible();
});

 test('workspace panels preserve report state and theme preference',async({page})=>{
  await page.goto('/');
  await expect(page.getByRole('heading',{name:'TLS inspector'})).toBeVisible();
  await page.getByRole('link',{name:'Report viewer',exact:true}).click();
  await page.getByLabel('Search findings').fill('X25519');
  await page.getByRole('link',{name:'Algorithm registry',exact:true}).click();
  await expect(page.getByRole('heading',{name:'Algorithm registry'})).toBeVisible();
  await page.getByRole('link',{name:'Report viewer',exact:true}).click();
  await expect(page.getByLabel('Search findings')).toHaveValue('X25519');
  await page.getByRole('button',{name:'Switch to light mode'}).click();
  await expect(page.locator('html')).toHaveAttribute('data-theme','light');
  await page.reload();
  await expect(page.locator('html')).toHaveAttribute('data-theme','light');
 });
