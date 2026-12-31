import { expect, test } from '@playwright/test';
import { boot } from './gate';

const dois = [
  '10.17487/rfc6749',
  '10.17487/rfc7636',
  '10.17487/rfc7515',
  '10.1145/2382196.2382238',
  '10.1145/2976749.2978385',
  '10.17487/rfc9207',
  '10.17487/rfc9700',
];

test('Further reading is initially visible outside main with pinned links in order', async ({ page }) => {
  await boot(page, 'dark');
  const section = page.locator('#further-reading');
  await expect(section).toBeVisible();
  await expect(section.getByRole('heading', { name: 'Further reading' })).toBeVisible();
  expect(await section.evaluate((node) => node.closest('main'))).toBeNull();
  await expect(section.locator('li')).toHaveCount(8);
  const links = section.locator('a[href^="https://doi.org/"]');
  await expect(links).toHaveCount(dois.length);
  expect(await links.evaluateAll((nodes) => nodes.map((node) => ({ text: node.textContent, href: (node as HTMLAnchorElement).href })))).toEqual(
    dois.map((doi) => ({ text: `doi:${doi}`, href: `https://doi.org/${doi}` })),
  );

  await expect(section.locator('a[href="https://openid.net/specs/openid-connect-core-1_0.html"]')).toHaveText('OpenID Foundation specification');
  await page.getByRole('tab', { name: 'Challenge', exact: true }).click();
  await expect(page.locator('#challenge')).toBeVisible();
  await expect(section).toBeVisible();
});
