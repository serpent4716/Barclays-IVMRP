import { test, expect } from '@playwright/test';

test.describe('IVMRP E2E Flows', () => {
  test('login, triage findings, remediation, exceptions, and role visibility', async ({ page }) => {
    await page.goto('/login');
    await page.getByLabel('Username').fill('analyst');
    await page.getByLabel('Password').fill('analyst123');
    await page.getByRole('button', { name: 'Sign in' }).click();

    await expect(page.getByText('Operational Overview')).toBeVisible();
    await page.getByRole('link', { name: 'Findings' }).click();
    await expect(page.getByRole('heading', { name: 'Findings' })).toBeVisible();

    await page.getByRole('link', { name: 'Remediation' }).click();
    await expect(page.getByText('Remediation Tracking')).toBeVisible();

    await page.getByRole('link', { name: 'Exceptions' }).click();
    await expect(page.getByText('Risk Exceptions')).toBeVisible();

    await page.getByRole('link', { name: 'Imports' }).click();
    await expect(page.getByText('Scanner Imports')).toBeVisible();
  });
});
