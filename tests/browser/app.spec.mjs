import { test, expect } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';
import { readFile } from 'node:fs/promises';
import { encode, decode } from 'cborg';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { makeFixture } from '../../src/self-test.mjs';
import { concat, fromBase64, toBase64, sha256 } from '../../src/core.mjs';

test('unavailable WebAuthn is explained and cannot start a test', async ({ page }) => {
  await page.addInitScript(() => Object.defineProperty(window, 'PublicKeyCredential', { value: undefined, configurable: true }));
  await page.goto('/');
  await expect(page.locator('#result-heading')).toHaveText('WebAuthn is unavailable here.');
  await page.getByLabel('I understand').check();
  await expect(page.getByRole('button', { name: 'Create test passkey' })).toBeDisabled();
  await expect(page.locator('#status')).toHaveText('Inconclusive');
  await expect(page.getByRole('button', { name: 'Download JSON report' })).toBeHidden();
});

test('page is responsive and requires informed consent', async ({ page, browserName }) => {
  const errors = []; page.on('pageerror', e => errors.push(e.message)); await page.goto('/');
  await expect(page.getByRole('heading', { level: 1 })).toContainText('post-quantum');
  await expect(page.getByRole('button', { name: 'Create test passkey' })).toBeDisabled();
  await page.getByLabel('I understand').check(); await expect(page.getByRole('button', { name: 'Create test passkey' })).toBeEnabled();
  await page.setViewportSize({ width: 390, height: 844 });
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
  expect(errors).toEqual([]);
});

for (const [name, status] of [['NotAllowedError', 'Inconclusive'], ['AbortError', 'Inconclusive'], ['SecurityError', 'Inconclusive'], ['NotSupportedError', 'Unsupported']]) {
  test(`${name} produces ${status} without overclaiming`, async ({ page }) => {
    await page.addInitScript(name => { Object.getPrototypeOf(navigator.credentials).create = async () => { window.__mockCalled = true; throw new DOMException('Test failure', name); }; }, name);
    await page.goto('/'); await page.getByLabel('I understand').check(); await page.getByRole('button', { name: 'Create test passkey' }).click();
    await expect(page.locator('#status')).toHaveText(status); expect(await page.evaluate(() => window.__mockCalled)).toBe(true); await expect(page.getByRole('button', { name: 'Download JSON report' })).toBeVisible();
    const downloadPromise = page.waitForEvent('download'); await page.getByRole('button', { name: 'Download JSON report' }).click(); const download = await downloadPromise;
    const report = JSON.parse(await readFile(await download.path(), 'utf8')); expect(report.status).toBe(status.toLowerCase()); expect(report.checks).toBe(null);
    await page.getByRole('button', { name: 'Start a new test' }).click(); await expect(page.locator('#status')).toHaveText('Ready');
  });
}
test('cancel aborts the pending request and permits a clean retry', async ({ page }) => {
  await page.addInitScript(() => { Object.getPrototypeOf(navigator.credentials).create = ({ signal }) => new Promise((_, reject) => signal.addEventListener('abort', () => reject(new DOMException('Cancelled', 'AbortError')), { once: true })); });
  await page.goto('/'); await page.getByLabel('I understand').check(); await page.getByRole('button', { name: 'Create test passkey' }).click();
  await expect(page.locator('#status')).toHaveText('In progress'); await page.getByRole('button', { name: 'Cancel request' }).click();
  await expect(page.locator('#status')).toHaveText('Inconclusive'); await page.getByRole('button', { name: 'Start a new test' }).click();
  await expect(page.getByRole('button', { name: 'Create test passkey' })).toBeEnabled();
});

test('real Chromium WebAuthn ES256 registration and authentication complete end-to-end', async ({ page, context, browserName }) => {
  test.skip(browserName !== 'chromium', 'CDP virtual authenticator is Chromium-only.');
  const cdp = await context.newCDPSession(page); await cdp.send('WebAuthn.enable');
  const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', { options: { protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true } });
  try {
    await page.goto('/'); await page.getByLabel('Signature algorithm', { exact: true }).selectOption('-7'); await page.getByLabel('I understand').check();
    await page.getByRole('button', { name: 'Create test passkey' }).click(); await expect(page.locator('#status')).toHaveText('Registered');
    await expect(page.getByRole('button', { name: 'Download JSON report' })).toBeHidden();
    await page.getByRole('button', { name: 'Verify sign-in' }).click(); await expect(page.locator('#status')).toHaveText('Passed');
    await expect(page.locator('#result-heading')).toHaveText('Classical baseline verified.');
    const downloadPromise = page.waitForEvent('download'); await page.getByRole('button', { name: 'Download JSON report' }).click();
    const report = JSON.parse(await readFile(await (await downloadPromise).path(), 'utf8')); expect(report.checks.postQuantum).toBe(false); expect(report.checks.signatureVerified).toBe(true);
    expect(JSON.stringify(report)).not.toMatch(/rawId|attestationObject|clientDataJSON|authenticatorData|"signature"|"challenge"/);
  } finally { await cdp.send('WebAuthn.removeVirtualAuthenticator', { authenticatorId }); }
});

// These tests exercise the full UI and real verification with synthetic PQ credentials.
// They are deliberately not listed as proof of a real PQ browser/authenticator.
async function syntheticPQ(page, { tamper = false, fallback = false, authError = null } = {}) {
  const f = await makeFixture(fallback ? -7 : -49), keys = ml_dsa65.keygen();
  let authData;
  await page.exposeFunction('__pqTestCreate', async ({ challenge, rpId, origin, requested }) => {
    expect(requested).toEqual([{ type: 'public-key', alg: -49 }]);
    const att = decode(fromBase64(f.registration.attestationObject), { useMaps: true });
    const old = att.get('authData'), hash = await sha256(new TextEncoder().encode(rpId)); old.set(hash, 0);
    if (!fallback) { const idLength = (old[53] << 8) | old[54]; att.set('authData', concat(old.subarray(0, 55 + idLength), encode(new Map([[1, 7], [3, -49], [-1, keys.publicKey]])))); } else att.set('authData', old);
    authData = concat(hash, new Uint8Array([5]), new Uint8Array([0, 0, 0, 1]));
    return { rawId: f.registration.rawId, clientDataJSON: toBase64(new TextEncoder().encode(JSON.stringify({ type: 'webauthn.create', origin, challenge }))), attestationObject: toBase64(encode(att)) };
  });
  await page.exposeFunction('__pqTestGet', async ({ challenge, origin }) => {
    const client = new TextEncoder().encode(JSON.stringify({ type: 'webauthn.get', origin, challenge }));
    const sig = ml_dsa65.sign(concat(authData, await sha256(client)), keys.secretKey); if (tamper) sig[0] ^= 1;
    return { rawId: f.registration.rawId, clientDataJSON: toBase64(client), authenticatorData: toBase64(authData), signature: toBase64(sig) };
  });
  await page.addInitScript(({ authError }) => {
    const b64 = data => btoa(String.fromCharCode(...new Uint8Array(data))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
    const buffer = value => Uint8Array.from(atob(value.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0)).buffer;
    Object.getPrototypeOf(navigator.credentials).create = async ({ publicKey }) => {
      const r = await window.__pqTestCreate({ challenge: b64(publicKey.challenge), rpId: publicKey.rp.id, origin: location.origin, requested: publicKey.pubKeyCredParams });
      return { type: 'public-key', rawId: buffer(r.rawId), response: { clientDataJSON: buffer(r.clientDataJSON), attestationObject: buffer(r.attestationObject) } };
    };
    Object.getPrototypeOf(navigator.credentials).get = async ({ publicKey }) => {
      if (authError) throw new DOMException('Test authentication error', authError);
      const r = await window.__pqTestGet({ challenge: b64(publicKey.challenge), origin: location.origin });
      return { type: 'public-key', rawId: buffer(r.rawId), response: { clientDataJSON: buffer(r.clientDataJSON), authenticatorData: buffer(r.authenticatorData), signature: buffer(r.signature) } };
    };
  }, { authError });
}
test('synthetic ML-DSA browser flow verifies and exports sanitized evidence', async ({ page, browserName }) => {
  await syntheticPQ(page); const externalRequests = []; page.on('request', r => { if (!r.url().startsWith('http://localhost:4173')) externalRequests.push(r.url()); });
  await page.goto('/'); await page.getByLabel('Authenticator / password manager').selectOption('1Password'); await page.getByLabel('I understand').check();
  await page.getByRole('button', { name: 'Create test passkey' }).click(); await expect(page.locator('#status')).toHaveText('Registered');
  await page.getByRole('button', { name: 'Verify sign-in' }).click(); await expect(page.locator('#status')).toHaveText('Passed');
  await expect(page.locator('#result-heading')).toHaveText('Post-quantum sign-in verified.'); await expect(page.locator('#metrics')).toContainText('3309 bytes');
  const downloadPromise = page.waitForEvent('download'); await page.getByRole('button', { name: 'Download JSON report' }).click();
  const report = JSON.parse(await readFile(await (await downloadPromise).path(), 'utf8')); expect(report.checks.coseAlgorithm).toBe(-49); expect(report.environment.providerSource).toBe('user-selected-unverified');
  expect(externalRequests).toEqual([]); expect(await page.evaluate(() => Object.keys(localStorage))).toEqual([]);
  await page.getByRole('button', { name: 'Start a new test' }).click(); await expect(page.locator('#download')).toBeHidden();
});
test('synthetic tampered PQ signature fails in the UI', async ({ page }) => {
  await syntheticPQ(page, { tamper: true }); await page.goto('/'); await page.getByLabel('I understand').check(); await page.getByRole('button', { name: 'Create test passkey' }).click(); await expect(page.locator('#status')).toHaveText('Registered');
  await page.getByRole('button', { name: 'Verify sign-in' }).click(); await expect(page.locator('#status')).toHaveText('Failed');
});
test('synthetic classical fallback is rejected before sign-in', async ({ page }) => {
  await syntheticPQ(page, { fallback: true }); await page.goto('/'); await page.getByLabel('I understand').check(); await page.getByRole('button', { name: 'Create test passkey' }).click();
  await expect(page.locator('#status')).toHaveText('Failed'); await expect(page.locator('#result-message')).toContainText('different'); await expect(page.locator('#verify')).toBeHidden();
});
test('authentication cancellation remains inconclusive after valid registration', async ({ page }) => {
  await syntheticPQ(page, { authError: 'NotAllowedError' }); await page.goto('/'); await page.getByLabel('I understand').check(); await page.getByRole('button', { name: 'Create test passkey' }).click(); await expect(page.locator('#status')).toHaveText('Registered');
  await page.getByRole('button', { name: 'Verify sign-in' }).click(); await expect(page.locator('#status')).toHaveText('Inconclusive');
});

// The scanner crashes Playwright Firefox 159 on macOS and Linux. Keep all
// functional tests active and expose the missing scanner coverage as a skip.
test('automated accessibility covers idle, mobile and verified-result states', async ({ page, browserName }) => {
  test.skip(browserName === 'firefox', 'axe crashes Playwright Firefox 159 on macOS and Linux; no Firefox accessibility pass is claimed.');
  await syntheticPQ(page); await page.goto('/');
  expect((await new AxeBuilder({ page }).analyze()).violations).toEqual([]);
  await page.setViewportSize({ width: 390, height: 844 });
  expect((await new AxeBuilder({ page }).analyze()).violations).toEqual([]);
  await page.setViewportSize({ width: 1280, height: 720 });
  await page.getByLabel('I understand').check();
  await page.getByRole('button', { name: 'Create test passkey' }).click();
  await expect(page.locator('#status')).toHaveText('Registered');
  await page.getByRole('button', { name: 'Verify sign-in' }).click();
  await expect(page.locator('#status')).toHaveText('Passed');
  expect((await new AxeBuilder({ page }).analyze()).violations).toEqual([]);
});
