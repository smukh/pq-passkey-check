import test from 'node:test';
import assert from 'node:assert/strict';
import { encode, decode } from 'cborg';
import { ALGORITHMS, CheckError, algorithm, toBase64, fromBase64, concat, inspectCose, inspectConfig, verifyRegistration, verifyAssertion, classifyError, makeReport, derToRaw } from '../src/core.mjs';
import { makeFixture, selfTest } from '../src/self-test.mjs';

const fixtures = new Map();
for (const { id } of ALGORITHMS) fixtures.set(id, await makeFixture(id));
const clone = x => structuredClone(x);
const mutateClient = (response, patch) => ({ ...response, clientDataJSON: toBase64(new TextEncoder().encode(JSON.stringify({ ...JSON.parse(new TextDecoder().decode(fromBase64(response.clientDataJSON))), ...patch }))) });
function mutateRegistration(fixture, callback) {
  const copy = clone(fixture); const att = decode(fromBase64(copy.registration.attestationObject), { useMaps: true });
  callback(att); copy.registration.attestationObject = toBase64(encode(att)); return copy;
}
function mutateAuth(fixture, callback) { return mutateRegistration(fixture, att => { const data = att.get('authData'); callback(data); att.set('authData', data); }); }
async function registered(f) { return verifyRegistration(f.registration, f.expected); }
async function rejectsRegistration(f, code) { await assert.rejects(registered(f), error => error instanceof CheckError && error.code === code); }

for (const { id, name, publicKeyBytes } of ALGORITHMS) {
  const f = fixtures.get(id);
  test(`${name}: registration and fresh assertion verify`, async () => {
    const reg = await registered(f); const result = await verifyAssertion(f.assertion, reg, f.assertionExpected);
    assert.equal(result.algorithm, name); assert.equal(result.signatureVerified, true); assert.equal(result.publicKeyBytes, publicKeyBytes); assert.equal(result.postQuantum, id !== -7);
  });
  test(`${name}: tampered signature is rejected`, async () => {
    const sig = fromBase64(f.assertion.signature); sig[sig.length - 1] ^= 1;
    await assert.rejects(verifyAssertion({ ...f.assertion, signature: toBase64(sig) }, await registered(f), f.assertionExpected), { code: 'signature' });
  });
  test(`${name}: another public key cannot verify assertion`, async () => {
    const other = await makeFixture(id); const wrong = await registered(other); wrong.rawId = f.assertion.rawId;
    await assert.rejects(verifyAssertion(f.assertion, wrong, f.assertionExpected), { code: 'signature' });
  });
}
test('all synthetic self-tests exercise verification and reject tampering', async () => { const result = await selfTest(); assert.equal(result.deviceCompatibility, 'not-tested'); assert.equal(result.results.length, 4); assert(result.results.every(r => r.tamperRejected && r.signatureVerified)); });
test('unknown algorithms remain outside verifier scope', () => assert.throws(() => algorithm(-999), { code: 'algorithm' }));
test('base64url round trip and noncanonical encodings', () => {
  const sample = crypto.getRandomValues(new Uint8Array(2048)); assert.deepEqual(fromBase64(toBase64(sample)), sample);
  for (const value of ['', 'AA==', 'AA+', 'A', 'AB', '💥', 'A'.repeat(140001), null]) assert.throws(() => fromBase64(value), { code: 'encoding' });
});
test('registration refuses wrong origin', async () => { const f = clone(fixtures.get(-49)); f.registration = mutateClient(f.registration, { origin: 'https://attacker.test' }); await rejectsRegistration(f, 'origin'); });
test('registration refuses wrong challenge', async () => { const f = clone(fixtures.get(-49)); f.registration = mutateClient(f.registration, { challenge: toBase64(new Uint8Array(32)) }); await rejectsRegistration(f, 'challenge'); });
test('registration refuses cross-origin and embedded contexts', async () => {
  for (const patch of [{ crossOrigin: true }, { crossOrigin: 'false' }, { topOrigin: 'https://parent.test' }]) {
    const f = clone(fixtures.get(-49)); f.registration = mutateClient(f.registration, patch); await rejectsRegistration(f, 'origin');
  }
});
test('registration refuses wrong ceremony type', async () => { const f = clone(fixtures.get(-49)); f.registration = mutateClient(f.registration, { type: 'webauthn.get' }); await rejectsRegistration(f, 'type'); });
test('expected context rejects insecure or malformed origins and short challenges', async () => {
  for (const patch of [{ origin: 'http://example.test' }, { origin: 'https://example.test/' }, { origin: 'not-a-url' }, { rpId: 'attacker.test' }, { challenge: 'AA' }]) {
    const f = clone(fixtures.get(-49)); Object.assign(f.expected, patch); await assert.rejects(registered(f));
  }
});
test('malformed client JSON is rejected', async () => { const f = clone(fixtures.get(-49)); f.registration.clientDataJSON = toBase64(new TextEncoder().encode('{')); await rejectsRegistration(f, 'client-data'); });
test('missing user presence is rejected', async () => rejectsRegistration(mutateAuth(fixtures.get(-49), d => { d[32] &= ~1; }), 'presence'));
test('missing user verification is rejected', async () => rejectsRegistration(mutateAuth(fixtures.get(-49), d => { d[32] &= ~4; }), 'verification'));
test('backup state without eligibility is rejected', async () => rejectsRegistration(mutateAuth(fixtures.get(-49), d => { d[32] |= 16; }), 'flags'));
test('wrong RP ID hash is rejected', async () => rejectsRegistration(mutateAuth(fixtures.get(-49), d => { d[0] ^= 1; }), 'rp-id'));
test('registration requires attested credential data', async () => rejectsRegistration(mutateAuth(fixtures.get(-49), d => { d[32] &= ~64; }), 'auth-data'));
test('credential ID mismatch is rejected', async () => { const f = clone(fixtures.get(-49)); f.registration.rawId = toBase64(new Uint8Array(32)); await rejectsRegistration(f, 'credential'); });
test('truncated and oversized credential IDs are rejected', async () => {
  for (const length of [0, 1024, 65535]) await rejectsRegistration(mutateAuth(fixtures.get(-49), d => { d[53] = length >> 8; d[54] = length & 255; }), 'credential');
});
test('classical fallback cannot satisfy a PQ-only request', async () => { const f = clone(fixtures.get(-7)); f.expected.algorithm = -49; await rejectsRegistration(f, 'algorithm'); });
test('unvalidated attestation formats and nonempty statements are rejected', async () => {
  await rejectsRegistration(mutateRegistration(fixtures.get(-49), a => a.set('fmt', 'packed')), 'attestation');
  await rejectsRegistration(mutateRegistration(fixtures.get(-49), a => a.set('attStmt', new Map([['sig', new Uint8Array([1])]]))), 'attestation');
});
test('trailing authenticator bytes are rejected', async () => rejectsRegistration(mutateRegistration(fixtures.get(-49), a => a.set('authData', concat(a.get('authData'), new Uint8Array([0])))), 'auth-data'));
test('valid extension map is consumed, trailing extension data is rejected', async () => {
  const f = mutateRegistration(fixtures.get(-49), a => { const d = a.get('authData'); d[32] |= 128; a.set('authData', concat(d, encode(new Map([['credProps', true]])))); });
  await registered(f);
  await rejectsRegistration(mutateRegistration(f, a => a.set('authData', concat(a.get('authData'), new Uint8Array([0])))), 'cbor');
});
test('duplicate CBOR map keys are rejected', () => assert.throws(() => inspectCose(new Uint8Array([0xa2, 1, 7, 1, 7])), { code: 'cbor' }));
test('private ML-DSA keys and invalid AKP lengths are rejected', () => {
  for (const cose of [new Map([[1, 7], [3, -49], [-1, new Uint8Array(1952)], [-2, new Uint8Array(32)]]), new Map([[1, 7], [3, -49], [-1, new Uint8Array(1312)]]), new Map([[1, 2], [3, -49], [-1, new Uint8Array(1952)]])]) assert.throws(() => inspectCose(encode(cose)), { code: 'key' });
});
test('invalid classical curve and coordinates are rejected', () => {
  for (const cose of [new Map([[1, 2], [3, -7], [-1, 2], [-2, new Uint8Array(32)], [-3, new Uint8Array(32)]]), new Map([[1, 2], [3, -7], [-1, 1], [-2, new Uint8Array(31)], [-3, new Uint8Array(32)]])]) assert.throws(() => inspectCose(encode(cose)), { code: 'key' });
});
test('malformed DER encodings are rejected', () => {
  for (const input of [[0x30, 0], [0x30, 6, 2, 1, 128, 2, 1, 1], [0x30, 7, 2, 2, 0, 1, 2, 1, 1], [0x30, 6, 3, 1, 1, 2, 1, 1]]) assert.throws(() => derToRaw(new Uint8Array(input)), { code: 'signature' });
});
test('assertion refuses wrong origin, challenge, and type before accepting signature', async () => {
  const f = fixtures.get(-49), reg = await registered(f);
  for (const [patch, code] of [[{ origin: 'https://attacker.test' }, 'origin'], [{ challenge: toBase64(new Uint8Array(32)) }, 'challenge'], [{ type: 'webauthn.create' }, 'type']]) await assert.rejects(verifyAssertion(mutateClient(f.assertion, patch), reg, f.assertionExpected), { code });
});
test('assertion rejects wrong credential, RP ID, missing UV, and appended bytes', async () => {
  const f = fixtures.get(-49), reg = await registered(f);
  await assert.rejects(verifyAssertion({ ...f.assertion, rawId: toBase64(new Uint8Array(32)) }, reg, f.assertionExpected), { code: 'credential' });
  for (const [mutate, code] of [[d => { d[0] ^= 1; }, 'rp-id'], [d => { d[32] &= ~4; }, 'verification'], [d => { d[32] |= 64; }, 'auth-data'], [d => { d[32] |= 8; }, 'flags']]) {
    const data = fromBase64(f.assertion.authenticatorData); mutate(data);
    await assert.rejects(verifyAssertion({ ...f.assertion, authenticatorData: toBase64(data) }, reg, f.assertionExpected), { code });
  }
  await assert.rejects(verifyAssertion({ ...f.assertion, authenticatorData: toBase64(concat(fromBase64(f.assertion.authenticatorData), new Uint8Array([0]))) }, reg, f.assertionExpected), { code: 'auth-data' });
});
test('nonzero counters must increase; zero-counter authenticators remain supported', async () => {
  const f = fixtures.get(-49), reg = await registered(f); reg.counter = 1;
  await assert.rejects(verifyAssertion(f.assertion, reg, f.assertionExpected), { code: 'counter' });
  const zero = await makeFixture(-49, { counter: 0 }); await verifyAssertion(zero.assertion, await registered(zero), zero.assertionExpected);
});
test('short PQ signature is rejected', async () => { const f = fixtures.get(-49); await assert.rejects(verifyAssertion({ ...f.assertion, signature: 'AA' }, await registered(f), f.assertionExpected), { code: 'signature' }); });
test('configuration evidence never implies proven compatibility', () => {
  const result = inspectConfig({ publicKey: { pubKeyCredParams: [{ type: 'public-key', alg: -49 }, { type: 'public-key', alg: -7 }, { type: 'public-key', alg: -999 }] } });
  assert.equal(result.offersPostQuantum, true); assert.equal(result.compatibility, 'unproven'); assert.equal(result.offered[2].family, 'unknown');
});
test('malformed configuration is rejected', () => {
  for (const input of [null, [], {}, { pubKeyCredParams: [] }, { pubKeyCredParams: [{ type: 'public-key', alg: '-49' }] }, { pubKeyCredParams: [{ type: 'password', alg: -49 }] }]) assert.throws(() => inspectConfig(input), { code: 'config' });
});
test('prompt cancellation and timeout are inconclusive; unsupported is registration-specific', () => {
  for (const name of ['NotAllowedError', 'AbortError', 'SecurityError', 'UnknownError']) assert.equal(classifyError({ name }).status, 'inconclusive');
  assert.equal(classifyError({ name: 'NotSupportedError' }).status, 'unsupported'); assert.equal(classifyError({ name: 'NotSupportedError' }, 'authentication').status, 'inconclusive');
  assert.equal(classifyError(new CheckError('signature', 'Signature verification failed.')).status, 'failed');
});
test('export strips identifiers, raw bytes, secret fields, URLs and unknown provider text', async () => {
  const f = fixtures.get(-49); const checks = await verifyAssertion(f.assertion, await registered(f), f.assertionExpected);
  const result = makeReport({ requested: -49, provider: '<script>secret</script>', environment: { userAgent: 'Test', credentialId: 'secret' }, result: { status: 'passed', checks: { ...checks, publicKey: 'secret', rawId: 'secret', signature: 'secret' }, rawId: 'secret' } });
  assert.equal(result.environment.provider, 'Unspecified'); assert.equal(result.status, 'passed');
  const json = JSON.stringify(result); for (const term of ['secret', f.registration.rawId, f.assertion.signature, f.expected.challenge]) assert(!json.includes(term));
  assert.equal(result.checks.publicKeyBytes, 1952); assert(result.limitations[0].includes('not signed'));
});
test('report cannot mark a fallback or unverified assertion as passed', () => {
  assert.throws(() => makeReport({ requested: -49, result: { status: 'passed' } }), { code: 'report' });
  assert.throws(() => makeReport({ requested: -49, result: { status: 'passed', checks: { signatureVerified: true, userVerified: true, coseAlgorithm: -7, algorithm: 'ES256', postQuantum: false } } }), { code: 'report' });
});
