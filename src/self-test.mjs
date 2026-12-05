import { encode } from 'cborg';
import { ml_dsa44, ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { ALGORITHMS, concat, sha256, toBase64, verifyRegistration, verifyAssertion } from './core.mjs';

const encoder = new TextEncoder();
export function rawToDer(raw) {
  const ints = [raw.subarray(0, 32), raw.subarray(32)].map(value => {
    let at = 0; while (at < value.length - 1 && value[at] === 0) at++;
    value = value.subarray(at);
    if (value[0] & 128) value = concat(new Uint8Array([0]), value);
    return concat(new Uint8Array([2, value.length]), value);
  });
  const body = concat(...ints); return concat(new Uint8Array([0x30, body.length]), body);
}

// Synthetic authenticator fixtures: real signatures, not proof of device/browser support.
export async function makeFixture(id, { flags = 5, counter = 1 } = {}) {
  const expected = { origin: 'https://example.test', rpId: 'example.test', challenge: toBase64(crypto.getRandomValues(new Uint8Array(32))), algorithm: id };
  const assertionExpected = { ...expected, challenge: toBase64(crypto.getRandomValues(new Uint8Array(32))) };
  const rawId = crypto.getRandomValues(new Uint8Array(32));
  let cose, sign;
  if (id === -7) {
    const keys = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
    const raw = new Uint8Array(await crypto.subtle.exportKey('raw', keys.publicKey));
    cose = new Map([[1, 2], [3, id], [-1, 1], [-2, raw.slice(1, 33)], [-3, raw.slice(33)]]);
    sign = async msg => rawToDer(new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, keys.privateKey, msg)));
  } else {
    const suite = new Map([[-48, ml_dsa44], [-49, ml_dsa65], [-50, ml_dsa87]]).get(id);
    const keys = suite.keygen();
    cose = new Map([[1, 7], [3, id], [-1, keys.publicKey]]);
    sign = async msg => suite.sign(msg, keys.secretKey);
  }
  const hash = await sha256(encoder.encode(expected.rpId));
  const count = new Uint8Array(4); new DataView(count.buffer).setUint32(0, counter);
  const registrationAuth = concat(hash, new Uint8Array([flags | 64]), new Uint8Array(4), new Uint8Array(16), new Uint8Array([0, rawId.length]), rawId, encode(cose));
  const assertionAuth = concat(hash, new Uint8Array([flags]), count);
  const regClient = encoder.encode(JSON.stringify({ type: 'webauthn.create', challenge: expected.challenge, origin: expected.origin, crossOrigin: false }));
  const assertionClient = encoder.encode(JSON.stringify({ type: 'webauthn.get', challenge: assertionExpected.challenge, origin: expected.origin, crossOrigin: false }));
  const signature = await sign(concat(assertionAuth, await sha256(assertionClient)));
  return {
    expected, assertionExpected,
    registration: { rawId: toBase64(rawId), clientDataJSON: toBase64(regClient), attestationObject: toBase64(encode(new Map([['fmt', 'none'], ['attStmt', new Map()], ['authData', registrationAuth]]))) },
    assertion: { rawId: toBase64(rawId), clientDataJSON: toBase64(assertionClient), authenticatorData: toBase64(assertionAuth), signature: toBase64(signature) },
  };
}
export async function selfTest() {
  const results = [];
  for (const alg of ALGORITHMS) {
    const fixture = await makeFixture(alg.id);
    const registration = await verifyRegistration(fixture.registration, fixture.expected);
    const checks = await verifyAssertion(fixture.assertion, registration, fixture.assertionExpected);
    const signature = Uint8Array.from(atob(fixture.assertion.signature.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
    signature[signature.length - 1] ^= 1;
    let tamperRejected = false;
    try { await verifyAssertion({ ...fixture.assertion, signature: toBase64(signature) }, registration, fixture.assertionExpected); } catch { tamperRejected = true; }
    if (!tamperRejected) throw new Error('Tampered signature was accepted.');
    results.push({ algorithm: alg.name, signatureVerified: checks.signatureVerified, tamperRejected });
  }
  return { status: 'passed', evidence: 'synthetic-cryptographic-self-test', results, deviceCompatibility: 'not-tested', note: 'Exercises real signature verification with synthetic WebAuthn fixtures. Does not test an authenticator, browser, operating system, or production server.' };
}
