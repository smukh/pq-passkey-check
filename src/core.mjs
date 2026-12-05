import { decode, decodeFirst } from 'cborg';
import { ml_dsa44, ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';

export const VERSION = '0.1.0';
export const ALGORITHMS = Object.freeze([
  { id: -7, name: 'ES256', family: 'classical', publicKeyBytes: 64, signatureBytes: null },
  { id: -48, name: 'ML-DSA-44', family: 'post-quantum', publicKeyBytes: 1312, signatureBytes: 2420 },
  { id: -49, name: 'ML-DSA-65', family: 'post-quantum', publicKeyBytes: 1952, signatureBytes: 3309 },
  { id: -50, name: 'ML-DSA-87', family: 'post-quantum', publicKeyBytes: 2592, signatureBytes: 4627 },
]);
const pq = new Map([[-48, ml_dsa44], [-49, ml_dsa65], [-50, ml_dsa87]]);
const cborOptions = { useMaps: true, rejectDuplicateMapKeys: true, allowIndefinite: false, allowNaN: false, allowInfinity: false };
const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: true });
export class CheckError extends Error {
  constructor(code, message) { super(message); this.name = 'CheckError'; this.code = code; }
}
function ensure(value, code, message) { if (!value) throw new CheckError(code, message); }
export function algorithm(id) {
  const found = ALGORITHMS.find(a => a.id === id);
  ensure(found, 'algorithm', 'Algorithm is outside this checker’s supported scope.');
  return found;
}
export function bytes(value) {
  if (value instanceof Uint8Array) return value;
  if (value instanceof ArrayBuffer) return new Uint8Array(value);
  throw new CheckError('encoding', 'Expected a byte array.');
}
export function toBase64(value) {
  let binary = ''; for (const b of bytes(value)) binary += String.fromCharCode(b);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}
export function fromBase64(value) {
  ensure(typeof value === 'string' && value.length > 0 && value.length <= 140000 && /^[A-Za-z0-9_-]+$/.test(value), 'encoding', 'Expected bounded, unpadded base64url.');
  try {
    const result = Uint8Array.from(atob(value.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
    ensure(toBase64(result) === value, 'encoding', 'Non-canonical base64url.');
    return result;
  } catch { throw new CheckError('encoding', 'Invalid base64url.'); }
}
export function concat(...items) {
  const out = new Uint8Array(items.reduce((n, a) => n + a.length, 0));
  let at = 0; for (const item of items) { out.set(item, at); at += item.length; } return out;
}
export async function sha256(value) { return new Uint8Array(await crypto.subtle.digest('SHA-256', bytes(value))); }
function equal(a, b) { return a.length === b.length && a.every((v, i) => v === b[i]); }
function decodeCbor(value, first = false) {
  try { return first ? decodeFirst(value, cborOptions) : decode(value, cborOptions); }
  catch { throw new CheckError('cbor', 'Malformed, ambiguous, or unsupported CBOR.'); }
}
function publicKey(cose) {
  ensure(cose instanceof Map, 'key', 'Expected a COSE key map.');
  const alg = algorithm(cose.get(3));
  if (alg.id === -7) {
    ensure(cose.get(1) === 2 && cose.get(-1) === 1, 'key', 'ES256 requires an EC2 P-256 key.');
    ensure(!cose.has(-4), 'key', 'A credential public key must not contain private key material.');
    const x = cose.get(-2), y = cose.get(-3);
    ensure(x instanceof Uint8Array && y instanceof Uint8Array && x.length === 32 && y.length === 32, 'key', 'Invalid P-256 coordinates.');
    return { algorithm: alg, cose, raw: concat(x, y) };
  }
  const raw = cose.get(-1);
  ensure(cose.get(1) === 7 && raw instanceof Uint8Array && raw.length === alg.publicKeyBytes && !cose.has(-2), 'key', 'ML-DSA requires a public-only AKP key with the RFC 9964 size.');
  return { algorithm: alg, cose, raw };
}
export function inspectCose(value) { return publicKey(decodeCbor(bytes(value))); }
function parseAuth(value, registration) {
  const data = bytes(value);
  ensure(data.length >= 37 && data.length <= 100000, 'auth-data', 'Invalid authenticator data size.');
  const flags = data[32];
  ensure(flags & 1, 'presence', 'User presence was not confirmed.');
  ensure(flags & 4, 'verification', 'User verification was not confirmed.');
  ensure(!(flags & 16) || (flags & 8), 'flags', 'Invalid backup flags.');
  const counter = new DataView(data.buffer, data.byteOffset + 33, 4).getUint32(0);
  let offset = 37, key, credentialId;
  if (registration) {
    ensure(flags & 64, 'auth-data', 'Registration is missing attested credential data.');
    ensure(data.length >= 55, 'auth-data', 'Truncated attested credential data.');
    const idLength = (data[53] << 8) | data[54];
    ensure(idLength > 0 && idLength <= 1023 && 55 + idLength < data.length, 'credential', 'Invalid credential ID length.');
    credentialId = data.slice(55, 55 + idLength); offset = 55 + idLength;
    const [cose, remaining] = decodeCbor(data.subarray(offset), true);
    key = publicKey(cose); offset = data.length - remaining.length;
  } else ensure(!(flags & 64), 'auth-data', 'Unexpected attested data in an assertion.');
  if (flags & 128) {
    const extensions = decodeCbor(data.subarray(offset));
    ensure(extensions instanceof Map, 'auth-data', 'Extensions must be a map.'); offset = data.length;
  }
  ensure(offset === data.length, 'auth-data', 'Unexpected trailing authenticator data.');
  return { data, flags, counter, key, credentialId, backedUp: Boolean(flags & 16), backupEligible: Boolean(flags & 8) };
}
function validateExpected(expected) {
  ensure(expected && typeof expected.origin === 'string' && typeof expected.rpId === 'string', 'expected', 'Expected origin and RP ID are required.');
  let origin;
  try { origin = new URL(expected.origin); } catch { throw new CheckError('expected', 'Invalid expected origin.'); }
  ensure(origin.origin === expected.origin && (origin.protocol === 'https:' || (origin.protocol === 'http:' && origin.hostname === 'localhost')), 'expected', 'Use an exact HTTPS origin, or HTTP localhost for local development.');
  ensure(!/^(?:[0-9.]+|\[.*\])$/.test(origin.hostname), 'expected', 'IP-address origins cannot be used for WebAuthn.');
  ensure(origin.hostname === expected.rpId || origin.hostname.endsWith('.' + expected.rpId), 'expected', 'RP ID must match the origin hostname or a parent domain.');
  ensure(fromBase64(expected.challenge).length >= 16, 'challenge', 'Use at least 16 random challenge bytes.');
}
async function validateClient(encoded, type, expected) {
  validateExpected(expected);
  const raw = fromBase64(encoded);
  ensure(raw.length <= 16000, 'client-data', 'Client data is too large.');
  let data;
  try { data = JSON.parse(decoder.decode(raw)); } catch { throw new CheckError('client-data', 'Invalid client data JSON.'); }
  ensure(data && data.type === type, 'type', 'Unexpected WebAuthn ceremony type.');
  ensure(data.challenge === expected.challenge, 'challenge', 'Challenge does not match this test.');
  ensure(data.origin === expected.origin, 'origin', 'Origin does not match this test.');
  ensure(data.crossOrigin === undefined || data.crossOrigin === false, 'origin', 'Cross-origin ceremonies are outside this checker’s scope.');
  ensure(data.topOrigin === undefined, 'origin', 'Embedded ceremonies are outside this checker’s scope.');
  return raw;
}
async function checkRp(auth, rpId) { ensure(equal(auth.data.subarray(0, 32), await sha256(encoder.encode(rpId))), 'rp-id', 'RP ID hash does not match.'); }

export async function verifyRegistration(response, expected) {
  await validateClient(response.clientDataJSON, 'webauthn.create', expected);
  const att = decodeCbor(fromBase64(response.attestationObject));
  ensure(att instanceof Map && att.get('authData') instanceof Uint8Array, 'attestation', 'Invalid attestation object.');
  // This compatibility probe explicitly requests no attestation. It does not establish manufacturer trust.
  ensure(att.get('fmt') === 'none' && att.get('attStmt') instanceof Map && att.get('attStmt').size === 0, 'attestation', 'Only none attestation is supported by this diagnostic.');
  const auth = parseAuth(att.get('authData'), true); await checkRp(auth, expected.rpId);
  ensure(auth.key.algorithm.id === expected.algorithm, 'algorithm', 'Authenticator returned an algorithm different from the sole requested algorithm.');
  ensure(equal(auth.credentialId, fromBase64(response.rawId)), 'credential', 'Credential ID does not match attested data.');
  return { ...auth, rawId: response.rawId };
}

// WebAuthn encodes ECDSA signatures as DER; WebCrypto expects fixed-width r || s.
export function derToRaw(signature) {
  const sig = bytes(signature);
  ensure(sig.length >= 8 && sig.length <= 72 && sig[0] === 0x30 && sig[1] === sig.length - 2, 'signature', 'Invalid ECDSA sequence.');
  let at = 2; const out = new Uint8Array(64);
  for (let part = 0; part < 2; part++) {
    ensure(sig[at++] === 2, 'signature', 'Invalid ECDSA integer.');
    const length = sig[at++]; let value = sig.subarray(at, at + length); at += length;
    ensure(length > 0 && length <= 33 && value.length === length && !(value[0] & 128), 'signature', 'Invalid ECDSA integer size or sign.');
    if (value[0] === 0) { ensure(value.length > 1 && (value[1] & 128), 'signature', 'Non-minimal ECDSA integer.'); value = value.subarray(1); }
    ensure(value.length <= 32, 'signature', 'Oversized ECDSA integer.'); out.set(value, part * 32 + 32 - value.length);
  }
  ensure(at === sig.length, 'signature', 'Trailing ECDSA signature bytes.'); return out;
}

export async function verifyAssertion(response, registration, expected) {
  const client = await validateClient(response.clientDataJSON, 'webauthn.get', expected);
  ensure(response.rawId === registration.rawId, 'credential', 'Assertion belongs to another credential.');
  const auth = parseAuth(fromBase64(response.authenticatorData), false); await checkRp(auth, expected.rpId);
  ensure(auth.backupEligible === registration.backupEligible, 'flags', 'Backup eligibility changed.');
  ensure((auth.counter === 0 && registration.counter === 0) || auth.counter > registration.counter, 'counter', 'Signature counter did not increase.');
  const sig = fromBase64(response.signature), message = concat(auth.data, await sha256(client));
  const key = registration.key; let valid = false;
  if (key.algorithm.id === -7) {
    const jwk = { kty: 'EC', crv: 'P-256', x: toBase64(key.cose.get(-2)), y: toBase64(key.cose.get(-3)), ext: true };
    try {
      const imported = await crypto.subtle.importKey('jwk', jwk, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
      valid = await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, imported, derToRaw(sig), message);
    } catch (error) { if (error instanceof CheckError) throw error; throw new CheckError('signature', 'ECDSA verification could not be completed.'); }
  } else {
    ensure(sig.length === key.algorithm.signatureBytes, 'signature', 'ML-DSA signature has the wrong size.');
    try { valid = pq.get(key.algorithm.id).verify(sig, message, key.raw); } catch { valid = false; }
  }
  ensure(valid, 'signature', 'Signature verification failed.');
  return { algorithm: key.algorithm.name, coseAlgorithm: key.algorithm.id, postQuantum: key.algorithm.family === 'post-quantum', publicKeyBytes: key.raw.length, signatureBytes: sig.length, userVerified: true, signatureVerified: true, counter: auth.counter, backupEligible: auth.backupEligible, backedUp: auth.backedUp };
}

export function classifyError(error, phase = 'registration') {
  if (error instanceof CheckError) return { status: 'failed', code: error.code, message: error.message };
  const name = error?.name;
  if (name === 'NotSupportedError' && phase === 'registration') return { status: 'unsupported', code: name, message: 'This attempt was rejected as unsupported. This does not identify which component lacks support.' };
  if (name === 'NotAllowedError' || name === 'AbortError') return { status: 'inconclusive', code: name, message: 'The request was cancelled, timed out, or blocked. Algorithm support is unproven.' };
  return { status: 'inconclusive', code: typeof name === 'string' ? name : 'UnknownError', message: 'The test could not complete. No compatibility conclusion can be drawn.' };
}

export function inspectConfig(input) {
  ensure(input && typeof input === 'object' && !Array.isArray(input), 'config', 'Expected JSON registration options, optionally wrapped in publicKey.');
  const config = input.publicKey ?? input;
  ensure(Array.isArray(config.pubKeyCredParams) && config.pubKeyCredParams.length > 0 && config.pubKeyCredParams.length <= 100, 'config', 'Expected a non-empty pubKeyCredParams array.');
  const ids = config.pubKeyCredParams.map(param => {
    ensure(param && param.type === 'public-key' && Number.isSafeInteger(param.alg), 'config', 'Each parameter needs type public-key and an integer alg.'); return param.alg;
  });
  const offered = [...new Set(ids)].map(id => ALGORITHMS.find(a => a.id === id) ?? { id, name: 'Unknown to this checker', family: 'unknown' });
  return { evidence: 'configuration-only', offered, offersPostQuantum: offered.some(a => a.family === 'post-quantum'), compatibility: 'unproven', note: 'An offered algorithm is not evidence of browser, authenticator, or server verification support. Classical fallback may still be selected.' };
}

export function makeReport({ requested, result, environment = {}, provider = 'Unspecified', timestamp = new Date().toISOString() }) {
  const alg = algorithm(requested);
  ensure(['passed', 'failed', 'unsupported', 'inconclusive'].includes(result?.status), 'report', 'Invalid result status.');
  ensure(typeof timestamp === 'string' && !Number.isNaN(Date.parse(timestamp)), 'report', 'Invalid timestamp.');
  const allowedProviders = ['Unspecified', '1Password', 'Bitwarden', 'Apple Passwords', 'Google Password Manager', 'Hardware key', 'Other'];
  const checks = result.checks;
  if (result.status === 'passed') ensure(checks?.signatureVerified === true && checks.userVerified === true && checks.coseAlgorithm === requested && checks.algorithm === alg.name && checks.postQuantum === (alg.family === 'post-quantum'), 'report', 'Passed requires matching verified evidence.');
  const cleanChecks = checks && result.status === 'passed' ? {
    algorithm: checks.algorithm, coseAlgorithm: checks.coseAlgorithm, postQuantum: checks.postQuantum,
    publicKeyBytes: checks.publicKeyBytes, signatureBytes: checks.signatureBytes,
    userVerified: checks.userVerified, signatureVerified: checks.signatureVerified,
    backupEligible: checks.backupEligible, backedUp: checks.backedUp,
  } : null;
  return {
    schemaVersion: 1, tool: 'pq-passkey-check', version: VERSION, timestamp,
    evidence: 'browser-local-diagnostic', requestedAlgorithm: alg.name, requestedCoseAlgorithm: requested,
    status: result.status, code: typeof result.code === 'string' && /^[a-zA-Z0-9-]{1,64}$/.test(result.code) ? result.code : null,
    checks: cleanChecks,
    environment: { userAgent: typeof environment.userAgent === 'string' ? environment.userAgent.slice(0, 512) : 'Unavailable', provider: allowedProviders.includes(provider) ? provider : 'Unspecified', providerSource: 'user-selected-unverified' },
    limitations: ['Self-reported diagnostic; this export is not signed or independently attested.', 'Applies only to this attempt and selected authenticator; not all devices or providers.', 'Does not certify production authentication, transport encryption, account recovery, or hardware trust.'],
  };
}
