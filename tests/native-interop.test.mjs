import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, createPublicKey, sign, verify, webcrypto } from 'node:crypto';
import { encode, decode } from 'cborg';
import { ALGORITHMS, concat, fromBase64, toBase64, sha256, verifyRegistration, verifyAssertion } from '../src/core.mjs';
import { makeFixture } from '../src/self-test.mjs';

for (const alg of ALGORITHMS.filter(a => a.id !== -7)) {
  test(`${alg.name}: independent OpenSSL signatures verify in JS and JS signatures verify in OpenSSL`, { skip: Number(process.versions.node.split('.')[0]) < 24 ? 'Native ML-DSA interop requires Node 24+; covered by Node 24 CI.' : false }, async () => {
    const { privateKey, publicKey } = generateKeyPairSync(alg.name.toLowerCase());
    const spki = publicKey.export({ type: 'spki', format: 'der' });
    const publicBytes = new Uint8Array(spki.subarray(-alg.publicKeyBytes));
    const f = await makeFixture(alg.id);
    const nativeAuth = fromBase64(f.assertion.authenticatorData);
    const message = concat(nativeAuth, await sha256(fromBase64(f.assertion.clientDataJSON)));
    const att = decode(fromBase64(f.registration.attestationObject), { useMaps: true });
    const oldAuth = att.get('authData'); const idLength = (oldAuth[53] << 8) | oldAuth[54];
    const nobleCose = decode(oldAuth.subarray(55 + idLength), { useMaps: true });
    // Compare noble's original assertion using an independently parsed native SPKI wrapper.
    const nobleSpki = Buffer.concat([spki.subarray(0, spki.length - alg.publicKeyBytes), Buffer.from(nobleCose.get(-1))]);
    const nativeImported = createPublicKey({ key: nobleSpki, type: 'spki', format: 'der' });
    assert.equal(verify(null, message, nativeImported, fromBase64(f.assertion.signature)), true);
    att.set('authData', concat(oldAuth.subarray(0, 55 + idLength), encode(new Map([[1, 7], [3, alg.id], [-1, publicBytes]]))));
    f.registration.attestationObject = toBase64(encode(att)); f.assertion.signature = toBase64(new Uint8Array(sign(null, message, privateKey)));
    const registered = await verifyRegistration(f.registration, f.expected);
    assert.equal((await verifyAssertion(f.assertion, registered, f.assertionExpected)).signatureVerified, true);
  });
}
