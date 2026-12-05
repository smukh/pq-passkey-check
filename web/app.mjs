import './styles.css';
import { algorithm, toBase64, fromBase64, verifyRegistration, verifyAssertion, classifyError, makeReport, CheckError } from '../src/core.mjs';

const $ = id => document.getElementById(id);
const controls = ['algorithm', 'provider', 'consent'];
let registration = null, report = null, controller = null, selected = null, savedProvider = null;
function update(status, heading, message, checks = null) {
  $('status').dataset.state = status; $('status').textContent = { idle: 'Ready', working: 'In progress', registered: 'Registered', passed: 'Passed', failed: 'Failed', unsupported: 'Unsupported', inconclusive: 'Inconclusive' }[status];
  $('result-heading').textContent = heading; $('result-message').textContent = message;
  $('symbol').textContent = { passed: '✓', failed: '×', unsupported: '—', inconclusive: '?', registered: '✓' }[status] ?? '⌁';
  $('metrics').replaceChildren(); $('metrics').hidden = !checks;
  if (checks) for (const [label, value] of [['Algorithm', checks.algorithm], ['Public key (raw)', checks.publicKeyBytes + ' bytes'], ['Signature', checks.signatureBytes + ' bytes'], ['User verification', 'Confirmed'], ['Signature verification', 'Passed']]) {
    const row = document.createElement('div'), dt = document.createElement('dt'), dd = document.createElement('dd');
    dt.textContent = label; dd.textContent = value; row.append(dt, dd); $('metrics').append(row);
  }
}
function lock(value) { for (const id of controls) $(id).disabled = value; }
function finish(result) {
  report = makeReport({ requested: selected, result, environment: { userAgent: navigator.userAgent }, provider: savedProvider });
  $('download').hidden = false; $('cancel').hidden = true; $('verify').hidden = true; $('start').hidden = true; $('reset').hidden = false;
  controller = null;
}
function failed(error, phase) {
  const result = classifyError(error, phase);
  update(result.status, { failed: 'The returned data failed verification.', unsupported: 'This attempt was not supported.', inconclusive: 'We could not establish compatibility.' }[result.status], result.message);
  finish(result);
}
function random() { return crypto.getRandomValues(new Uint8Array(32)); }
function supported() { return !/^(?:[0-9.]+|\[.*\])$/.test(location.hostname) && window.isSecureContext && typeof PublicKeyCredential !== 'undefined' && !!navigator.credentials?.create && !!navigator.credentials?.get; }
$('consent').addEventListener('change', () => { $('start').disabled = !$('consent').checked || !supported(); });
$('start').addEventListener('click', async () => {
  if (!$('consent').checked || controller || !supported()) return;
  selected = Number($('algorithm').value); savedProvider = $('provider').value;
  const challenge = random(); const expected = { origin: location.origin, rpId: location.hostname, challenge: toBase64(challenge), algorithm: selected };
  lock(true); $('start').disabled = true; $('reset').hidden = true; $('download').hidden = true; report = null;
  controller = new AbortController(); $('cancel').hidden = false;
  update('working', 'Choose your authenticator.', `Requesting ${algorithm(selected).name} only. Your browser may ask where to save a disposable test passkey.`);
  try {
    const credential = await navigator.credentials.create({ publicKey: {
      challenge, rp: { name: 'PQ Passkey Check', id: location.hostname },
      user: { id: random(), name: 'pq-check-' + Date.now(), displayName: 'Disposable PQ compatibility test' },
      pubKeyCredParams: [{ type: 'public-key', alg: selected }],
      authenticatorSelection: { userVerification: 'required', residentKey: 'preferred' },
      timeout: 60000, attestation: 'none',
    }, signal: controller.signal });
    if (!credential || credential.type !== 'public-key') throw new CheckError('credential', 'No public-key credential returned.');
    registration = await verifyRegistration({ rawId: toBase64(credential.rawId), clientDataJSON: toBase64(credential.response.clientDataJSON), attestationObject: toBase64(credential.response.attestationObject) }, expected);
    update('registered', 'Created. Now prove it can sign in.', 'Registration matched the requested algorithm. Verify a fresh sign-in challenge to complete the test. Registration alone is not a pass.');
    $('start').hidden = true; $('verify').hidden = false; $('verify').disabled = false; $('cancel').hidden = true; $('reset').hidden = false; controller = null;
  } catch (error) { registration = null; failed(error, 'registration'); }
});
$('verify').addEventListener('click', async () => {
  if (!registration || controller) return;
  $('verify').disabled = true; $('cancel').hidden = false; $('reset').hidden = true; controller = new AbortController();
  const challenge = random(), expected = { origin: location.origin, rpId: location.hostname, challenge: toBase64(challenge) };
  update('working', 'Verify the test passkey.', 'Approve sign-in with the credential you just created. We will verify its signature locally.');
  try {
    const credential = await navigator.credentials.get({ publicKey: { challenge, rpId: location.hostname, allowCredentials: [{ type: 'public-key', id: fromBase64(registration.rawId) }], userVerification: 'required', timeout: 60000 }, signal: controller.signal });
    if (!credential || credential.type !== 'public-key') throw new CheckError('credential', 'No public-key assertion returned.');
    const checks = await verifyAssertion({ rawId: toBase64(credential.rawId), clientDataJSON: toBase64(credential.response.clientDataJSON), authenticatorData: toBase64(credential.response.authenticatorData), signature: toBase64(credential.response.signature) }, registration, expected);
    update('passed', checks.postQuantum ? 'Post-quantum sign-in verified.' : 'Classical baseline verified.', checks.postQuantum ? `${checks.algorithm} registration and a fresh sign-in signature passed in this attempt. This result applies to the authenticator you selected.` : 'ES256 registration and sign-in passed. ES256 is classical cryptography; this is not a post-quantum result.', checks);
    finish({ status: 'passed', checks }); registration = null;
  } catch (error) { registration = null; failed(error, 'authentication'); }
});
$('cancel').addEventListener('click', () => controller?.abort());
$('reset').addEventListener('click', () => {
  if (controller) return;
  registration = null; report = null; selected = null; savedProvider = null; lock(false);
  $('start').hidden = false; $('start').disabled = !$('consent').checked || !supported(); $('verify').hidden = true; $('verify').disabled = false; $('reset').hidden = true; $('download').hidden = true;
  update('idle', 'Choose an algorithm to test.', 'Select an algorithm and create a test passkey. Post-quantum support varies across browsers and authenticators.');
});
$('download').addEventListener('click', () => {
  if (!report) return;
  const url = URL.createObjectURL(new Blob([JSON.stringify(report, null, 2) + '\n'], { type: 'application/json' }));
  const link = document.createElement('a'); link.href = url; link.download = `pq-passkey-check-${report.requestedAlgorithm.toLowerCase()}-${report.timestamp.slice(0, 10)}.json`; link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
});
if (!supported()) update('inconclusive', 'WebAuthn is unavailable here.', 'Open this page in a browser that supports WebAuthn, using an HTTPS domain or http://localhost:4173. IP-address origins cannot be used for this WebAuthn probe.');
