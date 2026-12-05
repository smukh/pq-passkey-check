#!/usr/bin/env node
import { readFile, stat } from 'node:fs/promises';
import { ALGORITHMS, VERSION, inspectConfig, verifyRegistration, verifyAssertion } from './core.mjs';
import { selfTest } from './self-test.mjs';

const help = `pq-passkey-check ${VERSION}

Offline diagnostics. No network requests, accounts, or API keys.

  algorithms                  List supported COSE algorithms
  self-test                   Verify synthetic ES256 / ML-DSA fixtures and reject tampering
  inspect <options.json>      Inspect JSON WebAuthn registration options; NOT a source-code scan
  verify <ceremony.json>     Verify raw registration and assertion against supplied expectations
  --help                      Show this help
  --version                   Show version

Commands emit JSON. Exit 0: completed; exit 1: check failed; exit 2: invalid input/usage.
inspect success means valid configuration input, NOT proven passkey compatibility.
verify expects { expected, registration, assertionExpected, assertion }.
Expected origin, RP ID and fresh challenges must come from a trusted test controller.
A local diagnostic is not a production authentication server or independent attestation.
`;
async function readJson(path) {
  if (!path || path.startsWith('-')) throw new Error('A JSON file path is required.');
  const info = await stat(path);
  if (!info.isFile() || info.size > 1024 * 1024) throw new Error('Input must be a regular JSON file no larger than 1 MiB.');
  return JSON.parse(await readFile(path, 'utf8'));
}
const args = process.argv.slice(2); const command = args[0];
try {
  if (!command || ['--help', '-h'].includes(command)) { if (args.length > 1) throw new Error('Unexpected arguments.'); process.stdout.write(help); }
  else if (command === '--version') { if (args.length !== 1) throw new Error('Unexpected arguments.'); process.stdout.write(VERSION + '\n'); }
  else {
    let output;
    if (command === 'algorithms' && args.length === 1) output = { schemaVersion: 1, algorithms: ALGORITHMS };
    else if (command === 'self-test' && args.length === 1) output = await selfTest();
    else if (command === 'inspect' && args.length === 2) output = inspectConfig(await readJson(args[1]));
    else if (command === 'verify' && args.length === 2) {
      const input = await readJson(args[1]);
      if (!input?.expected || !input?.assertionExpected || !input?.registration || !input?.assertion) throw new Error('Missing ceremony fields.');
      if (input.expected.origin !== input.assertionExpected.origin || input.expected.rpId !== input.assertionExpected.rpId || input.expected.challenge === input.assertionExpected.challenge) throw new Error('Use the same origin/RP ID and distinct challenges for the two ceremonies.');
      const registered = await verifyRegistration(input.registration, input.expected);
      output = { status: 'passed', evidence: 'supplied-ceremony-local-verification', checks: await verifyAssertion(input.assertion, registered, input.assertionExpected), note: 'Verifies supplied bytes against caller-supplied expectations. Does not prove provenance, physical hardware, or current device compatibility.' };
    } else throw new Error('Unknown command or unexpected arguments. Run --help.');
    process.stdout.write(JSON.stringify(output, null, 2) + '\n');
  }
} catch (error) {
  process.stderr.write(JSON.stringify({ status: 'error', code: error?.code ?? 'input', message: error instanceof SyntaxError ? 'Invalid JSON input.' : error.message }) + '\n');
  process.exitCode = error?.code && ['signature', 'challenge', 'origin', 'rp-id', 'credential', 'verification', 'presence', 'counter', 'algorithm', 'flags', 'attestation', 'auth-data', 'key', 'type'].includes(error.code) ? 1 : 2;
}
