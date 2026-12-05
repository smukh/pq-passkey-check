# Evidence contract

The CLI is offline and emits JSON. Node.js >=20.19 is required. Commands do not read personal configuration, write files, or access a network. `inspect` and `verify` read only the supplied file (maximum 1 MiB). Supply private captures locally and remove them when done; never commit them.

## Commands

`algorithms` lists ES256 (-7), ML-DSA-44 (-48), ML-DSA-65 (-49), and ML-DSA-87 (-50). ML-DSA uses AKP COSE keys (`kty=7`, `pub=-1`) from RFC 9964. These are the scope of this version, not every WebAuthn algorithm.

`inspect <options.json>` accepts this shape, or the same object wrapped in `publicKey`:

```json
{"pubKeyCredParams":[{"type":"public-key","alg":-49},{"type":"public-key","alg":-7}]}
```

Exit zero means the input was inspected. The result remains `configuration-only` and compatibility `unproven`. Unknown integer algorithm IDs are preserved as unknown, not labelled classical or quantum-vulnerable.

`self-test` generates synthetic registration and authentication bytes, verifies all four algorithm variants, and checks signature tampering. It does not interact with the local authenticator.

`verify <ceremony.json>` requires:

```json
{
  "expected": {"origin":"https://example.test","rpId":"example.test","challenge":"<base64url fresh registration challenge>","algorithm":-49},
  "registration": {"rawId":"<base64url>","clientDataJSON":"<base64url>","attestationObject":"<base64url>"},
  "assertionExpected": {"origin":"https://example.test","rpId":"example.test","challenge":"<different base64url fresh sign-in challenge>"},
  "assertion": {"rawId":"<base64url>","clientDataJSON":"<base64url>","authenticatorData":"<base64url>","signature":"<base64url>"}
}
```

All encodings are unpadded canonical base64url. Challenges are at least 16 bytes, generated randomly by the trusted caller. The demo uses 32 bytes. Registration and assertion origins/RP IDs must agree, and their challenges must differ. The checker requires user presence and verification, no cross-origin embedding, and `none` attestation. It checks RP ID hashes, credential binding, algorithm/key sizes, backup flags, the signature counter, and the assertion signature. It rejects other attestation formats instead of implying validation. This is a one-test diagnostic, without production account storage, server-issued challenge state or full attestation trust policy.

Exit codes: 0 completed; 1 verification/check failure; 2 invalid input or usage. Error JSON is written to stderr, results to stdout. Treat malformed or incomplete evidence as unproven.

## Browser results

- `passed`: registration and a fresh assertion passed the checker in this attempt.
- `unsupported`: the browser returned `NotSupportedError` during registration. Which component rejected it is unknown.
- `inconclusive`: cancellation, timeout, or environment error; no compatibility conclusion.
- `failed`: returned bytes failed a check. Investigate the bounded error code.

The JSON export is sanitized but unsigned. It excludes credential IDs, keys, raw signatures and challenges; includes user-agent, a timestamp, and the provider selected by the user. The provider is unverified. Do not generalize a result to all devices, versions or providers. No automatic upload or public compatibility matrix is implemented in this version.

## Sources

- https://www.rfc-editor.org/rfc/rfc9964.html
- https://www.w3.org/TR/webauthn-3/
- https://agentskills.io/specification
