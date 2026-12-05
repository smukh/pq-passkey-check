# Verification results

Version 0.1.0. Tests run December 5, 2026 on macOS 26.3.

## Product checks

| Check | Observed result | What it establishes |
|---|---|---|
| Node 24.23.0 core / CLI / preview tests | 53 passed, 0 failed | Parsing, real cryptographic verification, negative cases, portable execution, configuration inspection, preview path containment and request handling |
| Native OpenSSL interoperation | ML-DSA-44/65/87 pass in both directions | JavaScript signatures verify in an independent native engine; native signatures verify in JavaScript |
| Node 20.20.2 core / CLI tests | 49 passed; 3 native-ML-DSA interop cases skipped | Portable CLI works on the supported Node 20 line; native ML-DSA checks require Node 24 and pass there |
| Browser suite, Playwright 1.65.2 | 36 passed, 3 explicit skips, 0 failures | Responsive UI, missing WebAuthn, consent, cancellation, exact error semantics, synthetic PQ flows, tampering and fallback rejection, sanitized exports |
| Chromium actual WebAuthn | ES256 registration and authentication passed using CDP's virtual authenticator | Browser-mediated classical baseline, with actual WebAuthn API handling; not physical hardware |
| Browser PQ test fixtures | ML-DSA UI flows passed in Chromium, Firefox and WebKit | Real PQ verification exercised with synthetic credentials; not actual PQ authenticator support |
| Accessibility | Full axe checks passed in Chromium and WebKit, including idle, mobile and verified-result states | No violations detected by those automated scans; not a full manual accessibility audit |
| Skill / manifest / build validation | Passed | Standard metadata, supporting paths, licenses, version alignment, byte-for-byte CLI regeneration, local documentation links and manual-only deployment trigger |
| Secret-format scan | Passed | No matches for the checked token / private-key formats in release source; not a guarantee against all secret formats |
| Desktop and mobile inspection | Screenshots rendered and inspected | No observed clipping or horizontal overflow at tested sizes |

### The three browser skips

1. Firefox cannot use Chromium CDP's virtual-authenticator interface, so the actual ES256 CDP case is Chromium-only.
2. WebKit cannot use that interface either; the same case is skipped there.
3. axe crashes Playwright Firefox 159 on macOS and Linux. The dedicated accessibility case is explicitly skipped for Firefox; its functional tests remain active. No Firefox automated accessibility pass is claimed.

CI runs Chromium and Firefox on Linux, and WebKit on macOS. The first Linux WebKit run left the probe unavailable and could not exercise these ceremonies. The missing-API state is covered separately. The first Linux-only CI run exposed both this environment limit and the Firefox scanner crash; the workflow uses the platforms above for functional coverage.

The skips are visible in the test output and source. They are not counted as passes. Real PQ password-manager and physical-key integrations remain unverified.

## Download and dependency checks

- Runtime packages are pinned, with transitive versions and integrity hashes in package-lock.json. Installation and build tools were obtained from their official package distribution channels; browser engines were downloaded by Playwright from its official CDN.
- Final project npm audit: zero known vulnerabilities at the time of the check.
- Final npm registry signature check: `invalid: []`, `missing: []`.
- The separate skills 1.10.1 installer initially brought a vulnerable tar dependency. The isolated test installation overrides it to patched tar 8.1.3; the resulting tool-set audit reports zero known vulnerabilities. The project does not include this installer or tar. README recommends copying the complete skill folder directly, rather than using the unpatched external installer.
- These checks do not constitute an independent source audit, malware analysis of every binary, FIPS validation, or a guarantee of security.

## Agent packaging and discovery

See [agent compatibility](../COMPATIBILITY.md) for versions and exact limits. Measured evidence includes Codex model-prompt discovery, Hermes enabled discovery, official Claude strict plugin validation, and complete local copy installation for Codex, Claude Code, Cursor and Kimi using the patched installer. Client invocation and model reasoning quality are distinct and are not claimed from packaging checks.

The skill folder is self-contained: SKILL.md, one bundled executable, one evidence reference, optional Codex UI metadata, and licenses. There is no required MCP service, remote AI call, automatic package installation, or API key.

## Reproduce

Use Node 24 for development and current testing tools:

```sh
npm ci
npm run build
npm run check
npm test
npx playwright install chromium firefox webkit
npm run test:browser
npm audit
npm audit signatures
```

The browser suite tests the built static app using the Node-only local preview server. Deployment is a separate, manual workflow. Registry metadata and package advisories can change; recheck immediately before a later public release.
