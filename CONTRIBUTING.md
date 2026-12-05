# Contributing

Use Node.js 24. Run `npm ci`, `npm run build`, `npm run check`, `npm test`, and `npm run test:browser` before submitting a change. Browser engines can be installed with `npx playwright install chromium firefox webkit`.

Keep configuration evidence, synthetic verifier tests, actual browser tests, and real hardware/provider observations distinct. Add regression tests for parsing, verification and result-classification changes. Never commit private captures or modify a security assertion merely to make a test pass.

Rebuild and commit the portable skill bundle whenever its source changes. Preserve bundled third-party license notices. The skill must still run when copied into an unrelated directory without node_modules.

Compatibility contributions should identify browser, OS and provider versions, requested algorithm, date, result, and whether the authenticator was physical, virtual, or synthetic. Do not generalize one success to a whole provider. Provider labels in exported reports are user-selected, not independently verified.

No automatic public result submission is implemented. A future community matrix must separate reviewed observations from unverified reports.
