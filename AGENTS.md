# Maintaining PQ Passkey Check

Run `npm ci`, `npm run build`, `npm run check`, `npm test`, and `npm run test:browser` using Node.js 24 for development. The portable skill CLI supports Node.js >=20.19.

`src/core.mjs` is shared by the browser and offline CLI. Never claim device compatibility from configuration or synthetic tests. Never offer a fallback algorithm in a single probe. Keep errors bounded and exports free of credential material. Review `docs/SECURITY-MODEL.md` before modifying validation.

The skill is self-contained: its executable bundle, Apache license and third-party notices travel with the folder. Rebuild after changing CLI or core code, and commit the regenerated bundle. Keep both plugin manifests and package/skill versions aligned. Record measured agent compatibility in `COMPATIBILITY.md`; packaging is not live invocation.
