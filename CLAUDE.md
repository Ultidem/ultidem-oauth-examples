@AGENTS.md

Node examples install `@ultidem/sdk` with `npm install`. For native non-Node
sign-in apps, run `npm install` then `node server.js` in `verifier-sidecar/`.
Compose starts the sidecar automatically for those apps.

Use the [button guide](https://developer.ultidem.com/docs/sign-in-button)
for styling. Run `bash scripts/check-shared-copies.sh` after changing shared
assets and `node scripts/check-public.mjs` before submitting a change.
