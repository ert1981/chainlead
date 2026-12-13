# Cloudflare Workers host (interim)

The Render service is suspended (billing), so this Worker (Workers Free, chainlead.rezamilani81.workers.dev) serves ChainLead.

- Static routes (/health base fields, manifest, icon, register pages, the 422 schema) come from captures.json. These were captured from the Python app with PUBLIC_BASE_URL=https://chainlead.rezamilani81.workers.dev. Manifests are byte-identical, so the on-chain hash is unchanged.
- POST /v1/leads/discover is a TypeScript port of tool/server.py and the engine (cf/src/engine.ts). The flow is: validate (422, never charged), then PayAI verify, then the replay guard (KV chainlead-store), then run discovery, then settle only on success. If no candidates are found, nothing is charged, and nothing is settled on an error.
- Workers Free allows 50 subrequests per request. Discovery uses at most 46 (2 are kept for verify + settle). When the budget or the 35 s time budget runs out, the remaining candidates are scored on the evidence collected so far. The response then shows complete=false and an error line, which matches the original time-budget behaviour.
- On-chain reads batch their JSON-RPC calls (getCode+blockNumber, getLogs x4, blocks) to save subrequests.
- GITHUB_TOKEN is optional (a Worker secret). Without it, GitHub's unauthenticated limit applies. A rate-limited run that finds no candidates is answered as not_charged.

Build/deploy: `cd cf && wrangler deploy` (the KV binding STORE -> chainlead-store is added at upload time).
