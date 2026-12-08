# `scripts/`: admin CLI and checks

`hp.mjs` is a dependency-free Node CLI for the [admin API](../src/admin/README.md). The [checks](#checks) below keep the repository and the deployment honest.

**Setup**
- **With Cloudflare Access (production):** put the service token in `.env` (gitignored) as `HP_ACCESS_CLIENT_ID` and `HP_ACCESS_CLIENT_SECRET`, or export them. The CLI sends them as `CF-Access-Client-Id` / `CF-Access-Client-Secret`, and Access forwards a JWT the Worker verifies. Don't put them in `.dev.vars`: `wrangler deploy --secrets-file .dev.vars` would upload them as Worker secrets. See [src/admin/README.md](../src/admin/README.md#cloudflare-access).
- **Without Access (local dev):** the bearer token is read from `ADMIN_TOKEN` in `.dev.vars`, or from `HP_ADMIN_TOKEN`. It's sent when present, and the Worker ignores it once Access is configured.
- `HP_BASE` sets the target, which defaults to `https://honeypot.automatic-demo.com`.
- **Edge verdicts.** If Access asks for a login (no or missing service token) or rejects the token (`401`), the CLI says so. If Cloudflare challenges an admin call (`cf-mitigated: challenge`, for example an attack-score rule scoring a pasted page) or blocks it with a non-JSON `403` (for example your IP is in `honeypot_blocked`), the CLI prints what happened and the Ray ID, and exits with status 1, instead of printing the challenge page. See [src/admin/README.md](../src/admin/README.md#zone-waf-and-the-admin-path).

```bash
npm run hp -- <command> [args]
```

| Command | What it does |
|---|---|
| `whoami` | Token and fingerprint for your own request, plus who you're authenticated as (`actor`, `auth`) |
| `decode <url\|file.html\|token>` | Extract and verify identifiers. Files are sent base64-encoded so the zone's [WAF managed rules](https://developers.cloudflare.com/waf/managed-rules/) usually don't block them (an attack-score rule still can: then pass the raw token) |
| `leads [pending\|approved\|dismissed\|all]` | List clone leads |
| `approve-lead <id> [url]` · `dismiss-lead <id>` | Start or skip an investigation |
| `case <url>` · `cases` · `case-status <id>` | Manual case, list, status |
| `report <id> [json]` · `evidence <id> <file>` | Read the evidence bundle (for example `abuse-report-draft.json`) |
| `decide <id> <decoy\|block\|none> [ttlDays]` | Human decision for a case awaiting one |
| `abuse-report <id>` | Submit the Cloudflare abuse report draft (needs `ABUSE_REPORTS="submit"`) |
| `abuse-report-reset <id>` | Clear a submission stuck for over 10 minutes, after checking the account's submitted reports (a filed report is never reset) |
| `flags [status]` · `approve-flags <ind…>\|--all [--block]` · `reject-flags <ind…>` | Pending trap flags |
| `flag <ip> [decoy\|block] [ttlDays]` · `unflag <indicator>` | Manual flag for a single IPv4 or IPv6 address (CIDR ranges and Cloudflare IPs are refused) |
| `notify-test` · `notify-flags` | Test the notifier, or send the pending-flag digest now |
| `maintenance` | Run `MaintenanceWorkflow` now (it also runs daily on its [schedule](https://developers.cloudflare.com/workflows/build/trigger-workflows/)) |

## Examples

```bash
npm run hp -- decode ./saved-copy.html
```

```bash
npm run hp -- approve-lead 3
```

```bash
npm run hp -- report case-mwurl1pf-982048f6
```

```bash
npm run hp -- decide case-mwurl1pf-982048f6 none
```

## Checks

| Script | Run with | What it does |
|---|---|---|
| `check-config.mjs` | `npm run lint` | Fails if production `CANONICAL_HOSTS` lists `localhost`, `127.0.0.1` or `::1` (the beacon script embeds the list), or if `env.dev` in `wrangler.jsonc` differs from the top level in anything but its name, its routes (none) and its extra local hosts. Uses Wrangler's own config parser; no network |
| `deploy.mjs` | `npm run deploy` (after the remote migrations) | `wrangler deploy` to production, tagging the Worker Version with the git commit (`--tag <12-char hash>`, plus `-dirty` if deployed files have uncommitted changes) and the branch and subject as its message, so `doctor.mjs` knows which code is live. Extra arguments pass through, for example `node scripts/deploy.mjs --dry-run` |
| `doctor.mjs` | `npm run doctor` | Deploy drift check before a live test. Reads the live version's commit tag and fails (exit 1) if its deployed files (`src/`, `public/`, `migrations/`, `wrangler.jsonc`, `package*.json`; folder `README.md` files don't count, they are never deployed) differ from `main`: **behind** (the commit is on `main`, which changed since), **not on main** (an unmerged branch was deployed), or deployed with uncommitted changes. A version without a tag (a plain `wrangler deploy`) falls back to comparing deploy time with `main`'s last deployable commit, and warns that code ahead of `main` goes unnoticed. Also fails if production was rolled back, or if `wrangler d1 migrations list DB --remote` lists unapplied migrations. Deployments made by `wrangler secret put` are skipped: they keep the deployed code. Exit 2 means a check couldn't run (not logged in, or `CLOUDFLARE_ACCOUNT_ID` missing from `.env` with several accounts) |
| `token-keys.mjs` | `npm run token-keys -- status \| add \| upload` | The `TOKEN_KEYS` key ring in `.dev.vars`: shows which ID seals, adds a random key under the next ID (keeping the older ones), and uploads the ring to production with `wrangler secret put TOKEN_KEYS --env=""`. Shows how full the ring is: a Worker secret holds 5 KB (about 95 keys), so it warns near the limit and refuses to upload past it. Never prints key material ([runbook](../src/identity/README.md#key-rotation)) |
| `check-ip-snapshot.mjs` | `node scripts/check-ip-snapshot.mjs [--strict]` | Compares `CLOUDFLARE_IPS_SNAPSHOT` with [the live list](https://api.cloudflare.com/client/v4/ips) and prints a replacement when they differ. A warning by default; `--strict` exits 1. CI runs it on every push and pull request, and quarterly with `--strict` (scheduled runs stop after 60 days without repository activity until re-enabled) |

`doctor.mjs` reads `wrangler deployments list --json` and `wrangler versions view <id> --json` ([versions and deployments](https://developers.cloudflare.com/workers/versions-and-deployments/)) and `wrangler d1 migrations list` ([D1 commands](https://developers.cloudflare.com/workers/wrangler/commands/d1/)). It is read-only, except that `migrations list` creates the `d1_migrations` table if it doesn't exist yet.

```bash
npm run doctor
```
