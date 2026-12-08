#!/usr/bin/env node
/**
 * `wrangler deploy` to production, with the git commit as the Worker Version's tag, so
 * `npm run doctor` can tell exactly which code is live (and whether it's on `main`).
 * `npm run deploy` runs the remote D1 migrations first, then this.
 *
 * Tag: the 12-character commit hash, plus `-dirty` when deployable files (deployed-paths.mjs)
 * have uncommitted changes, since the live code then matches no commit.
 * Message: the branch and commit subject. Extra arguments pass through to `wrangler deploy`.
 * https://developers.cloudflare.com/workers/configuration/versions-and-deployments/
 */
import { spawnSync } from "node:child_process";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { DEPLOYED_PATHS, NOT_DEPLOYED } from "./deployed-paths.mjs";

// Wrangler through node, not npx: no shell, so the message keeps its spaces on Windows too.
const WRANGLER = join(dirname(createRequire(import.meta.url).resolve("wrangler/package.json")), "bin", "wrangler.js");
const git = (args) => {
	const r = spawnSync("git", args, { encoding: "utf8" });
	return r.status === 0 ? (r.stdout ?? "").trim() : null;
};

const sha = git(["rev-parse", "--short=12", "HEAD"]);
const args = [WRANGLER, "deploy", "--env=", ...process.argv.slice(2)];
if (sha) {
	const dirty = git(["status", "--porcelain", "--", ...DEPLOYED_PATHS, ...NOT_DEPLOYED]);
	const tag = `${sha}${dirty ? "-dirty" : ""}`;
	const branch = git(["rev-parse", "--abbrev-ref", "HEAD"]) ?? "?";
	const subject = git(["log", "-1", "--format=%s"]) ?? "";
	args.push("--tag", tag, "--message", `${branch}: ${subject}`.slice(0, 100));
	console.log(`deploying ${tag} (${branch})${dirty ? ": uncommitted changes in deployed files, `npm run doctor` will flag it" : ""}`);
} else {
	console.log("! not a git checkout: deploying without a commit tag, so `npm run doctor` can only compare times");
}

const r = spawnSync(process.execPath, args, { stdio: "inherit" });
process.exit(r.status ?? 1);
