/**
 * What `npm run deploy` ships, shared by doctor.mjs (drift check) and deploy.mjs (commit tag).
 *
 * NOT_DEPLOYED: the folder READMEs under src/ (Wrangler bundles only imported modules) and
 * public/ (`.assetsignore` lists README.md, so it isn't a Static Asset). A git pathspec
 * exclusion, so a README-only commit doesn't count as drift. Only README.md: any other file in
 * public/, Markdown included, is served.
 */
export const DEPLOYED_PATHS = ["src", "public", "migrations", "wrangler.jsonc", "package.json", "package-lock.json"];
export const NOT_DEPLOYED = [":(exclude,glob)**/README.md"];

/** The tag deploy.mjs puts on a Worker Version: a commit hash, `-dirty` if deployed with uncommitted changes. */
export const COMMIT_TAG = /^([0-9a-f]{7,40})(-dirty)?$/;
