/**
 * Brand Protection intake for the daily MaintenanceWorkflow: which foreign hosts become
 * `brand_protection` leads. It only ever proposes PENDING leads for a human.
 *
 * - Reads the v2 (Cloudforce One) API, the one the dashboard uses, so a query deleted there is
 *   gone here too. The legacy v1 store kept a deleted query alive and its matches kept arriving.
 * - Reads only queries whose tag is in BRAND_PROTECTION_TAGS. An account's Brand Protection
 *   usually watches other brands and people too, and their matches are not copies of this site.
 * - Takes only matches first seen (domain) or recorded (logo) in the last BP_RECENT_DAYS days.
 *   A match without a readable date is skipped: counting it as recent would post it again on
 *   every run once its lead had been purged.
 * - Matches dismissed in the dashboard are not requested (domain queries; `dismissed` is checked too).
 * - A domain match must be close to its query: the domain contains one of the query's patterns
 *   (letters and digits only, so `automatic-demo` matches `automaticdemo-shop`), or Brand
 *   Protection's edit distance is at most BP_MAX_EDIT_DISTANCE (a typo or homoglyph). Its fuzzy
 *   matching also returns any domain with a common word of the pattern in it (`*-demo.pages.dev`
 *   for `automatic-demo`), all rated high quality. Logo matches are left to the query's
 *   similarity threshold.
 * - Our own hosts are skipped: a canonical host, or a parent domain of one (a query for the
 *   site's own name matches the site's own apex).
 * - One call per tagged query, for its newest BP_MATCHES_PER_QUERY matches: more than BP_MAX_LEADS,
 *   because the closeness filter drops noise after the read, and a page of noise must not hide a
 *   close match. A page that comes back full is reported in `truncated` (older matches unread).
 * - A failing query is reported in `errors` and the others still
 *   count; when every match call fails, it throws so the Workflow step retries. A 401 or 403
 *   (the token lacks Cloudforce One Read) is reported once, without retries.
 *
 * Brand Protection: https://developers.cloudflare.com/security-center/brand-protection/
 */
import { isOwnHost, type Config } from "../core/config";
import { errorMessage } from "../core/util";
import { CfApiError, cfApi, type CfApi, type CfApiOptions } from "../integrations/cloudflare/api";

/** Only matches first seen this recently become leads. */
export const BP_RECENT_DAYS = 2;
/** Hard cap on Brand Protection leads per run. */
export const BP_MAX_LEADS = 25;
/** Matches read per query, newest first, in one call (Brand Protection calls count against the Intel quota). */
export const BP_MATCHES_PER_QUERY = 100;
/** A domain match that doesn't contain a pattern must be at most this many edits away from one. */
export const BP_MAX_EDIT_DISTANCE = 2;

export const BP_SKIPPED_NO_TAGS = "skipped: BRAND_PROTECTION_TAGS not set";
export const BP_SKIPPED_NO_TOKEN = "skipped: CF_API_TOKEN not configured";
export const BP_SKIPPED_FORBIDDEN = "skipped: CF_API_TOKEN needs Cloudforce One Read (Brand Protection v2)";

const DAY = 86_400;

export interface BrandIntake {
	/** Hosts to record as leads (at most BP_MAX_LEADS). */
	hosts: string[];
	/** Queries whose matches were read, as `domain:<tag>` or `logo:<tag>`. */
	read: string[];
	/** Configured tags with no query on the account (deleted, renamed or misspelled). */
	missing: string[];
	/** Queries whose matches could not be read. */
	errors: string[];
	/** Matches skipped because they carried no readable date. */
	undated: number;
	/** Domain matches skipped as not close to their query (no pattern in the name, edit distance > 2). */
	distant: number;
	/** Queries whose read came back full (BP_MATCHES_PER_QUERY matches): their older matches went unread. */
	truncated: string[];
}

/**
 * RFC 3339, RFC 1123 ("Wed, 02 Dec 2026 09:25:48 GMT") or "YYYY-MM-DD HH:MM:SS" → unix seconds,
 * or null. A date-time without a zone is local time to `Date.parse`; the API means UTC.
 */
export function parseApiTime(value: unknown): number | null {
	if (typeof value !== "string") return null;
	const v = value.trim();
	if (!v) return null;
	const zoneless = /^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(:\d{2}(\.\d+)?)?$/.test(v);
	const ms = Date.parse(zoneless ? `${v.replace(" ", "T")}Z` : v);
	return Number.isFinite(ms) ? Math.floor(ms / 1000) : null;
}

/** A plain DNS name (lowercase, no trailing dot, at least two labels), or null. */
export function normalizeHost(value: unknown): string | null {
	if (typeof value !== "string") return null;
	const h = value.trim().toLowerCase().replace(/\.$/, "");
	if (h.length > 253 || !/^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(h)) return null;
	return h;
}

/** Letters and digits only: `Automatic-Demo.com` → `automaticdemocom`. */
const compact = (s: string) => s.toLowerCase().replace(/[^a-z0-9]/g, "");

/**
 * Close enough to be a look-alike of this query: the host contains one of its patterns, or the
 * API's edit distance is small. A query without readable patterns relies on the distance alone.
 */
export function isCloseMatch(host: string, patterns: readonly string[], editDistance: unknown): boolean {
	const name = compact(host);
	if (patterns.some((p) => p.length >= 3 && name.includes(p))) return true;
	return typeof editDistance === "number" && Number.isFinite(editDistance) && editDistance >= 0 && editDistance <= BP_MAX_EDIT_DISTANCE;
}

const accessDenied = (err: unknown) => err instanceof CfApiError && (err.status === 401 || err.status === 403);

/** The hosts of recent, undismissed matches of the tagged queries. */
export async function collectBrandHosts(api: CfApi, cfg: Config, now: number): Promise<BrandIntake> {
	const tags = cfg.brandProtectionTags;
	const since = now - BP_RECENT_DAYS * DAY;
	const hosts = new Set<string>();
	const found = new Set<string>();
	const read: string[] = [];
	const errors: string[] = [];
	const truncated: string[] = [];
	let undated = 0;
	let distant = 0;
	let calls = 0;

	const consider = (domain: unknown, when: unknown, close: (host: string) => boolean = () => true) => {
		const host = normalizeHost(domain);
		if (!host || isOwnHost(cfg, host)) return;
		if (!close(host)) {
			distant++;
			return;
		}
		const t = parseApiTime(when);
		if (t === null) undated++;
		else if (t >= since) hosts.add(host);
	};
	/** `fetchMatches` reads one page and returns how many matches it held. */
	const readQuery = async (label: string, fetchMatches: () => Promise<number>) => {
		if (hosts.size >= BP_MAX_LEADS) return;
		calls++;
		try {
			if ((await fetchMatches()) >= BP_MATCHES_PER_QUERY) truncated.push(label);
			read.push(label);
		} catch (err) {
			if (accessDenied(err)) throw err;
			errors.push(`${label}: ${errorMessage(err)}`.slice(0, 300));
		}
	};

	for (const q of await api.brandDomainQueries()) {
		const tag = String(q.query_tag ?? "").trim().toLowerCase();
		if (!tags.has(tag)) continue;
		found.add(tag);
		const patterns = (q.parameters?.string_matches ?? []).map((s) => compact(String(s?.pattern ?? "")));
		await readQuery(`domain:${tag}`, async () => {
			const matches = await api.brandDomainMatches(q.query_id, BP_MATCHES_PER_QUERY);
			for (const m of matches) {
				if (m.dismissed !== true) consider(m.domain, m.first_seen, (host) => isCloseMatch(host, patterns, m.edit_distance));
			}
			return matches.length;
		});
	}
	for (const q of await api.brandLogoQueries()) {
		const tag = String(q.tag ?? "").trim().toLowerCase();
		if (!tags.has(tag)) continue;
		found.add(tag);
		await readQuery(`logo:${tag}`, async () => {
			const matches = await api.brandLogoMatches(q.id, BP_MATCHES_PER_QUERY);
			for (const m of matches) consider(m.domain, m.matched_at);
			return matches.length;
		});
	}

	if (calls > 0 && errors.length === calls) throw new Error(`every Brand Protection match read failed: ${errors.join("; ")}`);
	return { hosts: [...hosts].slice(0, BP_MAX_LEADS), read, missing: [...tags].filter((t) => !found.has(t)), errors, undated, distant, truncated };
}

/**
 * The body of the Workflow step "find brand protection hosts": a skip reason, or the intake.
 * Other errors are thrown, so the step retries.
 */
export async function findBrandHosts(env: Env, cfg: Config, now: number, apiOpts: CfApiOptions = {}): Promise<BrandIntake | string> {
	if (cfg.brandProtectionTags.size === 0) return BP_SKIPPED_NO_TAGS;
	const api = cfApi(env, apiOpts);
	if (!api) return BP_SKIPPED_NO_TOKEN;
	try {
		return await collectBrandHosts(api, cfg, now);
	} catch (err) {
		if (accessDenied(err)) return BP_SKIPPED_FORBIDDEN;
		throw err;
	}
}
