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
 * - Our own hosts are skipped: a canonical host, or a parent domain of one (a query for the
 *   site's own name matches the site's own apex).
 * - One call per tagged query. A failing query is reported in `errors` and the others still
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
/** Hard cap on Brand Protection leads per run, and on the matches read per query. */
export const BP_MAX_LEADS = 25;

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

const accessDenied = (err: unknown) => err instanceof CfApiError && (err.status === 401 || err.status === 403);

/** The hosts of recent, undismissed matches of the tagged queries. */
export async function collectBrandHosts(api: CfApi, cfg: Config, now: number): Promise<BrandIntake> {
	const tags = cfg.brandProtectionTags;
	const since = now - BP_RECENT_DAYS * DAY;
	const hosts = new Set<string>();
	const found = new Set<string>();
	const read: string[] = [];
	const errors: string[] = [];
	let undated = 0;
	let calls = 0;

	const consider = (domain: unknown, when: unknown) => {
		const host = normalizeHost(domain);
		if (!host || isOwnHost(cfg, host)) return;
		const t = parseApiTime(when);
		if (t === null) undated++;
		else if (t >= since) hosts.add(host);
	};
	const readQuery = async (label: string, fetchMatches: () => Promise<void>) => {
		if (hosts.size >= BP_MAX_LEADS) return;
		calls++;
		try {
			await fetchMatches();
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
		await readQuery(`domain:${tag}`, async () => {
			for (const m of await api.brandDomainMatches(q.query_id, BP_MAX_LEADS)) if (m.dismissed !== true) consider(m.domain, m.first_seen);
		});
	}
	for (const q of await api.brandLogoQueries()) {
		const tag = String(q.tag ?? "").trim().toLowerCase();
		if (!tags.has(tag)) continue;
		found.add(tag);
		await readQuery(`logo:${tag}`, async () => {
			for (const m of await api.brandLogoMatches(q.id, BP_MAX_LEADS)) consider(m.domain, m.matched_at);
		});
	}

	if (calls > 0 && errors.length === calls) throw new Error(`every Brand Protection match read failed: ${errors.join("; ")}`);
	return { hosts: [...hosts].slice(0, BP_MAX_LEADS), read, missing: [...tags].filter((t) => !found.has(t)), errors, undated };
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
