/**
 * The pending trap-flag digest (daily from MaintenanceWorkflow, or on demand from
 * POST /notify/flags): the most active pending flags, each annotated with how often its
 * IP reached the Worker and with an open case that already covers it, so approvers
 * don't decide the same IP twice.
 *
 * Activity comes from Workers Analytics Engine at send time, so every digest shows
 * current counts without a per-request D1 write. D1's `hits` counts only trap hits that
 * `TRAP_LIMITER` (2/min per IP) let through, which is why it alone can't rank flags.
 */
import type { Config } from "../core/config";
import { errorMessage, log, nowSec } from "../core/util";
import { canonicalIp } from "../identity/token";
import type { FlagNotice } from "../notify";
import { ipActivity, MAX_ACTIVITY_IPS, type IpActivity } from "../storage/analytics";
import { openCasesForIps, parseIndicator, topPendingFlags, type FlagRow } from "../storage/d1";

export interface FlagDigest {
	flags: FlagNotice[];
	/** All pending flags (the digest shows the top `limit`). */
	total: number;
	/** Shown flags whose IP is part of an open case. */
	inOpenCase: number;
	/** Days of Analytics Engine history behind each flag's `activity`; null when the lookup failed. */
	activityWindowDays: number | null;
}

/** Analytics Engine keeps 3 months of events. */
const MAX_WINDOW_DAYS = 90;

/** The IP of an `ip:` indicator, as stored (and as WAE's blob4 holds it); null for JA4 or junk. */
function ipOf(indicator: string): string | null {
	const p = parseIndicator(indicator);
	return p?.kind === "ip" && canonicalIp(p.value) !== null ? p.value : null;
}

/** A trap hit can reach D1 without its WAE event (best-effort) or WAE without D1 (rate-limited): take the larger. */
function trapHits(f: FlagRow, a: IpActivity | undefined): number {
	return Math.max(f.hits, a?.trapHits ?? 0);
}

/**
 * Most active first: trap hits, then other requests that reached the Worker, then the
 * newest activity. Ties keep D1's order (hits, then latest update), so the ranking
 * matches the old digest when WAE has nothing.
 */
export function rankByActivity(flags: FlagRow[], activity: Map<string, IpActivity>): FlagRow[] {
	const of = (f: FlagRow) => {
		const ip = ipOf(f.indicator);
		return ip ? activity.get(ip) : undefined;
	};
	return flags
		.map((f, i) => ({ f, i, a: of(f) }))
		.sort(
			(x, y) =>
				trapHits(y.f, y.a) - trapHits(x.f, x.a) ||
				(y.a ? y.a.pageViews + y.a.decoys : 0) - (x.a ? x.a.pageViews + x.a.decoys : 0) ||
				(y.a?.lastSeen ?? 0) - (x.a?.lastSeen ?? 0) ||
				x.i - y.i,
		)
		.map((x) => x.f);
}

export async function pendingFlagDigest(env: Env, cfg: Config, limit = 5): Promise<FlagDigest> {
	const { flags: candidates, total } = await topPendingFlags(env.DB, MAX_ACTIVITY_IPS);
	const windowDays = Math.min(cfg.pendingTtlDays, MAX_WINDOW_DAYS);
	const ips = candidates.map((f) => ipOf(f.indicator)).filter((ip): ip is string => ip !== null);

	let activity: Map<string, IpActivity> | null = null;
	try {
		activity = await ipActivity(env, ips, nowSec() - windowDays * 86_400);
	} catch (err) {
		// Analytics SQL has no local implementation, and a remote failure mustn't cost the digest.
		log("warn", "flag digest: activity lookup failed", { error: errorMessage(err) });
	}
	const shown = (activity ? rankByActivity(candidates, activity) : candidates).slice(0, limit);

	const open = new Map<string, { id: string; status: string }>();
	const shownIps = shown.map((f) => ipOf(f.indicator)).filter((ip): ip is string => ip !== null);
	// Newest case first: keep the first (newest) per IP.
	for (const c of await openCasesForIps(env.DB, shownIps)) if (!open.has(c.ip)) open.set(c.ip, { id: c.case_id, status: c.status });

	const notices = shown.map((f): FlagNotice => {
		const ip = ipOf(f.indicator);
		const openCase = ip ? open.get(ip) : undefined;
		const a = activity && ip ? activity.get(ip) : undefined;
		return {
			indicator: f.indicator,
			reason: f.reason,
			hits: f.hits,
			createdAt: f.created_at,
			...(activity && ip
				? { activity: { trapHits: trapHits(f, a), pageViews: a?.pageViews ?? 0, decoys: a?.decoys ?? 0, lastSeen: a?.lastSeen ?? null } }
				: {}),
			...(openCase ? { openCase } : {}),
		};
	});
	return { flags: notices, total, inOpenCase: notices.filter((n) => n.openCase).length, activityWindowDays: activity ? windowDays : null };
}
