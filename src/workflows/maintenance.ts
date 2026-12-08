/**
 * MaintenanceWorkflow: runs daily via the Workflow `schedules` binding option
 * (and on demand via POST /__hp/maintenance/run).
 *
 *   expire flags: remove expired blocks from the WAF list FIRST, then delete the rows;
 *     every other expired row (pending, rejected, decoys) is deleted in bounded chunks
 *   · reconcile the WAF list with active block flags (safety net)
 *   · purge stale leads
 *   · foreign-Referer hosts (WAE) → pending leads (one step per host)
 *   · Brand Protection matches of the tagged queries → pending leads (brand.ts: v2 API, recent only,
 *     capped, one step per host)
 *   · pending-flag digest (an IP that is also in an open case says so: decide it there)
 *
 * It never enforces anything new: it only creates PENDING leads for a human, and the
 * reconcile step only re-applies blocks a human already approved.
 */
import { WorkflowEntrypoint, type WorkflowEvent, type WorkflowStep } from "cloudflare:workers";
import { isCanonicalHost, loadConfig } from "../core/config";
import { reconcileWafList, removeBlocksFromWafDetailed, type WafRemoval } from "../approvals/enforce";
import { pendingFlagDigest } from "../approvals/digest";
import { recordLead } from "../approvals/leads";
import { notifySafe } from "../notify";
import { topForeignHosts } from "../storage/analytics";
import {
	deleteExpiredFlags,
	deleteStaleExpiredFlags,
	indicatorFor,
	listExpiredBlockFlags,
	parseIndicator,
	purgeStaleLeads,
	STALE_DELETE_CHUNK,
} from "../storage/d1";
import { errorMessage, hostMatchesSuffix, log, nowSec } from "../core/util";
import { findBrandHosts, type BrandIntake } from "./brand";

const DAY = 86_400;
/** Hard cap on foreign-Referer leads per run. */
const REFERER_MAX_LEADS = 50;
/** Expired active blocks handled per run (each needs a WAF list lookup); the rest wait for the next run. */
const EXPIRE_BATCH = 1000;
/**
 * Steps of STALE_DELETE_CHUNK rows each for expired rows without a list item: up to 100,000 per
 * run. A distributed trap crawl can add 30 pending flags a minute per location (TRAP_GLOBAL_LIMITER),
 * far more than a fixed daily batch, so this must outpace it or the table grows without bound.
 */
const STALE_DELETE_MAX_STEPS = 100;
/** Bulk operations can queue behind each other; Workflow steps can afford to wait. */
const STEP_POLL_MS = 60_000;

/** Step names must be unique and at most 256 characters; the index keeps them unique. */
const leadStepName = (kind: string, i: number, host: string) => `${kind} lead #${i + 1}: ${host}`.slice(0, 256);

export class MaintenanceWorkflow extends WorkflowEntrypoint<Env, unknown> {
	override async run(_event: Readonly<WorkflowEvent<unknown>>, step: WorkflowStep): Promise<unknown> {
		const env = this.env;
		const cfg = loadConfig(env);

		// 1. Expired active IP blocks (the only rows with a WAF list item). Read only; `now` is fixed
		//    here so every later expiry step, the stale deletes included, acts on the same cut-off.
		const expired = await step.do("find expired flags", async () => {
			const now = nowSec();
			const rows = await listExpiredBlockFlags(env.DB, now, EXPIRE_BATCH);
			const blockIps = rows.map((r) => parseIndicator(r.indicator)?.value ?? "").filter(Boolean);
			return { now, indicators: rows.map((r) => r.indicator), blockIps };
		});

		// 2. Remove their WAF list items BEFORE deleting the rows. Failures throw so the step
		//    retries; on the final attempt the per-IP result is returned instead, and the rows of
		//    IPs that still failed are kept so the next daily run retries them.
		let wafRemoval: WafRemoval = { status: "not_applicable", removed: [], failed: [] };
		if (expired.blockIps.length > 0) {
			wafRemoval = await step
				.do("remove expired WAF list items", { retries: { limit: 3, delay: "30 seconds", backoff: "exponential" } }, async (ctx) => {
					const r = await removeBlocksFromWafDetailed(env, cfg, expired.blockIps, { pollBudgetMs: STEP_POLL_MS, retryBudgetMs: STEP_POLL_MS });
					const finalAttempt = ctx.attempt > (ctx.config.retries?.limit ?? 0);
					if (r.failed.length > 0 && !finalAttempt) throw new Error(`waf removal failed for ${r.failed.length} ip(s): ${r.error ?? "unknown error"}`);
					return r;
				})
				.catch((err: unknown): WafRemoval => {
					log("error", "maintenance: waf removal step failed; keeping expired block rows", { error: errorMessage(err) });
					return { status: "error", removed: [], failed: expired.blockIps, error: errorMessage(err) };
				});
		}

		// 3. Delete the expired block rows, except those whose list item could not be removed.
		const blocks = await step.do("delete expired flags", async () => {
			const keep = new Set(wafRemoval.failed.map((ip) => indicatorFor("ip", ip)));
			const deletable = expired.indicators.filter((i) => !keep.has(i));
			return { deleted: await deleteExpiredFlags(env.DB, deletable, expired.now), kept: keep.size };
		});

		// 3b. Every other expired row has no list item: delete it in bounded chunks, one step each
		//     (idempotent, so a retried step just deletes the next chunk), until a chunk comes back short.
		let staleDeleted = 0;
		for (let i = 0; i < STALE_DELETE_MAX_STEPS; i++) {
			const n = await step.do(`delete stale flags #${i + 1}`, async () => deleteStaleExpiredFlags(env.DB, expired.now, STALE_DELETE_CHUNK));
			staleDeleted += n;
			if (n < STALE_DELETE_CHUNK) break;
		}
		const purged = { deleted: blocks.deleted + staleDeleted, kept: blocks.kept };

		// 4. Safety net: list items without an active block flag are removed; missing active blocks are re-added.
		const reconcile = await step
			.do("reconcile WAF list", { retries: { limit: 2, delay: "1 minute", backoff: "exponential" }, timeout: "10 minutes" }, async () => {
				const r = await reconcileWafList(env, cfg, { pollBudgetMs: STEP_POLL_MS, retryBudgetMs: STEP_POLL_MS });
				return { status: r.status, listed: r.listed, truncated: r.truncated, removed: r.removed.length, added: r.added.length, waf: r.waf };
			})
			.catch((err: unknown) => `error: ${errorMessage(err)}`);

		const staleLeads = await step.do("purge stale leads", async () => purgeStaleLeads(env.DB, cfg.pendingTtlDays));

		// 5. Foreign Referers → leads, one step per host (a failure never re-runs other hosts' upserts or notifications).
		const refererHosts = await step.do("find foreign referer hosts", async () => {
			try {
				const hosts = await topForeignHosts(env, nowSec() - 2 * DAY);
				return hosts
					.map((h) => h.host)
					.filter((host) => !isCanonicalHost(cfg, host) && !hostMatchesSuffix(host, cfg.refererIgnore))
					.slice(0, REFERER_MAX_LEADS);
			} catch (err) {
				log("warn", "hotlink aggregation failed", { error: errorMessage(err) });
				return [];
			}
		});
		let hotlinkLeads = 0;
		for (const [i, host] of refererHosts.entries()) {
			const ok = await step
				.do(leadStepName("referer", i, host), { retries: { limit: 2, delay: "10 seconds", backoff: "exponential" } }, async () => {
					await recordLead(env, cfg, { host, sampleUrl: `https://${host}/`, source: "referer", tokenRay: null });
					return true;
				})
				.catch((err: unknown) => {
					log("error", "maintenance: referer lead failed", { host, error: errorMessage(err) });
					return false;
				});
			if (ok) hotlinkLeads++;
		}

		// 6. Brand Protection → leads (brand.ts): one step reads the tagged queries' recent matches,
		//    then one step per host. A skip or a failure is recorded in the summary, never fatal.
		const brand = await step
			.do("find brand protection hosts", { retries: { limit: 2, delay: "30 seconds", backoff: "exponential" } }, async (): Promise<BrandIntake | string> =>
				findBrandHosts(env, cfg, nowSec()),
			)
			.catch((err: unknown) => `error: ${errorMessage(err)}`);
		let brandLeads: number | string = typeof brand === "string" ? brand : 0;
		if (typeof brand !== "string") {
			let n = 0;
			for (const [i, host] of brand.hosts.entries()) {
				const ok = await step
					.do(leadStepName("brand", i, host), { retries: { limit: 2, delay: "10 seconds", backoff: "exponential" } }, async () => {
						await recordLead(env, cfg, { host, sampleUrl: `https://${host}/`, source: "brand_protection", tokenRay: null });
						return true;
					})
					.catch((err: unknown) => {
						log("error", "maintenance: brand protection lead failed", { host, error: errorMessage(err) });
						return false;
					});
				if (ok) n++;
			}
			brandLeads = n;
		}

		// One digest per run for trap flags (could be many): the 5 most active (Analytics Engine
		// counts read now, so each digest is current) with per-flag buttons, each annotated when
		// an open case already covers its IP.
		const flagDigest = await step.do("pending flags digest", async () => {
			const { flags, total, inOpenCase, activityWindowDays } = await pendingFlagDigest(env, cfg, 5);
			if (total === 0) return "none pending";
			const ref = await notifySafe(env, cfg, "flags", (n) => n.notifyFlags(flags, total, activityWindowDays), { rateLimit: false });
			const counts = `${total} pending${inOpenCase ? `, ${inOpenCase} also in an open case` : ""}`;
			return ref ? `sent (${counts})` : `not sent (${counts}; notifier disabled?)`;
		});

		const summary = {
			expiredFlags: expired.indicators.length + staleDeleted,
			expiredBlockedIps: expired.blockIps.length,
			wafRemoval: { status: wafRemoval.status, removed: wafRemoval.removed.length, failed: wafRemoval.failed.length },
			purged,
			reconcile,
			staleLeads,
			hotlinkLeads,
			brandLeads,
			brandProtection: typeof brand === "string" ? null : { read: brand.read, missing: brand.missing, errors: brand.errors, undated: brand.undated, distant: brand.distant, truncated: brand.truncated },
			flagDigest,
		};
		log("info", "maintenance complete", summary);
		return summary;
	}
}
