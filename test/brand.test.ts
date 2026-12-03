/**
 * Brand Protection intake (src/workflows/brand.ts) against the real CfApi client, with only the
 * outbound API mocked at `globalThis.fetch`. The fake account answers like the v2 (Cloudforce One)
 * API did on 2026-12-03, and its legacy v1 store still lists a query that was deleted in the
 * dashboard: reading v1 is the bug these tests guard against. Hosts are fictional (`.example`).
 */
import { introspectWorkflowInstance } from "cloudflare:test";
import { env } from "cloudflare:workers";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { isOwnHost, loadConfig } from "../src/core/config";
import { listLeads } from "../src/storage/d1";
import {
	BP_SKIPPED_FORBIDDEN,
	BP_SKIPPED_NO_TAGS,
	BP_SKIPPED_NO_TOKEN,
	findBrandHosts,
	isCloseMatch,
	normalizeHost,
	parseApiTime,
	type BrandIntake,
} from "../src/workflows/brand";

const ACCOUNT = "test-account";
const API = `https://api.cloudflare.com/client/v4/accounts/${ACCOUNT}`;
const V2 = "/cloudforce-one/v2/brand-protection";
const NOW = Date.parse("2026-12-03T08:00:00Z") / 1000;
const HOUR_AGO = "2026-12-03T07:00:00.000Z";
/** Instant retries: the client's real retry loop still runs. */
const API_OPTS = { sleep: async () => {} };

type Matches = Record<string, unknown>[] | number;

interface FakeAccount {
	domainQueries: Record<string, unknown>[];
	domainMatches: Record<number, Matches>;
	logoQueries?: Record<string, unknown>[];
	logoMatches?: Record<number, Matches>;
	/** Answer every request with this status (a token without Cloudforce One Read gets 403). */
	status?: number;
	/** Return dismissed domain matches whatever `include_dismissed` says. */
	ignoreDismissedFilter?: boolean;
}

const domainQuery = (id: number, tag: string, pattern = tag) => ({
	query_id: id,
	query_tag: tag,
	scan: false,
	parameters: { string_matches: [{ pattern }] },
	created: "2026-12-03T08:01:54.336Z",
	updated: "2026-12-03T08:01:54.336Z",
});

/** A v2 domain match, shaped like a live single-query answer. */
const domainMatch = (domain: string, firstSeen: string | null = HOUR_AGO, dismissed = false, editDistance: number | null = 1) => ({
	id: Math.floor(Math.random() * 1e9),
	domain,
	first_seen: firstSeen,
	public_scans: null,
	scan_status: null,
	scan_submission_id: null,
	source: "domain_lookback",
	dismissed,
	registrar: null,
	quality: "high",
	match_category: "typosquat",
	ai_verdict: "confirmed",
	edit_distance: editDistance,
});

const logoMatch = (domain: string | null, matchedAt: string | null) => ({
	id: 1001,
	query_id: 7,
	url_scan_id: null,
	similarity_score: 0.95,
	matched_at: matchedAt,
	domain,
	registrar: null,
});

/** The account as the dashboard shows it: the demo query, plus queries for other brands and people. */
function account(firstSeen = HOUR_AGO): FakeAccount {
	return {
		domainQueries: [domainQuery(101, "honeypot-demo", "automatic-demo"), domainQuery(202, "OtherBrand", "otherbrand")],
		domainMatches: {
			101: [domainMatch("automatic-demo-shop.example", firstSeen)],
			202: [domainMatch("otherbrand-login.example", firstSeen)],
		},
		logoQueries: [{ id: 1, tag: "SomeoneElsesLogo", r2_path: "x.png", similarity_threshold: 0.9, uploaded_at: "2025-12-23 03:43:49" }],
		logoMatches: { 1: [logoMatch("uses-their-logo.example", "2026-12-03 04:14:10")] },
	};
}

interface Recorded {
	requests: URL[];
	unexpected: string[];
}

/** Serve `acct` at the Cloudflare API; anything else is recorded as unexpected and answered 404. */
function fakeApi(acct: FakeAccount): Recorded {
	const rec: Recorded = { requests: [], unexpected: [] };
	vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
		const url = new URL(input instanceof Request ? input.url : String(input));
		rec.requests.push(url);
		const method = init?.method ?? "GET";
		const ok = (result: unknown) => Response.json({ success: true, errors: [], messages: [], result });
		if (method !== "GET" || !url.href.startsWith(`${API}/`)) {
			rec.unexpected.push(`${method} ${url.href}`);
			return Response.json({ success: false, errors: [{ code: 7003, message: "No route" }] }, { status: 404 });
		}
		if (acct.status) return Response.json({ success: false, errors: [{ code: 10000, message: "Authentication error" }] }, { status: acct.status });
		const matches = (table: Record<number, Matches> | undefined, excludeDismissed: boolean) => {
			const v = table?.[Number(url.searchParams.get("query_id"))] ?? [];
			if (typeof v === "number") return new Response(`error code: ${v}`, { status: v });
			const list = excludeDismissed ? v.filter((m) => m.dismissed !== true) : v;
			// Like the API: one page of `limit` matches from `offset`, with the total.
			const offset = Number(url.searchParams.get("offset") ?? 0);
			const limit = Number(url.searchParams.get("limit") ?? 100);
			return ok({ matches: list.slice(offset, offset + limit), total: list.length });
		};
		switch (url.pathname.slice(`/client/v4/accounts/${ACCOUNT}`.length)) {
			case `${V2}/domain/queries`:
				return ok(acct.domainQueries);
			case `${V2}/domain/matches`:
				// Like the API: dismissed matches are included unless include_dismissed=false.
				return matches(acct.domainMatches, !acct.ignoreDismissedFilter && url.searchParams.get("include_dismissed") === "false");
			case `${V2}/logo/queries`:
				return ok(acct.logoQueries ?? []);
			case `${V2}/logo/matches`:
				return matches(acct.logoMatches, false);
			// The legacy v1 store: it still lists a query deleted in the dashboard, with fresh matches.
			case "/brand-protection/queries":
				return ok([{ query_id: 909, query_tag: "honeypot-demo", scan: true, parameters: { string_matches: [{ pattern: "deleted", max_edit_distance: 1 }] } }]);
			case "/brand-protection/matches":
				return ok({ matches: [{ domain: "deleted-query-match.example", first_seen: new Date(Date.now() - 3_600_000).toUTCString() }], total: 1 });
			case "/brand-protection/logos":
				return ok([]);
		}
		rec.unexpected.push(`${method} ${url.href}`);
		return Response.json({ success: false, errors: [{ code: 7003, message: "No route" }] }, { status: 404 });
	});
	return rec;
}

const tokenEnv = (vars: Partial<Record<keyof Env, string>> = {}) => ({ ...env, CF_API_TOKEN: "test-token", ACCOUNT_ID: ACCOUNT, ...vars }) as Env;

async function intake(acct: FakeAccount, vars: Partial<Record<keyof Env, string>> = {}): Promise<{ out: BrandIntake; rec: Recorded }> {
	const rec = fakeApi(acct);
	const e = tokenEnv(vars);
	const out = await findBrandHosts(e, loadConfig(e), NOW, API_OPTS);
	if (typeof out === "string") throw new Error(`unexpected skip: ${out}`);
	return { out, rec };
}

const paths = (rec: Recorded) => rec.requests.map((u) => u.pathname.replace(`/client/v4/accounts/${ACCOUNT}`, ""));

afterEach(() => {
	vi.restoreAllMocks();
});

describe("Brand Protection intake: which queries", () => {
	it("reads only the tagged demo query through the v2 API, never the legacy v1 store", async () => {
		const { out, rec } = await intake(account());
		expect(out).toEqual({ hosts: ["automatic-demo-shop.example"], read: ["domain:honeypot-demo"], missing: [], errors: [], undated: 0, distant: 0, truncated: [] });
		expect(rec.unexpected).toEqual([]);
		expect(paths(rec).filter((p) => !p.startsWith(V2))).toEqual([]);
		// Other brands' and people's queries are listed, but their matches are never even requested.
		expect(rec.requests.filter((u) => u.pathname.endsWith("/matches")).map((u) => u.searchParams.get("query_id"))).toEqual(["101"]);
	});

	it("a query deleted in the dashboard produces nothing; the tag is reported missing", async () => {
		const acct = account();
		acct.domainQueries = acct.domainQueries.filter((q) => q.query_tag !== "honeypot-demo");
		const { out, rec } = await intake(acct);
		expect(out).toEqual({ hosts: [], read: [], missing: ["honeypot-demo"], errors: [], undated: 0, distant: 0, truncated: [] });
		expect(rec.unexpected).toEqual([]);
		// Positive control: the same account with the query present yields its match.
		expect((await intake(account())).out.hosts).toEqual(["automatic-demo-shop.example"]);
	});

	it("tags match case-insensitively and cover logo queries too", async () => {
		const { out } = await intake(account(), { BRAND_PROTECTION_TAGS: "HONEYPOT-DEMO, someoneelseslogo" });
		expect(out.read).toEqual(["domain:honeypot-demo", "logo:someoneelseslogo"]);
		expect([...out.hosts].sort()).toEqual(["automatic-demo-shop.example", "uses-their-logo.example"]);
	});

	it("skips without any API call when no tag is configured, or without a token", async () => {
		const rec = fakeApi(account());
		const noTags = tokenEnv({ BRAND_PROTECTION_TAGS: "" });
		expect(await findBrandHosts(noTags, loadConfig(noTags), NOW, API_OPTS)).toBe(BP_SKIPPED_NO_TAGS);
		const noToken = { ...env, CF_API_TOKEN: undefined } as Env;
		expect(await findBrandHosts(noToken, loadConfig(noToken), NOW, API_OPTS)).toBe(BP_SKIPPED_NO_TOKEN);
		expect(rec.requests).toEqual([]);
	});

	it("a token without Cloudforce One Read is reported once, not retried", async () => {
		const rec = fakeApi({ ...account(), status: 403 });
		const e = tokenEnv();
		expect(await findBrandHosts(e, loadConfig(e), NOW, API_OPTS)).toBe(BP_SKIPPED_FORBIDDEN);
		expect(rec.requests).toHaveLength(1);
	});
});

describe("Brand Protection intake: which matches", () => {
	it("asks for undismissed matches only, newest first, and skips any dismissed match the API still returns", async () => {
		const acct = account();
		acct.domainMatches[101] = [domainMatch("dismissed-in-dashboard.example", HOUR_AGO, true), domainMatch("automatic-demo-shop.example")];
		const { out, rec } = await intake(acct);
		expect(out.hosts).toEqual(["automatic-demo-shop.example"]);
		const req = rec.requests.find((u) => u.pathname.endsWith(`${V2}/domain/matches`));
		expect(Object.fromEntries(req?.searchParams ?? [])).toMatchObject({ query_id: "101", include_dismissed: "false", orderBy: "first_seen", order: "desc" });
	});

	it("a dismissed match is skipped even if the API returns it anyway", async () => {
		const acct = { ...account(), ignoreDismissedFilter: true };
		acct.domainMatches[101] = [domainMatch("dismissed-in-dashboard.example", HOUR_AGO, true), domainMatch("automatic-demo-shop.example")];
		const { out } = await intake(acct);
		expect(out.hosts).toEqual(["automatic-demo-shop.example"]);
	});

	it("takes only matches from the last 2 days; a match without a readable date is skipped, not treated as new", async () => {
		const acct = account();
		acct.domainMatches[101] = [
			domainMatch("fresh.example", HOUR_AGO),
			domainMatch("rfc1123.example", "Thu, 03 Dec 2026 06:00:00 GMT"),
			domainMatch("three-days-old.example", "2026-11-30T07:59:59.000Z"),
			domainMatch("undated.example", null),
			domainMatch("garbage-date.example", "soon"),
		];
		const { out } = await intake(acct);
		expect([...out.hosts].sort()).toEqual(["fresh.example", "rfc1123.example"]);
		expect(out.undated).toBe(2);
	});

	it("reads a logo match's zoneless matched_at as UTC", async () => {
		const acct = account();
		// Just over and just under 2 days before NOW, in UTC. (Workers run in UTC, but the parse
		// doesn't rely on it: to Date.parse, a date-time without a zone is local time.)
		acct.logoMatches = { 1: [logoMatch("old-logo.example", "2026-12-01 07:59:00"), logoMatch("new-logo.example", "2026-12-01 08:01:00"), logoMatch(null, "2026-12-03 07:00:00")] };
		const { out } = await intake(acct, { BRAND_PROTECTION_TAGS: "someoneelseslogo" });
		expect(out.hosts).toEqual(["new-logo.example"]);
	});

	it("skips our own hosts: the canonical host and its parent domain", async () => {
		const acct = account();
		acct.domainMatches[101] = [
			domainMatch("automatic-demo.com"),
			domainMatch("honeypot.automatic-demo.com"),
			domainMatch("Automatic-Demo.com."),
			domainMatch("automatic-demo.com.example"),
		];
		const { out } = await intake(acct);
		expect(out.hosts).toEqual(["automatic-demo.com.example"]);
	});

	it("one failing query doesn't lose the others; when every query fails, the step retries", async () => {
		const acct = account();
		acct.domainMatches[202] = 504;
		const { out } = await intake(acct, { BRAND_PROTECTION_TAGS: "honeypot-demo,otherbrand" });
		expect(out.hosts).toEqual(["automatic-demo-shop.example"]);
		expect(out.read).toEqual(["domain:honeypot-demo"]);
		expect(out.errors).toHaveLength(1);
		expect(out.errors[0]).toMatch(/^domain:otherbrand: .*504/);

		acct.domainMatches[101] = 504;
		const rec = fakeApi(acct);
		const e = tokenEnv({ BRAND_PROTECTION_TAGS: "honeypot-demo,otherbrand" });
		await expect(findBrandHosts(e, loadConfig(e), NOW, API_OPTS)).rejects.toThrow(/every Brand Protection match read failed/);
		// GETs are retried by the client before giving up (4 attempts each).
		expect(rec.requests.filter((u) => u.pathname.endsWith("/matches"))).toHaveLength(8);
	});

	it("only matches close to the query count: a pattern in the name, or a small edit distance", async () => {
		const acct = account();
		acct.domainMatches[101] = [
			// Shaped like the demo query's first look-back: generic words of the pattern, all rated high quality.
			domainMatch("checkout-demo-5o3.example", HOUR_AGO, false, 12),
			domainMatch("automaticai.example", HOUR_AGO, false, 4),
			domainMatch("automatio.example", HOUR_AGO, false, 4),
			domainMatch("no-distance.example", HOUR_AGO, false, null),
			// Close: the pattern in the name (hyphens and dots ignored), or a typo or homoglyph.
			domainMatch("automatic-demo-shop.example", HOUR_AGO, false, 5),
			domainMatch("automaticdemo.example", HOUR_AGO, false, 9),
			domainMatch("automatic-dem0.example", HOUR_AGO, false, 1),
			domainMatch("autornatic-demo.example", HOUR_AGO, false, 2),
		];
		const { out } = await intake(acct);
		expect([...out.hosts].sort()).toEqual(["automatic-dem0.example", "automatic-demo-shop.example", "automaticdemo.example", "autornatic-demo.example"]);
		expect(out.distant).toBe(4);
	});

	it("a query without readable patterns relies on the edit distance alone", async () => {
		const acct = account();
		acct.domainQueries[0] = { ...domainQuery(101, "honeypot-demo"), parameters: null };
		acct.domainMatches[101] = [domainMatch("automatic-demo-shop.example", HOUR_AGO, false, 5), domainMatch("automatic-dem0.example", HOUR_AGO, false, 1)];
		const { out } = await intake(acct);
		expect(out.hosts).toEqual(["automatic-dem0.example"]);
		expect(out.distant).toBe(1);
	});

	it("noise doesn't crowd out a close match: one call reads 100 matches, a full page is reported", async () => {
		const acct = account();
		// Shaped like the demo query on its first day: 33 undismissed look-back matches, all noise,
		// newest first. A close match ranked behind them must still be read.
		const noise = (n: number) => Array.from({ length: n }, (_, i) => domainMatch(`checkout-demo-${i}.example`, HOUR_AGO, false, 4 + (i % 10)));
		acct.domainMatches[101] = [...noise(33), domainMatch("automatic-demo-shop.example", HOUR_AGO, false, 5)];
		const { out, rec } = await intake(acct);
		expect(out.hosts).toEqual(["automatic-demo-shop.example"]);
		expect(out.distant).toBe(33);
		expect(out.truncated).toEqual([]);
		expect(rec.requests.filter((u) => u.pathname.endsWith(`${V2}/domain/matches`))).toHaveLength(1);

		// A page that comes back full may have left matches unread: the summary says so.
		acct.domainMatches[101] = noise(150);
		const full = await intake(acct);
		expect(full.out).toMatchObject({ hosts: [], distant: 100, truncated: ["domain:honeypot-demo"] });
	});

	it("caps the hosts per run", async () => {
		const acct = account();
		acct.domainMatches[101] = Array.from({ length: 40 }, (_, i) => domainMatch(`look-alike-${i}.example`));
		const { out } = await intake(acct);
		expect(out.hosts).toHaveLength(25);
	});
});

describe("Brand Protection helpers", () => {
	it("parseApiTime reads the formats the API uses, as UTC", () => {
		const t = Date.parse("2026-12-03T04:14:10Z") / 1000;
		expect(parseApiTime("2026-12-03 04:14:10")).toBe(t);
		expect(parseApiTime("2026-12-03T04:14:10.000Z")).toBe(t);
		expect(parseApiTime("Thu, 03 Dec 2026 04:14:10 GMT")).toBe(t);
		for (const bad of [null, undefined, "", "  ", "soon", 1764735250]) expect(parseApiTime(bad)).toBeNull();
	});

	it("normalizeHost accepts DNS names only", () => {
		expect(normalizeHost(" Look-Alike.Example. ")).toBe("look-alike.example");
		expect(normalizeHost("xn--80ak6aa92e.example")).toBe("xn--80ak6aa92e.example");
		for (const bad of [null, "localhost", "https://x.example/", "a b.example", "x..example", `${"a".repeat(250)}.example`]) expect(normalizeHost(bad)).toBeNull();
	});

	it("isCloseMatch: patterns of 3+ characters in the name, or an edit distance of 0-2", () => {
		expect(isCloseMatch("shop.automatic-demo.example", ["automaticdemo"], null)).toBe(true);
		expect(isCloseMatch("automatic-dem0.example", ["automaticdemo"], 2)).toBe(true);
		expect(isCloseMatch("automatic-dem00.example", ["automaticdemo"], 3)).toBe(false);
		expect(isCloseMatch("ab-shop.example", ["ab", ""], 9)).toBe(false);
		for (const bad of [null, undefined, Number.NaN, -1, "1"]) expect(isCloseMatch("x.example", ["automaticdemo"], bad)).toBe(false);
	});

	it("isOwnHost: canonical hosts and their parent domains only", () => {
		const cfg = loadConfig(env);
		expect(isOwnHost(cfg, "honeypot.automatic-demo.com")).toBe(true);
		expect(isOwnHost(cfg, "AUTOMATIC-DEMO.COM")).toBe(true);
		expect(isOwnHost(cfg, "other.automatic-demo.com")).toBe(false);
		expect(isOwnHost(cfg, "automatic-demo.com.example")).toBe(false);
		expect(isOwnHost(cfg, "notautomatic-demo.com")).toBe(false);
	});
});

describe("MaintenanceWorkflow: Brand Protection leads", () => {
	const vars = env as unknown as Record<string, unknown>;
	beforeEach(async () => {
		await env.DB.prepare("DELETE FROM leads").run();
	});
	afterEach(() => {
		delete vars.CF_API_TOKEN;
		delete vars.ACCOUNT_ID;
	});

	it("end to end: only the demo query's matches become leads; deleted queries, other brands and v1 never count", async () => {
		// The Workflow reads the same env object: give it a token for this test only.
		vars.CF_API_TOKEN = "test-token";
		vars.ACCOUNT_ID = ACCOUNT;
		const rec = fakeApi(account(new Date(Date.now() - 3_600_000).toISOString()));
		await using instance = await introspectWorkflowInstance(env.MAINTENANCE, "maint-brand-e2e");
		await instance.modify(async (m) => {
			await m.disableSleeps();
			await m.disableRetryDelays();
			await m.mockStepResult({ name: "find foreign referer hosts" }, []);
		});
		await env.MAINTENANCE.create({ id: "maint-brand-e2e" });
		await instance.waitForStatus("complete");
		const leads = await listLeads(env.DB, null);
		expect(leads.map((l) => [l.host, l.source, l.status])).toEqual([["automatic-demo-shop.example", "brand_protection", "pending"]]);
		expect(paths(rec).filter((p) => !p.startsWith(V2))).toEqual([]);
		expect(rec.unexpected).toEqual([]);
		const out = (await instance.getOutput()) as { brandLeads: unknown; brandProtection: unknown };
		expect(out.brandLeads).toBe(1);
		expect(out.brandProtection).toEqual({ read: ["domain:honeypot-demo"], missing: [], errors: [], undated: 0, distant: 0, truncated: [] });
	});

	it("records each host as a pending brand_protection lead, one step per host; one failing host doesn't stop the others", async () => {
		const found: BrandIntake = { hosts: ["bp-a.example", "bp-b.example", "bp-c.example"], read: ["domain:honeypot-demo"], missing: [], errors: [], undated: 0, distant: 0, truncated: [] };
		await using instance = await introspectWorkflowInstance(env.MAINTENANCE, "maint-brand");
		await instance.modify(async (m) => {
			await m.disableSleeps();
			await m.disableRetryDelays();
			await m.mockStepResult({ name: "find foreign referer hosts" }, []);
			await m.mockStepResult({ name: "find brand protection hosts" }, found);
			await m.mockStepError({ name: "brand lead #2: bp-b.example" }, new Error("d1 down (test)"));
		});
		await env.MAINTENANCE.create({ id: "maint-brand" });
		await instance.waitForStatus("complete");
		const out = (await instance.getOutput()) as { brandLeads: number; brandProtection: unknown };
		expect(out.brandLeads).toBe(2);
		expect(out.brandProtection).toEqual({ read: ["domain:honeypot-demo"], missing: [], errors: [], undated: 0, distant: 0, truncated: [] });
		const leads = await listLeads(env.DB, "pending");
		expect(leads.map((l) => l.host).sort()).toEqual(["bp-a.example", "bp-c.example"]);
		expect(leads.every((l) => l.source === "brand_protection")).toBe(true);
	});
});
