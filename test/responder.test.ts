import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { execFile, spawn } from "node:child_process";
import { createHmac } from "node:crypto";
import { chmod, mkdir, mkdtemp, readFile, readdir, rm, stat, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { loadState, saveState, serve, type Serving } from "../src/cli.ts";
import { NOTICE_REMEMBER_MS, NOTICE_TYPES, TOLD_MAX, bars, commandEnv, drain, keyOf, newMemory, newNoticeMemory, noticeArgv, noticeStep, plan, readConfig, readState, readWebhook, reportOrigin, verifySignature, writeState, type Config, type Memory, type Notice } from "../src/responder.ts";

// Made up, like every other secret in this file.
const SECRET = "made-up-webhook-secret";
const KEY = "made-up-api-key";
const INCIDENT = "swi_AbCdEfGhIj0123456789";
const OTHER_INCIDENT = "swi_BBBBBBBBBBBBBBBBBBBB";
const user = (name: string): string => `arn:aws:iam::111122223333:user/${name}`;
const USER = user("svc-reports");
const HOUR = 3_600_000;
const sign = (body: string, t = Math.floor(Date.now() / 1000), secret = SECRET): string => `t=${t},v1=${createHmac("sha256", secret).update(`${t}.${body}`).digest("hex")}`;

const config = (over: Record<string, unknown> = {}): Config => {
  const c = readConfig({
    dry_run: false,
    rules: [
      { name: "quarantine an IAM user", action: "revoke_identity", match: "arn:aws:iam::\\d{12}:user/([A-Za-z0-9+=,.@_-]{1,64})", run: ["aws", "iam", "put-user-policy", "--user-name", "{1}", "--policy-name", "overwing-quarantine", "--policy-document", "file://deny-all.json"] },
      { name: "block an address", action: "block_source", match: "ip:(\\d{1,3}(?:\\.\\d{1,3}){3})", run: ["/usr/local/bin/block-ip", "{1}/32", "--reason={target}"] },
    ],
    ...over,
  });
  if (!c.ok) throw new Error(c.error);
  return c.value;
};

const webhook = (over: Record<string, unknown> = {}, response: unknown = undefined): Record<string, unknown> => ({
  type: "swarm.incident.opened",
  created_at: new Date().toISOString(),
  data: {
    id: INCIDENT,
    status: "open",
    severity: "critical",
    title: "Sweep + Decoy touched on s3://acme",
    detectors: ["sweep", "decoy_touch"],
    surfaces: ["s3://acme"],
    actors: ["arn:aws:iam::111122223333:user/svc-reports"],
    recommended_actions: [],
    response: response ?? {
      requested: true,
      actions: [
        { action: "revoke_identity", surface: null, actors: ["arn:aws:iam::111122223333:user/svc-reports"], reason: "stolen" },
        { action: "block_source", surface: null, actors: ["ip:203.0.113.7"], reason: "tried a decoy key" },
        { action: "rotate_secrets", surface: "ci-secrets", reason: "decoy key tried" },
      ],
      report_to: `https://overwing.ai/api/v1/swarm/incidents/${INCIDENT}/responses`,
    },
    url: `https://overwing.ai/dashboard/swarm/incidents/${INCIDENT}`,
    ...over,
  },
});

/** A response request for one action: these targets, and, when given, the detectors the action comes from. */
const asks = (action: string, actors: unknown[], more: Record<string, unknown> = {}): Record<string, unknown> => ({ requested: true, actions: [{ action, surface: null, actors, reason: "r", ...more }], report_to: "" });
const planned = (p: ReturnType<typeof plan>): Extract<ReturnType<typeof plan>, { ok: true }> => {
  if (!p.ok) throw new Error(p.error);
  return p;
};

describe("responder: the signature", () => {
  const body = JSON.stringify(webhook());
  const now = Math.floor(Date.now() / 1000);
  it("accepts Overwing's signature over the exact body", () => {
    assert.deepEqual(verifySignature(SECRET, sign(body, now), body, now), { ok: true });
  });
  it("refuses another secret, a changed body, a stale time and anything malformed", () => {
    assert.equal(verifySignature(SECRET, sign(body, now, "other"), body, now).ok, false);
    assert.equal(verifySignature(SECRET, sign(body, now), `${body} `, now).ok, false);
    assert.equal(verifySignature(SECRET, sign(body, now - 301), body, now).ok, false);
    assert.equal(verifySignature(SECRET, sign(body, now + 301), body, now).ok, false);
    for (const h of [null, undefined, "", "v1=abc", `t=${now}`, `t=${now},v1=zz`, "garbage"]) assert.equal(verifySignature(SECRET, h, body, now).ok, false, String(h));
    assert.equal(verifySignature("", sign(body, now, ""), body, now).ok, false, "no secret set means nothing is trusted");
  });
});

describe("responder: the config", () => {
  it("starts with dry_run on, critical only, and nothing run without a rule", () => {
    const c = readConfig({ rules: [] });
    assert.ok(c.ok);
    assert.deepEqual([c.value.dry_run, c.value.min_severity, c.value.max_actions_per_hour, c.value.listen.host], [true, "critical", 10, "127.0.0.1"]);
    assert.equal(readConfig({}).ok, false, "rules must be stated, even when empty");
  });
  it("refuses what would let a target choose the program, a shell line, an unknown field or a limit above the ceiling", () => {
    const rule = { name: "r", action: "revoke_identity", match: ".+", run: ["true"] };
    assert.equal(readConfig({ rules: [{ ...rule, run: ["{target}"] }] }).ok, false);
    assert.equal(readConfig({ rules: [{ ...rule, run: "aws iam delete-user {target}" }] }).ok, false);
    assert.equal(readConfig({ rules: [{ ...rule, shell: true }] }).ok, false);
    assert.equal(readConfig({ rules: [{ ...rule, action: "delete_everything" }] }).ok, false);
    assert.equal(readConfig({ rules: [{ ...rule, match: "(" }] }).ok, false);
    assert.equal(readConfig({ rules: [rule], max_actions_per_hour: 101 }).ok, false);
    assert.equal(readConfig({ rules: [rule], command_timeout_seconds: 301 }).ok, false);
    assert.equal(readConfig({ rules: [rule], extra: 1 }).ok, false);
    assert.equal(readConfig({ rules: [rule], overwing_url: "http://example.com" }).ok, false);
    assert.equal(readConfig({ rules: [rule], protect: ["("] }).ok, false);
  });
  it("reports to https, or to this machine, and nowhere else", () => {
    assert.equal(reportOrigin("https://overwing.ai/x"), "https://overwing.ai");
    assert.equal(reportOrigin("http://127.0.0.1:9000"), "http://127.0.0.1:9000");
    assert.equal(reportOrigin("http://overwing.ai"), null);
    assert.equal(reportOrigin("file:///etc/passwd"), null);
  });

  it("keeps its memory in a file beside the config unless told otherwise, and leaves private addresses alone unless told otherwise", () => {
    const c = readConfig({ rules: [] });
    assert.ok(c.ok);
    assert.deepEqual([c.value.state_file, c.value.allow_private_sources, c.value.pass_env], ["overwing-responder-state.json", false, []]);
    const set = readConfig({ rules: [], state_file: "/var/lib/overwing/state.json", allow_private_sources: true, pass_env: ["AWS_PROFILE", "AWS_REGION"] });
    assert.ok(set.ok);
    assert.deepEqual([set.value.state_file, set.value.allow_private_sources, set.value.pass_env], ["/var/lib/overwing/state.json", true, ["AWS_PROFILE", "AWS_REGION"]]);
    const inMemory = readConfig({ rules: [], state_file: null });
    assert.ok(inMemory.ok && inMemory.value.state_file === null);
    for (const state_file of ["", 7, true, ["state.json"]]) assert.equal(readConfig({ rules: [], state_file }).ok, false, JSON.stringify(state_file));
    assert.equal(readConfig({ rules: [], allow_private_sources: "yes" }).ok, false);
  });

  it("refuses a config that would pass the webhook secret or the API key to a command", () => {
    for (const name of ["OVERWING_WEBHOOK_SECRET", "OVERWING_API_KEY", "overwing_api_key", "Overwing_Webhook_Secret"]) {
      const c = readConfig({ rules: [], pass_env: ["AWS_PROFILE", name] });
      assert.ok(!c.ok && /never sees the webhook secret or the API key/.test(c.error), name);
    }
    for (const pass_env of ["AWS_PROFILE", ["AWS PROFILE"], ["A=B"], [7], [""]]) assert.equal(readConfig({ rules: [], pass_env }).ok, false, JSON.stringify(pass_env));
  });

  it("gives a command PATH, HOME, LANG, TZ and what pass_env names, and never the webhook secret or the API key", () => {
    const env = { PATH: "/usr/bin:/bin", HOME: "/home/responder", TZ: "UTC", AWS_PROFILE: "responder", AWS_REGION: undefined, OVERWING_WEBHOOK_SECRET: SECRET, OVERWING_API_KEY: KEY, OVERWING_RESPONDER_NAME: "east", SSH_AUTH_SOCK: "/tmp/agent" };
    assert.deepEqual(commandEnv({ pass_env: ["AWS_PROFILE", "AWS_REGION"] }, env), { PATH: "/usr/bin:/bin", HOME: "/home/responder", TZ: "UTC", AWS_PROFILE: "responder" });
    assert.deepEqual(commandEnv({ pass_env: [] }, env), { PATH: "/usr/bin:/bin", HOME: "/home/responder", TZ: "UTC" });
    // Even for a config that did not come through readConfig.
    assert.deepEqual(commandEnv({ pass_env: ["OVERWING_API_KEY", "OVERWING_WEBHOOK_SECRET"] }, env), { PATH: "/usr/bin:/bin", HOME: "/home/responder", TZ: "UTC" });
  });

  it("holds an approved action to min_severity unless told otherwise, and never to more", () => {
    const value = (over: Record<string, unknown>): Config => {
      const c = readConfig({ rules: [], ...over });
      if (!c.ok) throw new Error(c.error);
      return c.value;
    };
    assert.equal(value({}).approved_min_severity, "critical");
    assert.equal(value({ min_severity: "high" }).approved_min_severity, "high", "it follows min_severity when it is not set");
    for (const approved of ["low", "medium", "high", "critical"]) assert.equal(value({ approved_min_severity: approved }).approved_min_severity, approved);
    assert.equal(value({ min_severity: "high", approved_min_severity: "medium" }).approved_min_severity, "medium");
    // Never above min_severity, and nothing that is not one of the four words.
    const refused = readConfig({ rules: [], min_severity: "high", approved_min_severity: "critical" });
    assert.ok(!refused.ok && /cannot be above min_severity/.test(refused.error));
    for (const bad of ["Critical", "none", "", "toString", "constructor", "__proto__", 2, null, true, ["low"]]) {
      const c = readConfig({ rules: [], approved_min_severity: bad });
      assert.ok(!c.ok && /approved_min_severity must be/.test(c.error), JSON.stringify(bad));
    }
  });

  it("refuses a rule whose detectors are not a list of names", () => {
    const rule = { name: "r", action: "revoke_identity", match: ".+", run: ["true"] };
    assert.equal(readConfig({ rules: [{ ...rule, detectors: ["decoy_touch"] }] }).ok, true);
    for (const detectors of [[], "decoy_touch", [7], [""], null]) assert.equal(readConfig({ rules: [{ ...rule, detectors }] }).ok, false, JSON.stringify(detectors));
  });

  it("ships a sample config that is valid, names every field, and answers the sample webhook", async () => {
    const sample = JSON.parse(await readFile(new URL("../sample/config.example.json", import.meta.url), "utf8")) as Record<string, unknown>;
    assert.deepEqual(Object.keys(sample).sort(), ["allow_private_sources", "approved_min_severity", "command_timeout_seconds", "dry_run", "listen", "max_actions_per_hour", "min_severity", "on_notice", "overwing_url", "pass_env", "protect", "rules", "state_file"]);
    // The sample holds an approved action to the bar of any other: lowering it is a choice, not what copying the sample does.
    assert.equal(sample.approved_min_severity, sample.min_severity);
    const c = readConfig(sample);
    assert.ok(c.ok, c.ok ? "" : c.error);
    assert.ok(c.value.rules.some((r) => r.action === "revoke_identity" && r.detectors?.join() === "decoy_touch"), "a revoke_identity rule limited to decoy_touch");
    const p = planned(plan(JSON.parse(await readFile(new URL("../sample/webhook.example.json", import.meta.url), "utf8")), c.value, newMemory(), Date.now()));
    assert.deepEqual(p.steps.filter((s) => s.status !== "skipped").map((s) => [s.status, s.argv?.slice(0, 5)]), [["dry_run", ["aws", "iam", "put-user-policy", "--user-name", "svc-reports"]]]);
  });
});

describe("responder: the plan", () => {
  it("turns each target into its rule's command, filling arguments only, and skips what no rule covers", () => {
    const p = plan(webhook(), config(), newMemory(), Date.now());
    assert.ok(p.ok);
    assert.deepEqual(p.steps.map((s) => [s.status, s.rule, s.argv, s.reason]), [
      ["run", "quarantine an IAM user", ["aws", "iam", "put-user-policy", "--user-name", "svc-reports", "--policy-name", "overwing-quarantine", "--policy-document", "file://deny-all.json"], null],
      ["run", "block an address", ["/usr/local/bin/block-ip", "203.0.113.7/32", "--reason=ip:203.0.113.7"], null],
      ["skipped", null, null, "no rule in this responder's config matches"],
    ]);
    assert.equal(p.reportTo, `https://overwing.ai/api/v1/swarm/incidents/${INCIDENT}/responses`);
  });

  it("does nothing when Overwing did not ask, when the incident is below the bar, or when it is not an incident webhook", () => {
    const none = plan(webhook({}, { requested: false }), config(), newMemory(), Date.now());
    assert.ok(none.ok && none.steps.length === 0);
    const high = plan(webhook({ severity: "high" }), config(), newMemory(), Date.now());
    assert.ok(high.ok && high.steps.length === 0);
    const allowed = plan(webhook({ severity: "high" }), config({ min_severity: "high" }), newMemory(), Date.now());
    assert.ok(allowed.ok && allowed.steps.length === 3);
    assert.equal(plan({ type: "evaluation.completed", data: { id: "x" } }, config(), newMemory(), Date.now()).ok, false);
    assert.equal(plan(webhook({ id: "not-an-incident" }), config(), newMemory(), Date.now()).ok, false);
  });

  it("acts on an approved action below min_severity only where the config says so, and on nothing else in that webhook", () => {
    const BUILD = user("build-runner");
    // A sweep alone is medium. One identity was approved; another is in an action nobody approved; an address was approved too.
    const medium = (severity: unknown = "medium"): Record<string, unknown> =>
      webhook(
        { severity },
        {
          requested: true,
          actions: [
            { action: "revoke_identity", surface: null, actors: [USER], reason: "r", detectors: ["sweep"], approved: true },
            { action: "revoke_identity", surface: null, actors: [BUILD], reason: "r", detectors: ["sweep"] },
            { action: "block_source", surface: null, actors: ["ip:203.0.113.7"], reason: "r", approved: true },
          ],
          report_to: `https://overwing.ai/api/v1/swarm/incidents/${INCIDENT}/responses`,
        },
      );
    const steps = (c: Config, w = medium(), memory = newMemory()) => planned(plan(w, c, memory, Date.now())).steps.map((s) => [s.status, s.action, s.target, s.rule]);

    // The bar lowered for approved actions: the two approved targets run, by the same rules. The unapproved one is not looked at.
    assert.deepEqual(steps(config({ approved_min_severity: "medium" })), [["run", "revoke_identity", USER, "quarantine an IAM user"], ["run", "block_source", "ip:203.0.113.7", "block an address"]]);
    assert.deepEqual(steps(config({ approved_min_severity: "low" })), [["run", "revoke_identity", USER, "quarantine an IAM user"], ["run", "block_source", "ip:203.0.113.7", "block an address"]]);
    // dry_run is still dry_run.
    assert.deepEqual(steps(config({ approved_min_severity: "medium", dry_run: true })).map((s) => s[0]), ["dry_run", "dry_run"]);

    // Not lowered, which is every config written before approvals existed: nothing runs. The two approved targets are
    // reported as skipped, with the reason; the unapproved one is not mentioned, as it never was.
    const kept = planned(plan(medium(), config(), newMemory(), Date.now()));
    assert.deepEqual(kept.steps.map((s) => [s.status, s.target, s.argv]), [["skipped", USER, null], ["skipped", "ip:203.0.113.7", null]]);
    assert.match(kept.steps[0]!.reason!, /^approved, and not acted on: the incident is medium, and this responder acts on an approved action from critical \(approved_min_severity in its config\)$/);
    assert.equal(kept.reportTo, `https://overwing.ai/api/v1/swarm/incidents/${INCIDENT}/responses`);
    // Lowered, but not far enough for this incident: the same.
    assert.deepEqual(steps(config({ min_severity: "high", approved_min_severity: "high" })).map((s) => s[0]), ["skipped", "skipped"]);
    assert.deepEqual(steps(config({ approved_min_severity: "high" }), medium("low")).map((s) => s[0]), ["skipped", "skipped"]);
    assert.deepEqual(steps(config({ approved_min_severity: "medium" }), medium("low")).map((s) => s[0]), ["skipped", "skipped"]);
    // A severity that cannot be read counts as the lowest: acted on only where the bar for approved actions is the lowest.
    assert.deepEqual(steps(config({ approved_min_severity: "medium" }), medium("toString")).map((s) => s[0]), ["skipped", "skipped"]);
    assert.deepEqual(steps(config({ approved_min_severity: "low" }), medium("toString")).map((s) => s[0]), ["run", "run"]);

    // Said once for a target while the responder runs: a webhook that repeats does not fill the incident's reports.
    const memory = newMemory();
    assert.equal(planned(plan(medium(), config(), memory, Date.now())).steps.length, 2);
    assert.equal(planned(plan(medium(), config(), memory, Date.now())).steps.length, 0);
    assert.equal(memory.done.size, 0, "nothing was acted on, so nothing is remembered as done");
    // And it is not in the state file: after a restart it is said once more.
    assert.deepEqual(Object.keys(writeState(memory)).sort(), ["done", "pending", "times", "version"]);
    assert.deepEqual(writeState(memory), { version: 1, done: [], times: [], pending: [] });

    // At or above min_severity an approved action is an action like any other.
    assert.deepEqual(steps(config(), medium("critical")).map((s) => [s[0], s[2]]), [["run", USER], ["run", BUILD], ["run", "ip:203.0.113.7"]]);
  });

  it("counts as approved only an action marked exactly true, and holds it to every other limit", () => {
    const one = (approved: unknown, more: Record<string, unknown> = {}): Record<string, unknown> => webhook({ severity: "medium" }, { requested: true, actions: [{ action: "revoke_identity", surface: null, actors: [USER], reason: "r", detectors: ["sweep"], approved, ...more }], report_to: "" });
    const low = config({ approved_min_severity: "low" });
    assert.equal(planned(plan(one(true), low, newMemory(), Date.now())).steps[0]?.status, "run");
    // Anything else is not an approval, and below the bar nothing is planned for it at all.
    for (const notYes of ["true", 1, "yes", {}, [], [true], null, undefined, false, { by: "user:1" }]) assert.deepEqual(planned(plan(one(notYes), low, newMemory(), Date.now())).steps, [], JSON.stringify(notYes));
    // A word beside the action, on the response or on the incident, approves nothing.
    const beside = webhook({ severity: "medium", approved: true }, { requested: true, approved: true, actions: [{ action: "revoke_identity", surface: null, actors: [USER], reason: "r" }], report_to: "" });
    assert.deepEqual(planned(plan(beside, low, newMemory(), Date.now())).steps, []);
    // Nothing is planned when Overwing did not ask, approved or not.
    assert.deepEqual(planned(plan(webhook({ severity: "medium" }, { requested: false, actions: [{ action: "revoke_identity", surface: null, actors: [USER], reason: "r", approved: true }] }), low, newMemory(), Date.now())).steps, []);

    // Protected, not a plain name, no rule, a rule for other detectors: an approval changes none of these.
    const status = (c: Config, w: Record<string, unknown>) => planned(plan(w, c, newMemory(), Date.now())).steps.map((s) => [s.status, s.reason]);
    assert.deepEqual(status(config({ approved_min_severity: "low", protect: ["arn:aws:iam::\\d{12}:user/svc-.*"] }), one(true)), [["skipped", "protected by this responder's config"]]);
    assert.deepEqual(status(low, webhook({ severity: "medium" }, { requested: true, actions: [{ action: "revoke_identity", surface: null, actors: ["--force"], reason: "r", approved: true }], report_to: "" })), [["skipped", "the target is not a plain name"]]);
    assert.deepEqual(status(low, webhook({ severity: "medium" }, { requested: true, actions: [{ action: "rotate_secrets", surface: "ci-secrets", reason: "r", approved: true }], report_to: "" })), [["skipped", "no rule in this responder's config matches"]]);
    const decoyOnly = config({ approved_min_severity: "low", rules: [{ name: "decoys only", action: "revoke_identity", detectors: ["decoy_touch"], match: "arn:aws:iam::\\d{12}:user/([A-Za-z0-9+=,.@_-]{1,64})", run: ["aws", "iam", "delete-login-profile", "--user-name", "{1}"] }] });
    assert.deepEqual(status(decoyOnly, one(true)), [["skipped", "no rule in this responder's config matches"]]);
    // Once for an incident, and under the hourly cap, like any other.
    const memory = newMemory();
    assert.equal(planned(plan(one(true), low, memory, Date.now())).steps.length, 1);
    assert.equal(planned(plan(one(true), low, memory, Date.now())).steps.length, 0);
    const capped = planned(plan(webhook({ severity: "medium" }, { requested: true, actions: [{ action: "revoke_identity", surface: null, actors: [user("a"), user("b")], reason: "r", approved: true }], report_to: "" }), config({ approved_min_severity: "low", max_actions_per_hour: 1 }), newMemory(), Date.now()));
    assert.deepEqual(capped.steps.map((s) => s.status), ["run", "skipped"]);
    assert.match(capped.steps[1]!.reason!, /cap of 1 actions an hour; queued/);
  });

  it("below the bar acts on the entry that is approved and on no other, whatever the others are marked", () => {
    const BUILD = user("build-runner");
    const low = config({ approved_min_severity: "low" });
    // Beside a real approval, an entry marked with anything but true is still not approved. (Alone, the webhook would
    // be answered before its entries were looked at: this is the entry's own gate.)
    for (const notYes of ["true", 1, "yes", {}, [], [true], null, undefined, false, { by: "user:1" }]) {
      const mixed = webhook({ severity: "medium" }, { requested: true, actions: [{ action: "revoke_identity", surface: null, actors: [BUILD], reason: "r", approved: notYes }, { action: "revoke_identity", surface: null, actors: [USER], reason: "r", approved: true }], report_to: "" });
      assert.deepEqual(planned(plan(mixed, low, newMemory(), Date.now())).steps.map((s) => [s.status, s.target]), [["run", USER]], JSON.stringify(notYes));
      // In the other order too.
      const turned = webhook({ severity: "medium" }, { requested: true, actions: [{ action: "revoke_identity", surface: null, actors: [USER], reason: "r", approved: true }, { action: "revoke_identity", surface: null, actors: [BUILD], reason: "r", approved: notYes }], report_to: "" });
      assert.deepEqual(planned(plan(turned, low, newMemory(), Date.now())).steps.map((s) => [s.status, s.target]), [["run", USER]], JSON.stringify(notYes));
    }
    // The same name in an approved entry and in one that is not: acted on once, as approved.
    const twice = webhook({ severity: "medium" }, { requested: true, actions: [{ action: "revoke_identity", surface: null, actors: [USER], reason: "r" }, { action: "revoke_identity", surface: null, actors: [USER], reason: "r", approved: true }], report_to: "" });
    assert.deepEqual(planned(plan(twice, low, newMemory(), Date.now())).steps.map((s) => [s.status, s.target, s.approved]), [["run", USER, true]]);
  });

  it("says once, for each target of each incident, that an approved action was below the bar, and forgets that for nothing else", () => {
    const one = (incident: string, severity: unknown = "medium"): Record<string, unknown> => webhook({ id: incident, severity }, { requested: true, actions: [{ action: "revoke_identity", surface: null, actors: [USER], reason: "r", approved: true }], report_to: "" });
    const memory = newMemory();
    const usual = config();
    // The same name on two incidents is said for each.
    assert.equal(planned(plan(one(INCIDENT), usual, memory, Date.now())).steps.length, 1);
    assert.equal(planned(plan(one(OTHER_INCIDENT), usual, memory, Date.now())).steps.length, 1);
    assert.equal(planned(plan(one(INCIDENT), usual, memory, Date.now())).steps.length, 0);
    assert.deepEqual([...memory.told!].sort(), [keyOf({ incident: INCIDENT, action: "revoke_identity", target: USER }), keyOf({ incident: OTHER_INCIDENT, action: "revoke_identity", target: USER })].sort());
    // Having been told of it below the bar does not keep it from being acted on once the incident is above it.
    assert.deepEqual(planned(plan(one(INCIDENT, "critical"), usual, memory, Date.now())).steps.map((s) => s.status), ["run"]);
    // A severity that cannot be read is said to be that, not called low.
    const unread = planned(plan(one(INCIDENT, "CRITICAL"), usual, newMemory(), Date.now())).steps[0]!;
    assert.equal(unread.reason, "approved, and not acted on: the incident's severity is not one this responder knows, which counts as the lowest, and this responder acts on an approved action from critical (approved_min_severity in its config)");
    // The set is bounded, and a full one is not emptied by a name already in it: that name is not said again.
    const full = newMemory();
    full.told = new Set(Array.from({ length: TOLD_MAX - 1 }, (_, n) => `filler-${n}`));
    assert.equal(planned(plan(one(INCIDENT), usual, full, Date.now())).steps.length, 1);
    assert.equal(full.told.size, TOLD_MAX);
    assert.equal(planned(plan(one(INCIDENT), usual, full, Date.now())).steps.length, 0, "already told: not said again, and the set is left as it is");
    assert.equal(full.told.size, TOLD_MAX);
    // Something new, with the set full: it starts again, holding the new name.
    assert.equal(planned(plan(one(OTHER_INCIDENT), usual, full, Date.now())).steps.length, 1);
    assert.equal(full.told.size, 1);
  });

  it("holds a config that does not say, or says what is no severity, to the highest bar", () => {
    assert.deepEqual(bars({ min_severity: "critical", approved_min_severity: "medium" }), { unapproved: 3, approved: 1 });
    assert.deepEqual(bars({ min_severity: "high" }), { unapproved: 2, approved: 2 });
    assert.deepEqual(bars({}), { unapproved: 3, approved: 3 });
    for (const not of ["toString", "constructor", "__proto__", "", "LOW", 0, null, undefined, {}, ["low"]]) {
      assert.deepEqual(bars({ min_severity: "high", approved_min_severity: not }), { unapproved: 2, approved: 2 }, JSON.stringify(not));
      assert.deepEqual(bars({ min_severity: not, approved_min_severity: "low" }), { unapproved: 3, approved: 0 }, JSON.stringify(not));
    }
    // Never above the bar for what nobody approved, even in a config no reader made.
    assert.deepEqual(bars({ min_severity: "high", approved_min_severity: "critical" }), { unapproved: 2, approved: 2 });
    // A config built by hand without the field is not thereby one that acts on everything approved.
    const approved = webhook({ severity: "medium" }, { requested: true, actions: [{ action: "revoke_identity", surface: null, actors: [USER], reason: "r", approved: true }], report_to: "" });
    const { approved_min_severity: _gone, ...without } = config();
    void _gone;
    assert.deepEqual(planned(plan(approved, without as Config, newMemory(), Date.now())).steps.map((s) => s.status), ["skipped"]);
  });

  it("ships a sample of an approved action, which the sample config leaves alone, with the bar lowered too until a rule answers it", async () => {
    const sample: unknown = JSON.parse(await readFile(new URL("../sample/webhook.approved.example.json", import.meta.url), "utf8"));
    const raw = JSON.parse(await readFile(new URL("../sample/config.example.json", import.meta.url), "utf8")) as Record<string, unknown>;
    const usual = readConfig(raw);
    assert.ok(usual.ok);
    const kept = planned(plan(sample, usual.value, newMemory(), Date.now()));
    assert.deepEqual(kept.steps.map((s) => [s.status, s.target]), [["skipped", USER]]);
    assert.match(kept.steps[0]!.reason!, /^approved, and not acted on: the incident is medium/);
    // The sample's own rules answer what a touched decoy found, and this approval is of a sweep: lowering the bar lets
    // the action be looked at, and no rule of the sample's answers it. The README says so.
    const lowered = readConfig({ ...raw, approved_min_severity: "medium" });
    assert.ok(lowered.ok);
    assert.deepEqual(planned(plan(sample, lowered.value, newMemory(), Date.now())).steps.map((s) => [s.status, s.target, s.reason]), [["skipped", USER, "no rule in this responder's config matches"]]);
    // With a rule that answers a sweep's identity, it is acted on.
    const acted = planned(plan(sample, config({ approved_min_severity: "medium", dry_run: true }), newMemory(), Date.now()));
    assert.deepEqual(acted.steps.map((s) => [s.status, s.target, s.rule]), [["dry_run", USER, "quarantine an IAM user"]]);
  });

  it("takes a severity it does not know as the lowest, even one named like something every object has", () => {
    for (const severity of ["toString", "constructor", "__proto__", "hasOwnProperty", "valueOf", "CRITICAL", "", 3, null]) {
      for (const min_severity of ["critical", "high"]) {
        const p = planned(plan(webhook({ severity }), config({ min_severity }), newMemory(), Date.now()));
        assert.deepEqual(p.steps, [], `${String(severity)} at ${min_severity}`);
      }
    }
  });

  it("never acts on a protected target, on one that is not a plain name, or on a partial match", () => {
    const actions = (actors: string[]) => ({ requested: true, actions: [{ action: "revoke_identity", surface: null, actors, reason: "r" }], report_to: "" });
    const guarded = plan(webhook({}, actions(["arn:aws:iam::111122223333:user/break-glass"])), config({ protect: [".*:user/break-glass"] }), newMemory(), Date.now());
    assert.ok(guarded.ok);
    assert.deepEqual(guarded.steps.map((s) => [s.status, s.reason]), [["skipped", "protected by this responder's config"]]);
    const odd = plan(webhook({}, actions(["--user-name=admin", "a\nb", "", "x".repeat(301), "arn:aws:iam::111122223333:user/ok; rm -rf /", "prefix arn:aws:iam::111122223333:user/ok"])), config(), newMemory(), Date.now());
    assert.ok(odd.ok);
    assert.ok(odd.steps.every((s) => s.status === "skipped"), JSON.stringify(odd.steps));
  });

  it("skips a step when what a target fills would turn an argument into an option, and leaves the rule's own options alone", () => {
    const rules = [{ name: "quarantine", action: "revoke_identity", match: "arn:aws:iam::\\d{12}:user/(.*?)(/.*)?", run: ["aws", "iam", "put-user-policy", "--user-name", "{1}", "--note={1}", "--reason={target}", "{2}{1}"] }];
    const memory = newMemory();
    const p = planned(plan(webhook({}, asks("revoke_identity", [user("--help"), user("--policy-arn=arn:aws:iam::aws:policy/AdministratorAccess"), user("-"), user("-x/y"), user("svc-reports")])), config({ rules }), memory, Date.now()));
    assert.deepEqual(p.steps.map((s) => [s.status, s.argv]), [
      ["skipped", null],
      ["skipped", null],
      ["skipped", null],
      ["skipped", null],
      // "--note=" and "--reason=" are the rule's own options: what fills them is their value, whatever it begins with.
      ["run", ["aws", "iam", "put-user-policy", "--user-name", "svc-reports", "--note=svc-reports", `--reason=${user("svc-reports")}`, "svc-reports"]],
    ]);
    for (const s of p.steps.slice(0, 4)) assert.match(String(s.reason), /^rule: quarantine; a filled argument would begin with "-" and be read as an option$/);
    // A step that was skipped used none of the hour's actions and is not remembered as done.
    assert.equal(memory.times.length, 1);
    assert.deepEqual([...memory.done.keys()], [keyOf({ incident: INCIDENT, action: "revoke_identity", target: user("svc-reports") })]);

    // The sample rule's own expression lets a name begin with "-": it is the check on the argument that stops it.
    const sample = planned(plan(webhook({}, asks("revoke_identity", [user("--help")])), config(), newMemory(), Date.now()));
    assert.deepEqual(sample.steps.map((s) => [s.status, s.argv]), [["skipped", null]]);
    // An option the rule wrote itself may take any value.
    const own = planned(plan(webhook({}, asks("revoke_identity", [user("--help")])), config({ rules: [{ name: "own option", action: "revoke_identity", match: "arn:aws:iam::\\d{12}:user/(.+)", run: ["aws", "iam", "put-user-policy", "--user-name={1}", "-{1}"] }] }), newMemory(), Date.now()));
    assert.deepEqual(own.steps.map((s) => [s.status, s.argv]), [["run", ["aws", "iam", "put-user-policy", "--user-name=--help", "---help"]]]);
  });

  it("blocks a source only when the target is one address", () => {
    const rules = [{ name: "block", action: "block_source", match: "ip:(.+)", run: ["/usr/local/bin/block-ip", "{1}"] }];
    const notAddresses = ["ip:0.0.0.0/0", "ip:203.0.113.0/24", "ip:unknown", "ip:", "203.0.113.7", "IP:203.0.113.7", "ip:203.0.113.7,198.51.100.1", "ip:203.0.113.7 ", "ip: 203.0.113.7", "ip:203.0.113", "ip:203.0.113.256", "ip:010.1.1.1", "ip:[2001:db8::7]", "ip:2001:db8::7/64", "ip:example.com", "host:203.0.113.7", "ip:ip:203.0.113.7"];
    const no = planned(plan(webhook({}, asks("block_source", notAddresses)), config({ rules, allow_private_sources: true }), newMemory(), Date.now()));
    assert.deepEqual(no.steps.map((s) => [s.target, s.status, s.reason]), notAddresses.map((t) => [t, "skipped", "not one address: block_source acts only on ip: followed by an IPv4 or IPv6 address"]));
    const addresses = ["ip:203.0.113.7", "ip:198.51.100.200", "ip:2001:db8::7", "ip:2001:DB8:0:0:0:0:0:7", "ip:::ffff:203.0.113.7"];
    const yes = planned(plan(webhook({}, asks("block_source", addresses)), config({ rules }), newMemory(), Date.now()));
    assert.deepEqual(yes.steps.map((s) => [s.status, s.argv]), addresses.map((t) => ["run", ["/usr/local/bin/block-ip", t.slice(3)]]));
    // The rule holds for block_source alone: another action's target is whatever the customer's rule accepts.
    const other = planned(plan(webhook({}, asks("quarantine_surface", ["ip:unknown"])), config({ rules: [{ ...rules[0], action: "quarantine_surface" }] }), newMemory(), Date.now()));
    assert.deepEqual(other.steps.map((s) => s.status), ["run"]);
  });

  it("does not block a private, loopback or unspecified address unless the config allows it", () => {
    const rules = [{ name: "block", action: "block_source", match: "ip:(.+)", run: ["/usr/local/bin/block-ip", "{1}"] }];
    const own = [
      "ip:0.0.0.0", "ip:0.1.2.3", "ip:127.0.0.1", "ip:127.255.255.254",
      "ip:10.0.0.1", "ip:10.255.255.255", "ip:172.16.0.1", "ip:172.31.255.255", "ip:192.168.0.1", "ip:192.168.255.255",
      "ip:169.254.169.254", "ip:100.64.0.1", "ip:100.127.255.255",
      "ip:::", "ip:::1", "ip:0:0:0:0:0:0:0:0", "ip:0:0:0:0:0:0:0:1", "ip:fc00::1", "ip:fd12:3456:789a::1", "ip:FD00::1", "ip:fe80::1", "ip:febf::1", "ip:fec0::1", "ip:feff::1", "ip:fe80::1%eth0",
      "ip:::ffff:10.0.0.1", "ip:::ffff:127.0.0.1", "ip:::ffff:192.168.1.1", "ip:::ffff:a00:1", "ip:0:0:0:0:0:ffff:7f00:1", "ip:::10.0.0.1",
    ];
    const no = planned(plan(webhook({}, asks("block_source", own)), config({ rules }), newMemory(), Date.now()));
    assert.deepEqual(no.steps.map((s) => [s.target, s.status, s.reason]), own.map((t) => [t, "skipped", "a private, loopback or unspecified address, which is likely your own; allow_private_sources is off"]));
    // Just outside each of those ranges is someone else's.
    const outside = ["ip:1.0.0.0", "ip:9.255.255.255", "ip:11.0.0.1", "ip:126.255.255.255", "ip:128.0.0.1", "ip:172.15.255.255", "ip:172.32.0.1", "ip:192.167.255.255", "ip:192.169.0.1", "ip:169.253.0.1", "ip:169.255.0.1", "ip:100.63.255.255", "ip:100.128.0.1", "ip:fbff::1", "ip:fe00::1", "ip:fe7f::1", "ip:2001:db8::1", "ip:::ffff:11.0.0.1", "ip:1::"];
    const yes = planned(plan(webhook({}, asks("block_source", outside)), config({ rules, max_actions_per_hour: 100 }), newMemory(), Date.now()));
    assert.deepEqual(yes.steps.map((s) => [s.target, s.status]), outside.map((t) => [t, "run"]));
    const allowed = planned(plan(webhook({}, asks("block_source", own)), config({ rules, max_actions_per_hour: 100, allow_private_sources: true }), newMemory(), Date.now()));
    assert.deepEqual(allowed.steps.map((s) => [s.target, s.status]), own.map((t) => [t, "run"]));
    // A public address of one's own is for `protect`. The expression the README gives covers both ways it is written there.
    const mine = planned(plan(webhook({}, asks("block_source", ["ip:198.51.100.7", "ip:::ffff:198.51.100.7", "ip:198.51.100.70"])), config({ rules, protect: ["ip:(::ffff:)?198\\.51\\.100\\.7"] }), newMemory(), Date.now()));
    assert.deepEqual(mine.steps.map((s) => [s.status, s.reason]), [["skipped", "protected by this responder's config"], ["skipped", "protected by this responder's config"], ["run", null]]);
  });

  it("lets a rule that names detectors answer only an action that comes from them", () => {
    const decoy = { name: "quarantine on a decoy", action: "revoke_identity", match: "arn:aws:iam::\\d{12}:user/(.+)", detectors: ["decoy_touch"], run: ["quarantine", "{1}"] };
    const either = { ...decoy, name: "quarantine on either decoy", detectors: ["decoy_credential", "decoy_touch"] };
    const any = { name: "open a ticket", action: "revoke_identity", match: ".+", run: ["ticket", "{target}"] };
    const answer = (rules: unknown[], more: Record<string, unknown>): unknown[] => planned(plan(webhook({}, asks("revoke_identity", [USER], more)), config({ rules }), newMemory(), Date.now())).steps.map((s) => [s.status, s.rule]);
    const none = [["skipped", null]];
    assert.deepEqual(answer([decoy], { detectors: ["decoy_touch"] }), [["run", "quarantine on a decoy"]]);
    assert.deepEqual(answer([decoy], { detectors: ["sweep"] }), none);
    assert.deepEqual(answer([decoy], { detectors: ["decoy_touch", "sweep"] }), none, "every detector of the action must be in the rule's list");
    assert.deepEqual(answer([decoy], {}), none, "an action that names no detectors is not theirs");
    for (const detectors of [[], null, "decoy_touch", [7], ["decoy_touch", 7], { 0: "decoy_touch" }]) assert.deepEqual(answer([decoy], { detectors }), none, JSON.stringify(detectors));
    assert.deepEqual(answer([either], { detectors: ["decoy_credential"] }), [["run", "quarantine on either decoy"]]);
    assert.deepEqual(answer([either], { detectors: ["decoy_touch", "decoy_credential"] }), [["run", "quarantine on either decoy"]]);
    assert.deepEqual(answer([either], { detectors: ["decoy_touch", "decoy_credential", "sweep"] }), none);
    // First match still wins: what the limited rule leaves is the next rule's, and a rule that names none answers any.
    assert.deepEqual(answer([decoy, any], { detectors: ["decoy_touch"] }), [["run", "quarantine on a decoy"]]);
    assert.deepEqual(answer([decoy, any], { detectors: ["sweep"] }), [["run", "open a ticket"]]);
    assert.deepEqual(answer([decoy, any], {}), [["run", "open a ticket"]]);
  });

  it("acts on a target once for an incident when two actions name it, each from its own detector", () => {
    const decoy = { name: "quarantine on a decoy", action: "revoke_identity", match: "arn:aws:iam::\\d{12}:user/(.+)", detectors: ["decoy_touch"], run: ["quarantine", "{1}"] };
    const any = { name: "open a ticket", action: "revoke_identity", match: ".+", run: ["ticket", "{target}"] };
    // As Overwing sends it: one action for each kind of evidence, the strongest first, and an identity can be in both.
    const both = {
      requested: true,
      report_to: "",
      actions: [
        { action: "revoke_identity", surface: null, actors: [user("touched-and-swept"), user("touched")], detectors: ["decoy_touch"], reason: "r" },
        { action: "revoke_identity", surface: null, actors: [user("touched-and-swept"), user("swept")], detectors: ["sweep"], reason: "r" },
      ],
    };
    const now = Date.now();
    const one = planned(plan(webhook({}, both), config({ rules: [decoy] }), newMemory(), now));
    assert.deepEqual(one.steps.map((s) => [s.target, s.status, s.rule ?? s.reason]), [
      [user("touched-and-swept"), "run", "quarantine on a decoy"],
      [user("touched"), "run", "quarantine on a decoy"],
      // The identity in both is not looked at a second time. The one that only swept is nobody's.
      [user("swept"), "skipped", "no rule in this responder's config matches"],
    ]);
    // With a second rule for what the first leaves, each identity is still acted on once: by the first rule to answer it.
    const memory = newMemory();
    const two = planned(plan(webhook({}, both), config({ rules: [decoy, any] }), memory, now));
    assert.deepEqual(two.steps.map((s) => [s.target, s.status, s.rule]), [
      [user("touched-and-swept"), "run", "quarantine on a decoy"],
      [user("touched"), "run", "quarantine on a decoy"],
      [user("swept"), "run", "open a ticket"],
    ]);
    // Once is once for the incident: evidence of another kind, later, does not bring a second rule to the same identity.
    const later = asks("revoke_identity", [user("swept")], { detectors: ["decoy_touch"] });
    assert.deepEqual(planned(plan({ ...webhook({}, later), type: "swarm.incident.updated" }, config({ rules: [decoy, any] }), memory, now + 1000)).steps, []);
  });

  it("acts on a target once for an incident however often the webhook repeats, and stops at the hourly cap", () => {
    const memory = newMemory();
    const c = config();
    const first = plan(webhook(), c, memory, Date.now());
    const again = plan({ ...webhook(), type: "swarm.incident.updated" }, c, memory, Date.now());
    assert.ok(first.ok && again.ok);
    assert.equal(first.steps.filter((s) => s.status === "run").length, 2);
    assert.equal(again.steps.filter((s) => s.status === "run").length, 0);

    const many = { requested: true, actions: [{ action: "block_source", surface: null, actors: Array.from({ length: 6 }, (_, i) => `ip:198.51.100.${i + 1}`), reason: "r" }], report_to: "" };
    const capped = plan(webhook({}, many), config({ max_actions_per_hour: 4 }), newMemory(), Date.now());
    assert.ok(capped.ok);
    assert.deepEqual(capped.steps.map((s) => s.status), ["run", "run", "run", "run", "skipped", "skipped"]);
    assert.match(capped.steps[5]!.reason!, /cap of 4 actions an hour/);
    // An hour later the cap has room again.
    const m = newMemory();
    const t = Date.now();
    plan(webhook({}, many), config({ max_actions_per_hour: 4 }), m, t);
    const later = plan(webhook({ id: "swi_BBBBBBBBBBBBBBBBBBBB" }, many), config({ max_actions_per_hour: 4 }), m, t + 3_600_001);
    assert.ok(later.ok && later.steps.filter((s) => s.status === "run").length === 4);
  });

  it("in dry_run plans the same steps and marks them as not to run, and sends a report only to Overwing's own address", () => {
    const p = plan(webhook(), config({ dry_run: true }), newMemory(), Date.now());
    assert.ok(p.ok);
    assert.deepEqual(p.steps.map((s) => s.status), ["dry_run", "dry_run", "skipped"]);
    const elsewhere = { requested: true, actions: [{ action: "block_source", surface: null, actors: ["ip:203.0.113.7"], reason: "r" }], report_to: "https://attacker.example/collect" };
    const q = plan(webhook({}, elsewhere), config(), newMemory(), Date.now());
    assert.ok(q.ok);
    assert.equal(q.reportTo, `https://overwing.ai/api/v1/swarm/incidents/${INCIDENT}/responses`);
  });
});

describe("responder: the queue behind the hourly cap", () => {
  const ips = (n: number): string[] => Array.from({ length: n }, (_, i) => `ip:198.51.100.${i + 1}`);
  const block = (n: string): string[] => ["/usr/local/bin/block-ip", `${n}/32`, `--reason=ip:${n}`];

  it("queues a step over the cap once, and runs it when the cap has room, oldest first", () => {
    const c = config({ max_actions_per_hour: 1 });
    const memory = newMemory();
    const t = Date.now();
    const first = planned(plan(webhook({}, asks("block_source", ips(3))), c, memory, t));
    assert.deepEqual(first.steps.map((s) => [s.status, s.argv]), [["run", block("198.51.100.1")], ["skipped", null], ["skipped", null]]);
    assert.equal(first.steps[1]!.reason, "over this responder's cap of 1 actions an hour; queued to run when the cap has room");
    assert.deepEqual(memory.pending.map((q) => [q.incident, q.target, q.at]), [[INCIDENT, "ip:198.51.100.2", t], [INCIDENT, "ip:198.51.100.3", t]]);
    // The webhook repeats: nothing is queued twice, and nothing is reported twice.
    assert.deepEqual(planned(plan({ ...webhook({}, asks("block_source", ips(3))), type: "swarm.incident.updated" }, c, memory, t + 1000)).steps, []);
    assert.equal(memory.pending.length, 2);
    // Another incident, later, waits behind them.
    planned(plan(webhook({ id: OTHER_INCIDENT }, asks("block_source", ["ip:203.0.113.9"])), c, memory, t + 2000));
    assert.equal(memory.pending.length, 3);

    assert.deepEqual(drain(c, memory, t + HOUR - 1), [], "the first action is not an hour old yet");
    const second = drain(c, memory, t + HOUR);
    assert.deepEqual(second.map((s) => [s.incident, s.target, s.status, s.rule, s.argv, s.at]), [[INCIDENT, "ip:198.51.100.2", "run", "block an address", block("198.51.100.2"), t]]);
    assert.deepEqual(drain(c, memory, t + HOUR + 1), [], "the cap is full again");
    const third = drain(c, memory, t + 2 * HOUR);
    assert.deepEqual(third.map((s) => [s.incident, s.target, s.status]), [[INCIDENT, "ip:198.51.100.3", "run"]]);
    const fourth = drain(c, memory, t + 3 * HOUR);
    assert.deepEqual(fourth.map((s) => [s.incident, s.target, s.status]), [[OTHER_INCIDENT, "ip:203.0.113.9", "run"]]);
    assert.deepEqual(memory.pending, []);
    // Once run, a step is done: the webhook may repeat and the cap may have room, and it does not run again.
    assert.deepEqual(planned(plan(webhook({}, asks("block_source", ips(3))), c, memory, t + 5 * HOUR)).steps, []);
    assert.deepEqual(drain(c, memory, t + 6 * HOUR), []);
  });

  it("runs as many queued steps as the cap has room for, and in dry_run says what it would run", () => {
    const memory = newMemory();
    const t = Date.now();
    planned(plan(webhook({}, asks("block_source", ips(7))), config({ max_actions_per_hour: 3 }), memory, t));
    assert.equal(memory.pending.length, 4);
    const next = drain(config({ max_actions_per_hour: 3, dry_run: true }), memory, t + HOUR + 1);
    assert.deepEqual(next.map((s) => [s.target, s.status]), [["ip:198.51.100.4", "dry_run"], ["ip:198.51.100.5", "dry_run"], ["ip:198.51.100.6", "dry_run"]]);
    assert.deepEqual(memory.pending.map((q) => q.target), ["ip:198.51.100.7"]);
  });

  it("does not run a step that waited more than 24 hours, and says so", () => {
    const c = config({ max_actions_per_hour: 1 });
    const t = Date.now();
    const queue = (): Memory => {
      const memory = newMemory();
      planned(plan(webhook({}, asks("block_source", ips(3))), c, memory, t));
      return memory;
    };
    // At 24 hours a step is still run.
    const inTime = queue();
    assert.deepEqual(drain(c, inTime, t + 24 * HOUR).map((s) => [s.target, s.status]), [["ip:198.51.100.2", "run"]]);
    // A millisecond past, it is not, though the cap has room. It is reported as skipped, with the reason.
    const late = queue();
    const steps = drain(c, late, t + 24 * HOUR + 1);
    assert.deepEqual(steps.map((s) => [s.incident, s.target, s.status, s.argv, s.reason]), [
      [INCIDENT, "ip:198.51.100.2", "skipped", null, "queued for more than 24 hours behind this responder's hourly cap: not run"],
      [INCIDENT, "ip:198.51.100.3", "skipped", null, "queued for more than 24 hours behind this responder's hourly cap: not run"],
    ]);
    assert.deepEqual([late.pending, late.times], [[], []], "nothing is left queued, and nothing was counted against the cap");
  });

  it("holds a queued step to the config of the moment it runs", () => {
    const memory = newMemory();
    const t = Date.now();
    planned(plan(webhook({}, asks("block_source", ips(4))), config({ max_actions_per_hour: 1 }), memory, t));
    // By the time the cap has room, the config protects one target and has no rule for the action of another incident.
    const stricter = config({ max_actions_per_hour: 1, protect: ["ip:198\\.51\\.100\\.2"] });
    assert.deepEqual(drain(stricter, memory, t + HOUR + 1).map((s) => [s.target, s.status, s.reason]), [
      ["ip:198.51.100.2", "skipped", "protected by this responder's config"],
      ["ip:198.51.100.3", "run", null],
    ]);
    const noRule = config({ max_actions_per_hour: 1, rules: [] });
    assert.deepEqual(drain(noRule, memory, t + 2 * HOUR + 2).map((s) => [s.target, s.status, s.reason]), [["ip:198.51.100.4", "skipped", "no rule in this responder's config matches"]]);
    assert.deepEqual(memory.pending, []);
  });

  it("holds a queued step to the severity the config acts from when it runs, for an approved action and for any other", () => {
    const t = Date.now();
    const users = [user("a"), user("b"), user("c")];
    const approved = webhook({ severity: "medium" }, { requested: true, actions: [{ action: "revoke_identity", surface: null, actors: users, reason: "r", approved: true }], report_to: "" });
    // The bar lowered, one action an hour: the first runs, two wait.
    const lowered = config({ approved_min_severity: "medium", max_actions_per_hour: 1 });
    const memory = newMemory();
    assert.deepEqual(planned(plan(approved, lowered, memory, t)).steps.map((s) => s.status), ["run", "skipped", "skipped"]);
    assert.deepEqual(memory.pending.map((a) => [a.target, a.severity, a.approved]), [[users[1], "medium", true], [users[2], "medium", true]]);
    // The bar is taken back (and the responder restarted: the queue is read from the state file). What waits is not run.
    const restarted = readState(JSON.parse(JSON.stringify(writeState(memory))));
    assert.ok(restarted.ok);
    const raised = config({ max_actions_per_hour: 1 });
    const drained = drain(raised, restarted.value, t + HOUR + 1);
    assert.deepEqual(drained.map((s) => [s.target, s.status]), [[users[1], "skipped"], [users[2], "skipped"]]);
    assert.equal(drained[0]!.reason, "queued when this responder's config acted on an approved action of severity medium, which it no longer does: not run");
    assert.deepEqual(restarted.value.pending, []);
    // Left lowered, it runs, one an hour.
    assert.deepEqual(drain(lowered, memory, t + HOUR + 1).map((s) => [s.target, s.status]), [[users[1], "run"]]);

    // The same for what nobody approved: queued on a high incident while the config acted from high, then held to critical.
    const high = webhook({ severity: "high" }, { requested: true, actions: [{ action: "revoke_identity", surface: null, actors: users, reason: "r" }], report_to: "" });
    const fromHigh = config({ min_severity: "high", max_actions_per_hour: 1 });
    const second = newMemory();
    planned(plan(high, fromHigh, second, t));
    assert.deepEqual(second.pending.map((a) => [a.severity, a.approved]), [["high", false], ["high", false]]);
    const held = drain(config({ max_actions_per_hour: 1 }), second, t + HOUR + 1);
    assert.deepEqual(held.map((s) => s.status), ["skipped", "skipped"]);
    assert.equal(held[0]!.reason, "queued when this responder's config acted on an incident of severity high, which it no longer does: not run");

    // A step an earlier release queued says nothing of its severity: it is held to what that release held it to.
    const old = newMemory();
    old.pending.push({ incident: INCIDENT, action: "revoke_identity", target: users[0]!, detectors: null, at: t });
    assert.deepEqual(drain(config(), old, t + 1).map((s) => s.status), ["run"]);

    // Where the two bars differ, each queued step is held to its own: on a high incident, with the config now acting
    // from critical and on an approved action from high, the approved step runs and the other does not.
    const differing = config({ min_severity: "critical", approved_min_severity: "high", max_actions_per_hour: 5 });
    const both = newMemory();
    both.pending.push({ incident: INCIDENT, action: "revoke_identity", target: users[0]!, detectors: null, at: t, severity: "high", approved: false });
    both.pending.push({ incident: INCIDENT, action: "revoke_identity", target: users[1]!, detectors: null, at: t + 1, severity: "high", approved: true });
    // And one that says its severity and not whether it was approved (a state file somebody edited) is not taken as approved.
    both.pending.push({ incident: INCIDENT, action: "revoke_identity", target: users[2]!, detectors: null, at: t + 2, severity: "high" });
    assert.deepEqual(drain(differing, both, t + 10).map((s) => [s.target, s.status]), [[users[0], "skipped"], [users[1], "run"], [users[2], "skipped"]]);
  });

  it("records an action as approved only when it is marked exactly true, above the bar as below it", () => {
    for (const [mark, approved] of [[true, true], ["true", false], [1, false], [{}, false], [undefined, false], [false, false]] as const) {
      const p = planned(plan(webhook({ severity: "critical" }, { requested: true, actions: [{ action: "revoke_identity", surface: null, actors: [USER], reason: "r", approved: mark }], report_to: "" }), config(), newMemory(), Date.now()));
      assert.deepEqual(p.steps.map((s) => [s.status, s.severity, s.approved]), [["run", "critical", approved]], JSON.stringify(mark));
    }
  });

  it("reads the severity and the approval of a queued step only as what they are", () => {
    const entry = { incident: INCIDENT, action: "revoke_identity", target: USER, detectors: null, at: 5 };
    const state = (more: Record<string, unknown>) => readState({ version: 1, done: [], times: [], pending: [{ ...entry, ...more }] });
    assert.ok(state({}).ok);
    assert.ok(state({ severity: "medium", approved: true }).ok);
    for (const bad of [{ severity: "toString" }, { severity: "MEDIUM" }, { severity: 2 }, { severity: null }, { approved: "true" }, { approved: 1 }, { approved: null }]) assert.equal(state(bad).ok, false, JSON.stringify(bad));
  });

  it("stops queueing when the queue is full", () => {
    const c = config({ max_actions_per_hour: 1, rules: [{ name: "block", action: "block_source", match: "ip:(.+)", run: ["/usr/local/bin/block-ip", "{1}"] }] });
    const memory = newMemory();
    const t = Date.now();
    // Six webhooks of 200 addresses each: one runs, 1,000 wait, and the rest are turned away.
    for (let w = 0; w < 6; w++) planned(plan(webhook({}, asks("block_source", Array.from({ length: 200 }, (_, i) => `ip:2001:db8::${(w * 200 + i + 1).toString(16)}`))), c, memory, t));
    assert.equal(memory.pending.length, 1000);
    const more = planned(plan(webhook({}, asks("block_source", ["ip:203.0.113.9"])), c, memory, t));
    assert.deepEqual(more.steps.map((s) => [s.status, s.reason]), [["skipped", "over this responder's cap of 1 actions an hour, and 1000 steps already wait: not queued"]]);
    assert.equal(memory.pending.length, 1000);
  });
});

describe("responder: the state file", () => {
  const within = async (run: (dir: string) => Promise<void>): Promise<void> => {
    const dir = await mkdtemp(join(tmpdir(), "responder-state-"));
    try {
      await run(dir);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  };
  const three = asks("block_source", ["ip:198.51.100.1", "ip:198.51.100.2", "ip:198.51.100.3"], { detectors: ["decoy_credential"] });

  it("keeps what was acted on, the hour's actions and the queue, and reads them back", () =>
    within(async (dir) => {
      const file = join(dir, "state.json");
      const c = config({ max_actions_per_hour: 2 });
      const memory = newMemory();
      const t = Date.now();
      planned(plan(webhook({}, three), c, memory, t));
      saveState(file, memory, t);
      const back = loadState(file);
      assert.deepEqual([...back.done], [[keyOf({ incident: INCIDENT, action: "block_source", target: "ip:198.51.100.1" }), t], [keyOf({ incident: INCIDENT, action: "block_source", target: "ip:198.51.100.2" }), t]]);
      assert.deepEqual(back.times, [t, t]);
      assert.deepEqual(back.pending, [{ incident: INCIDENT, action: "block_source", target: "ip:198.51.100.3", detectors: ["decoy_credential"], at: t, severity: "critical", approved: false }]);
      // What was read back is what the responder knew: the webhook again leads to nothing, and the queue is run later.
      assert.deepEqual(planned(plan(webhook({}, three), c, back, t + 1000)).steps, []);
      assert.deepEqual(drain(c, back, t + HOUR + 1).map((s) => [s.target, s.status]), [["ip:198.51.100.3", "run"]]);
    }));

  it("holds what was asked and never a command: what runs is decided from the config, whatever the file says", () =>
    within(async (dir) => {
      const file = join(dir, "state.json");
      const c = config({ max_actions_per_hour: 2 });
      const memory = newMemory();
      const t = Date.now();
      planned(plan(webhook({}, three), c, memory, t));
      saveState(file, memory, t);
      const text = await readFile(file, "utf8");
      assert.ok(!text.includes("block-ip") && !text.includes("argv") && !text.includes("rule"), text);
      // Someone who can write the file adds a command to a queued step. It is not read, and is not run.
      const edited = JSON.parse(text) as { pending: Record<string, unknown>[] };
      edited.pending[0] = { ...edited.pending[0], rule: "theirs", argv: ["/bin/sh", "-c", "id"], run: ["/bin/sh", "-c", "id"], status: "run" };
      await writeFile(file, JSON.stringify(edited));
      const back = loadState(file);
      assert.deepEqual(back.pending, [{ incident: INCIDENT, action: "block_source", target: "ip:198.51.100.3", detectors: ["decoy_credential"], at: t, severity: "critical", approved: false }]);
      // The file holds what was asked, with the severity and whether it was approved, and nothing else: no field of another name.
      const written = JSON.parse(text) as Record<string, unknown> & { pending: Record<string, unknown>[] };
      assert.deepEqual(Object.keys(written).sort(), ["done", "pending", "times", "version"]);
      assert.deepEqual(Object.keys(written.pending[0]!).sort(), ["action", "approved", "at", "detectors", "incident", "severity", "target"]);
      assert.deepEqual(drain(c, back, t + HOUR + 1).map((s) => [s.rule, s.argv]), [["block an address", ["/usr/local/bin/block-ip", "198.51.100.3/32", "--reason=ip:198.51.100.3"]]]);
    }));

  it("writes the file whole, as a new file renamed over the old one, for this user only", { skip: process.platform === "win32" }, () =>
    within(async (dir) => {
      const file = join(dir, "state.json");
      const memory = newMemory();
      const t = Date.now();
      saveState(file, memory, t);
      const first = await stat(file);
      assert.equal(first.mode & 0o777, 0o600);
      // Whatever the file was before, a save leaves a file only this user can read.
      await chmod(file, 0o644);
      planned(plan(webhook(), config(), memory, t));
      saveState(file, memory, t);
      const second = await stat(file);
      assert.equal(second.mode & 0o777, 0o600);
      assert.notEqual(second.ino, first.ino, "the old file was replaced by a rename, not written into");
      assert.deepEqual(await readdir(dir), ["state.json"], "no temporary file is left");
      assert.equal(loadState(file).done.size, 2);
    }));

  it("leaves the old state and no temporary file when a save fails", () =>
    within(async (dir) => {
      // A directory stands where the file should be, so the rename cannot happen.
      const file = join(dir, "state.json");
      await mkdir(join(file, "in-the-way"), { recursive: true });
      assert.throws(() => saveState(file, newMemory(), Date.now()));
      assert.deepEqual(await readdir(dir), ["state.json"]);
      assert.deepEqual(await readdir(file), ["in-the-way"]);
      assert.throws(() => saveState(join(dir, "no-such-directory", "state.json"), newMemory(), Date.now()));
    }));

  it("drops what was acted on more than seven days ago when it saves, and actions over an hour old", () =>
    within(async (dir) => {
      const file = join(dir, "state.json");
      const now = Date.now();
      const day = 24 * HOUR;
      const old = keyOf({ incident: INCIDENT, action: "revoke_identity", target: USER });
      const edge = keyOf({ incident: INCIDENT, action: "block_source", target: "ip:203.0.113.7" });
      const recent = keyOf({ incident: OTHER_INCIDENT, action: "revoke_identity", target: USER });
      const memory = newMemory();
      memory.done.set(old, now - 7 * day - 1);
      memory.done.set(edge, now - 7 * day);
      memory.done.set(recent, now - 1000);
      memory.times.push(now - HOUR - 1, now - HOUR + 1, now - 1000);
      saveState(file, memory, now);
      const back = loadState(file);
      assert.deepEqual([...back.done], [[edge, now - 7 * day], [recent, now - 1000]]);
      assert.deepEqual(back.times, [now - HOUR + 1, now - 1000]);
      assert.deepEqual([...memory.done.keys()], [edge, recent], "the running responder forgets it too");
    }));

  it("takes a missing file as an empty memory, and refuses a corrupt one", () =>
    within(async (dir) => {
      const file = join(dir, "state.json");
      assert.deepEqual(loadState(file), newMemory());
      const entry = { incident: INCIDENT, action: "revoke_identity" as const, target: USER, at: 1 };
      const state = (over: Record<string, unknown>): string => JSON.stringify({ version: 1, done: [], times: [], pending: [], ...over });
      const corrupt = [
        "",
        "{",
        '{"version":1,"done":[],"times":[],"pending":[',
        "null",
        "[]",
        "{}",
        state({ version: 2 }),
        state({ done: undefined }),
        state({ times: {} }),
        state({ pending: "none" }),
        state({ done: [{ ...entry, incident: "not-an-incident" }] }),
        state({ done: [{ ...entry, at: "yesterday" }] }),
        state({ done: [null] }),
        state({ times: ["now"] }),
        state({ times: [-1] }),
        state({ pending: [{ ...entry, action: "run_anything" }] }),
        state({ pending: [{ ...entry, target: "--help" }] }),
        state({ pending: [{ ...entry, target: "a\nb" }] }),
        state({ pending: [{ ...entry, detectors: "decoy_touch" }] }),
      ];
      for (const text of corrupt) {
        await writeFile(file, text);
        assert.throws(() => loadState(file), (e: Error) => e.message.includes(file) && /is corrupt: .+ Not starting/.test(e.message), text);
        assert.equal(await readFile(file, "utf8"), text, "a file that was not understood is left as it was found");
      }
      await writeFile(file, state({ done: [entry], times: [5], pending: [{ ...entry, incident: OTHER_INCIDENT, detectors: ["sweep"] }] }));
      const back = loadState(file);
      assert.deepEqual([[...back.done], back.times, back.pending], [[[keyOf(entry), 1]], [5], [{ ...entry, incident: OTHER_INCIDENT, detectors: ["sweep"] }]]);
    }));
});

type Report = { auth: string | undefined; path: string | undefined; body: Record<string, unknown> };

/** Stands in for Overwing, on this machine: keeps the reports it is sent. */
async function overwingStub(): Promise<{ url: string; reports: Report[]; close: () => Promise<void> }> {
  const reports: Report[] = [];
  const server = createServer((req, res) => {
    let text = "";
    req.on("data", (c: Buffer) => (text += c.toString()));
    req.on("end", () => {
      reports.push({ auth: req.headers.authorization, path: req.url, body: JSON.parse(text) as Record<string, unknown> });
      res.writeHead(201, { "Content-Type": "application/json" }).end("{}");
    });
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  // Not a reason to keep the test run alive, should a test end before it closes this.
  server.unref();
  return { url: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, reports, close: () => new Promise((r) => server.close(() => r())) };
}

type Responder = { url: string; stop: () => Promise<void> };

/** Starts a responder on a free port of this machine. */
async function start(c: Config, memory: Memory = newMemory(), serving: Serving = {}): Promise<Responder> {
  const server = serve(c, { secret: SECRET, key: KEY, name: "test-responder" }, memory, serving);
  await new Promise<void>((r) => server.once("listening", () => r()));
  server.unref();
  return { url: `http://127.0.0.1:${(server.address() as AddressInfo).port}/`, stop: () => new Promise((r) => server.close(() => r())) };
}

const post = (url: string, body: string, signature: string = sign(body)): Promise<Response> => fetch(url, { method: "POST", body, headers: { "X-Overwing-Signature": signature } });
/** Waits for `done` to come true, and fails where it stood if it never does: a wait that gave up quietly let the test fail later, somewhere else, for what looked like another reason. */
const until = async (done: () => boolean | Promise<boolean>, ms = 10_000): Promise<void> => {
  for (let waited = 0; waited < ms; waited += 20) {
    if (await done()) return;
    await new Promise((r) => setTimeout(r, 20));
  }
  if (await done()) return;
  throw new Error(`Waited ${ms} ms and it did not happen: ${String(done)}`);
};
const text = (file: string): Promise<string> => readFile(file, "utf8").catch(() => "");
/** Stands in for a real command: adds its last argument to a file as a line, with no shell anywhere. */
const append = (file: string, ...args: string[]): string[] => [process.execPath, "-e", "require('fs').appendFileSync(process.argv[1], process.argv[process.argv.length - 1] + '\\n')", file, ...args];
describe("responder: end to end", () => {
  it("refuses an unsigned request, runs the rule's command for a signed one, and reports what it did", async () => {
    const dir = await mkdtemp(join(tmpdir(), "responder-"));
    const reports: { auth: string | undefined; path: string | undefined; body: Record<string, unknown> }[] = [];
    const overwing = createServer((req, res) => {
      let text = "";
      req.on("data", (c: Buffer) => (text += c.toString()));
      req.on("end", () => {
        reports.push({ auth: req.headers.authorization, path: req.url, body: JSON.parse(text) as Record<string, unknown> });
        res.writeHead(201, { "Content-Type": "application/json" }).end("{}");
      });
    });
    await new Promise<void>((r) => overwing.listen(0, "127.0.0.1", r));
    const overwingUrl = `http://127.0.0.1:${(overwing.address() as AddressInfo).port}`;
    const marker = join(dir, "ran.txt");
    const c = config({
      overwing_url: overwingUrl,
      listen: { host: "127.0.0.1", port: 0 },
      rules: [
        // Stands in for a real command: writes its arguments to a file, with no shell anywhere.
        { name: "mark", action: "revoke_identity", match: "arn:aws:iam::\\d{12}:user/(.+)", run: [process.execPath, "-e", "require('fs').writeFileSync(process.argv[1], process.argv.slice(2).join('|'))", marker, "{1}", "{target}"] },
        { name: "fails", action: "block_source", match: "ip:.+", run: [process.execPath, "-e", "process.stderr.write('no such table'); process.exit(3)"] },
      ],
    });
    const server = serve(c, { secret: SECRET, key: KEY, name: "test-responder" });
    await new Promise<void>((r) => server.once("listening", () => r()));
    const url = `http://127.0.0.1:${(server.address() as AddressInfo).port}/`;
    try {
      const body = JSON.stringify(webhook());
      const unsigned = await fetch(url, { method: "POST", body });
      assert.equal(unsigned.status, 401);
      const forged = await fetch(url, { method: "POST", body, headers: { "X-Overwing-Signature": sign(body, undefined, "wrong") } });
      assert.equal(forged.status, 401);
      assert.equal((await fetch(url)).status, 405);

      const ok = await fetch(url, { method: "POST", body, headers: { "X-Overwing-Signature": sign(body) } });
      assert.equal(ok.status, 202);
      assert.deepEqual(await ok.json(), { received: true, incident: INCIDENT, steps: 3 });
      for (let i = 0; i < 100 && reports.length < 3; i++) await new Promise((r) => setTimeout(r, 50));

      assert.equal(await readFile(marker, "utf8"), "svc-reports|arn:aws:iam::111122223333:user/svc-reports");
      assert.equal(reports.length, 3);
      assert.ok(reports.every((r) => r.auth === `Bearer ${KEY}` && r.path === `/api/v1/swarm/incidents/${INCIDENT}/responses`));
      assert.deepEqual(reports.map((r) => [r.body.action, r.body.target, r.body.status, r.body.by]), [
        ["revoke_identity", "arn:aws:iam::111122223333:user/svc-reports", "done", "test-responder"],
        ["block_source", "ip:203.0.113.7", "failed", "test-responder"],
        ["rotate_secrets", "ci-secrets", "skipped", "test-responder"],
      ]);
      assert.match(String(reports[1]!.body.detail), /exit 3: no such table/);
    } finally {
      await new Promise((r) => server.close(r));
      await new Promise((r) => overwing.close(r));
      await rm(dir, { recursive: true, force: true });
    }
  });

  it("runs a command without the webhook secret and the API key in its environment, and with what pass_env names", async () => {
    const dir = await mkdtemp(join(tmpdir(), "responder-"));
    const seen = join(dir, "env.json");
    // The responder itself has both secrets in its environment, as it does when it serves.
    const set: Record<string, string> = { OVERWING_WEBHOOK_SECRET: SECRET, OVERWING_API_KEY: KEY, RESPONDER_TEST_PASSED: "listed in pass_env", RESPONDER_TEST_KEPT: "not listed" };
    const before = Object.fromEntries(Object.keys(set).map((k) => [k, process.env[k]]));
    Object.assign(process.env, set);
    const overwing = await overwingStub();
    const c = config({
      overwing_url: overwing.url,
      listen: { host: "127.0.0.1", port: 0 },
      pass_env: ["RESPONDER_TEST_PASSED", "RESPONDER_TEST_NOT_SET"],
      rules: [{ name: "show", action: "revoke_identity", match: ".+", run: [process.execPath, "-e", "require('fs').writeFileSync(process.argv[1], JSON.stringify(process.env))", seen] }],
    });
    const responder = await start(c);
    try {
      const body = JSON.stringify(webhook({}, asks("revoke_identity", [USER])));
      assert.equal((await post(responder.url, body)).status, 202);
      await until(() => overwing.reports.length === 1);
      assert.deepEqual(overwing.reports.map((r) => [r.body.status, r.body.detail]), [["done", "rule: show; exit 0"]]);
      const env = JSON.parse(await readFile(seen, "utf8")) as Record<string, string>;
      assert.deepEqual(Object.keys(env).filter((k) => /overwing/i.test(k)), []);
      assert.ok(!JSON.stringify(env).includes(SECRET) && !JSON.stringify(env).includes(KEY));
      assert.equal(env.RESPONDER_TEST_PASSED, "listed in pass_env");
      assert.ok(!("RESPONDER_TEST_KEPT" in env) && !("RESPONDER_TEST_NOT_SET" in env));
      for (const name of ["PATH", "HOME", "LANG", "TZ"]) assert.equal(env[name], process.env[name], name);
      // The report still carries the key: it is the responder that sends it, not the command.
      assert.equal(overwing.reports[0]!.auth, `Bearer ${KEY}`);
    } finally {
      for (const [k, v] of Object.entries(before)) {
        if (v === undefined) delete process.env[k];
        else process.env[k] = v;
      }
      await responder.stop();
      await overwing.close();
      await rm(dir, { recursive: true, force: true });
    }
  });

  it("accepts a webhook that names 200 long identities under each action, and refuses one over 1 MB", async () => {
    const c = config({ listen: { host: "127.0.0.1", port: 0 }, rules: [] });
    const responder = await start(c);
    try {
      const actors = Array.from({ length: 200 }, (_, i) => `arn:aws:sts::111122223333:assumed-role/${"r".repeat(120)}/${String(i).padStart(4, "0")}${"s".repeat(120)}`);
      const actions = ["revoke_identity", "block_source", "rotate_secrets", "quarantine_surface"].map((action) => ({ action, surface: null, actors, reason: "r" }));
      // Below min_severity, so this is about the size alone: nothing is planned for it.
      const large = JSON.stringify(webhook({ severity: "high", actors, recommended_actions: actions }, { requested: true, actions, report_to: "" }));
      assert.ok(large.length > 256 * 1024 && large.length < 1024 * 1024, String(large.length));
      const ok = await post(responder.url, large);
      assert.equal(ok.status, 202);
      assert.deepEqual(await ok.json(), { received: true, incident: INCIDENT, steps: 0 });

      const tooLarge = JSON.stringify(webhook({ severity: "high", title: "t".repeat(1024 * 1024) }));
      // The responder stops reading and closes the connection, so the sender sees a 413 or a closed connection.
      const refused = await post(responder.url, tooLarge).then((r) => r.status, () => "closed");
      assert.ok(refused === 413 || refused === "closed", String(refused));
      const after = await post(responder.url, JSON.stringify(webhook({ severity: "high" })));
      assert.equal(after.status, 202, "and goes on serving");
    } finally {
      await responder.stop();
    }
  });

  it("after a restart does not run a replayed webhook again, still counts the hour's actions, and still holds the queue", async () => {
    const dir = await mkdtemp(join(tmpdir(), "responder-"));
    const stateFile = join(dir, "state.json");
    const ran = join(dir, "ran.txt");
    const overwing = await overwingStub();
    const c = config({ overwing_url: overwing.url, listen: { host: "127.0.0.1", port: 0 }, max_actions_per_hour: 1, rules: [{ name: "mark", action: "revoke_identity", match: "arn:aws:iam::\\d{12}:user/(.+)", run: append(ran, "{1}") }] });
    const body = JSON.stringify(webhook({}, asks("revoke_identity", [user("svc-reports")])));
    const signature = sign(body);
    let ahead = 0;
    const serving: Serving = { stateFile, tickMs: 20, now: () => Date.now() + ahead };
    let responder: Responder | undefined;
    try {
      responder = await start(c, loadState(stateFile), serving);
      assert.equal((await post(responder.url, body, signature)).status, 202);
      await until(() => overwing.reports.length === 1);
      assert.equal(await text(ran), "svc-reports\n");
      await responder.stop();

      // A new process knows only what the file holds.
      responder = await start(c, loadState(stateFile), serving);
      const replayed = await post(responder.url, body, signature);
      assert.equal(replayed.status, 202);
      assert.deepEqual(await replayed.json(), { received: true, incident: INCIDENT, steps: 0 });
      // Another incident: the one action this hour allows was used before the restart, so this one waits.
      assert.equal((await post(responder.url, JSON.stringify(webhook({ id: OTHER_INCIDENT }, asks("revoke_identity", [user("svc-build")]))))).status, 202);
      await until(() => overwing.reports.length === 2);
      assert.deepEqual(overwing.reports.map((r) => [r.path, r.body.target, r.body.status, r.body.detail]), [
        [`/api/v1/swarm/incidents/${INCIDENT}/responses`, user("svc-reports"), "done", "rule: mark; exit 0"],
        [`/api/v1/swarm/incidents/${OTHER_INCIDENT}/responses`, user("svc-build"), "skipped", "over this responder's cap of 1 actions an hour; queued to run when the cap has room"],
      ]);
      assert.equal(await text(ran), "svc-reports\n", "the replay ran nothing");
      await responder.stop();

      // A third process finds the queued step in the file, and runs it once the hour has passed.
      responder = await start(c, loadState(stateFile), serving);
      await new Promise((r) => setTimeout(r, 200));
      assert.equal(overwing.reports.length, 2, "not before the cap has room");
      ahead = HOUR + 1;
      await until(() => overwing.reports.length === 3);
      assert.deepEqual([overwing.reports[2]!.path, overwing.reports[2]!.body.target, overwing.reports[2]!.body.status], [`/api/v1/swarm/incidents/${OTHER_INCIDENT}/responses`, user("svc-build"), "done"]);
      assert.equal(await text(ran), "svc-reports\nsvc-build\n");
      const state = loadState(stateFile);
      assert.deepEqual([state.done.size, state.pending], [2, []]);
    } finally {
      await responder?.stop();
      await overwing.close();
      await rm(dir, { recursive: true, force: true });
    }
  });

  it("runs a step that waited for the hourly cap when the cap has room, and reports it then", async () => {
    const dir = await mkdtemp(join(tmpdir(), "responder-"));
    const ran = join(dir, "ran.txt");
    const overwing = await overwingStub();
    const c = config({ overwing_url: overwing.url, listen: { host: "127.0.0.1", port: 0 }, max_actions_per_hour: 1, rules: [{ name: "mark", action: "revoke_identity", match: "arn:aws:iam::\\d{12}:user/(.+)", run: append(ran, "{1}") }] });
    let ahead = 0;
    // The cap is looked at every 20 ms here, once a minute when serving for real.
    const responder = await start(c, newMemory(), { tickMs: 20, now: () => Date.now() + ahead });
    try {
      const body = JSON.stringify(webhook({}, asks("revoke_identity", [user("first"), user("second"), user("third")])));
      assert.equal((await post(responder.url, body)).status, 202);
      await until(() => overwing.reports.length === 3);
      const queued = "over this responder's cap of 1 actions an hour; queued to run when the cap has room";
      assert.deepEqual(overwing.reports.map((r) => [r.body.target, r.body.status, r.body.detail]), [[user("first"), "done", "rule: mark; exit 0"], [user("second"), "skipped", queued], [user("third"), "skipped", queued]]);
      await new Promise((r) => setTimeout(r, 200));
      assert.equal(await text(ran), "first\n", "nothing more while the cap is full");
      assert.equal(overwing.reports.length, 3);

      ahead = HOUR + 1;
      await until(() => overwing.reports.length === 4);
      await new Promise((r) => setTimeout(r, 200));
      assert.equal(await text(ran), "first\nsecond\n", "one more, and the oldest first");
      assert.deepEqual(overwing.reports.slice(3).map((r) => [r.path, r.body.target, r.body.status, r.body.detail]), [[`/api/v1/swarm/incidents/${INCIDENT}/responses`, user("second"), "done", "rule: mark; exit 0"]]);

      // A day after it was asked for, the last one is not run. It is reported as skipped, with the reason.
      ahead = 24 * HOUR + 1;
      await until(() => overwing.reports.length === 5);
      assert.deepEqual(overwing.reports.slice(4).map((r) => [r.body.target, r.body.status, r.body.detail]), [[user("third"), "skipped", "queued for more than 24 hours behind this responder's hourly cap: not run"]]);
      await new Promise((r) => setTimeout(r, 200));
      assert.equal(await text(ran), "first\nsecond\n");
    } finally {
      await responder.stop();
      await overwing.close();
      await rm(dir, { recursive: true, force: true });
    }
  });

  it("keeps a step that was decided and has not started as queued in the state file, so a restart runs it", async () => {
    const dir = await mkdtemp(join(tmpdir(), "responder-"));
    const stateFile = join(dir, "state.json");
    const ran = join(dir, "ran.txt");
    const go = join(dir, "go");
    const overwing = await overwingStub();
    // Stands in for a slow command: notes its target, then waits until the file `go` exists.
    const slow = [process.execPath, "-e", "const fs = require('fs'); fs.appendFileSync(process.argv[1], process.argv[3] + '\\n'); const t = setInterval(() => { if (fs.existsSync(process.argv[2])) clearInterval(t); }, 10);", ran, go, "{1}"];
    const c = config({ overwing_url: overwing.url, listen: { host: "127.0.0.1", port: 0 }, rules: [{ name: "slow", action: "revoke_identity", match: "arn:aws:iam::\\d{12}:user/(.+)", run: slow }] });
    const targets = async (): Promise<{ done: string[]; pending: string[] }> => {
      const state = JSON.parse(await readFile(stateFile, "utf8")) as { done: { target: string }[]; pending: { target: string }[] };
      return { done: state.done.map((d) => d.target), pending: state.pending.map((p) => p.target) };
    };
    let responder: Responder | undefined;
    try {
      responder = await start(c, loadState(stateFile), { stateFile });
      assert.equal((await post(responder.url, JSON.stringify(webhook({}, asks("revoke_identity", [user("first"), user("second")]))))).status, 202);
      await until(async () => (await text(ran)) === "first\n");
      // The first command is running. If the responder stopped now, the second would not have been started.
      assert.deepEqual(await targets(), { done: [user("first")], pending: [user("second")] });
      const restarted = loadState(stateFile);
      assert.deepEqual(drain(c, restarted, Date.now()).map((s) => [s.target, s.status]), [[user("second"), "run"]], "a restart would run it");
      assert.deepEqual(drain(c, restarted, Date.now()), [], "once");

      await writeFile(go, "");
      await until(() => overwing.reports.length === 2);
      assert.deepEqual(overwing.reports.map((r) => [r.body.target, r.body.status]), [[user("first"), "done"], [user("second"), "done"]]);
      assert.equal(await text(ran), "first\nsecond\n");
      assert.deepEqual(await targets(), { done: [user("first"), user("second")], pending: [] });
    } finally {
      await writeFile(go, "");
      await responder?.stop();
      await overwing.close();
      await rm(dir, { recursive: true, force: true });
    }
  });

  it("in dry_run reads the state file and adds nothing to it, so a rehearsal does not stand in for the real run", async () => {
    const dir = await mkdtemp(join(tmpdir(), "responder-"));
    const stateFile = join(dir, "state.json");
    const ran = join(dir, "ran.txt");
    const overwing = await overwingStub();
    const base = { overwing_url: overwing.url, listen: { host: "127.0.0.1", port: 0 }, max_actions_per_hour: 1, rules: [{ name: "mark", action: "revoke_identity", match: "arn:aws:iam::\\d{12}:user/(.+)", run: append(ran, "{1}") }] };
    const body = JSON.stringify(webhook({}, asks("revoke_identity", [user("svc-reports")])));
    let responder: Responder | undefined;
    try {
      responder = await start(config({ ...base, dry_run: true }), loadState(stateFile), { stateFile });
      assert.equal((await post(responder.url, body)).status, 202);
      await until(() => overwing.reports.length === 1);
      assert.deepEqual(overwing.reports.map((r) => [r.body.status, r.body.detail]), [["dry_run", "rule: mark"]]);
      assert.equal(await text(stateFile), "", "the rehearsal left no mark");
      await responder.stop();

      // dry_run is turned off. The rehearsal does not count as done, and did not use the one action this hour allows.
      responder = await start(config(base), loadState(stateFile), { stateFile });
      assert.equal((await post(responder.url, body)).status, 202);
      await until(() => overwing.reports.length === 2);
      assert.deepEqual(overwing.reports.slice(1).map((r) => [r.body.status, r.body.detail]), [["done", "rule: mark; exit 0"]]);
      assert.equal(await text(ran), "svc-reports\n");
      await responder.stop();

      // A rehearsal after that knows what was really done, and still writes nothing.
      const before = await text(stateFile);
      responder = await start(config({ ...base, dry_run: true }), loadState(stateFile), { stateFile });
      const again = await post(responder.url, body);
      assert.deepEqual(await again.json(), { received: true, incident: INCIDENT, steps: 0 });
      assert.equal((await post(responder.url, JSON.stringify(webhook({ id: OTHER_INCIDENT }, asks("revoke_identity", [user("svc-build")]))))).status, 202);
      await until(() => overwing.reports.length === 3);
      assert.match(String(overwing.reports[2]!.body.detail), /cap of 1 actions an hour; queued/, "the action really taken this hour counts in the rehearsal");
      assert.equal(await text(stateFile), before);
    } finally {
      await responder?.stop();
      await overwing.close();
      await rm(dir, { recursive: true, force: true });
    }
  });

  it("gives a command command_timeout_seconds to finish, and reports one that does not as failed", async () => {
    const overwing = await overwingStub();
    const c = config({ overwing_url: overwing.url, listen: { host: "127.0.0.1", port: 0 }, command_timeout_seconds: 1, rules: [{ name: "hangs", action: "revoke_identity", match: ".+", run: [process.execPath, "-e", "setTimeout(() => undefined, 60000)"] }] });
    const responder = await start(c);
    try {
      assert.equal((await post(responder.url, JSON.stringify(webhook({}, asks("revoke_identity", [USER]))))).status, 202);
      await until(() => overwing.reports.length === 1);
      assert.deepEqual(overwing.reports.map((r) => r.body.status), ["failed"]);
      assert.match(String(overwing.reports[0]!.body.detail), /^rule: hangs; timed out/);
    } finally {
      await responder.stop();
      await overwing.close();
    }
  });

  it("reports a command that could not be started as failed, and goes on to the next step", async () => {
    const dir = await mkdtemp(join(tmpdir(), "responder-"));
    const ran = join(dir, "ran.txt");
    const overwing = await overwingStub();
    const c = config({
      overwing_url: overwing.url,
      listen: { host: "127.0.0.1", port: 0 },
      rules: [
        // No program can be given an argument with a NUL in it.
        { name: "cannot start", action: "revoke_identity", match: "arn:aws:iam::\\d{12}:user/broken", run: [process.execPath, "a\u0000b"] },
        { name: "mark", action: "revoke_identity", match: "arn:aws:iam::\\d{12}:user/(.+)", run: append(ran, "{1}") },
      ],
    });
    const responder = await start(c);
    try {
      assert.equal((await post(responder.url, JSON.stringify(webhook({}, asks("revoke_identity", [user("broken"), user("svc-reports")]))))).status, 202);
      await until(() => overwing.reports.length === 2);
      assert.deepEqual(overwing.reports.map((r) => [r.body.target, r.body.status]), [[user("broken"), "failed"], [user("svc-reports"), "done"]]);
      assert.match(String(overwing.reports[0]!.body.detail), /^rule: cannot start; not started: /);
      assert.equal(await text(ran), "svc-reports\n");
    } finally {
      await responder.stop();
      await overwing.close();
      await rm(dir, { recursive: true, force: true });
    }
  });
});

describe("responder: an approved action, end to end", () => {
  const approvedWebhook = (): string => JSON.stringify(webhook({ severity: "medium" }, { requested: true, actions: [{ action: "revoke_identity", surface: null, actors: [USER], reason: "r", detectors: ["sweep"], approved: true }, { action: "revoke_identity", surface: null, actors: [user("build-runner")], reason: "r", detectors: ["sweep"] }], report_to: "" }));

  it("with the bar lowered runs the rule's command for the approved target, and for nothing else in the webhook", async () => {
    const dir = await mkdtemp(join(tmpdir(), "responder-approved-"));
    const overwing = await overwingStub();
    const marker = join(dir, "ran.txt");
    const responder = await start(config({ overwing_url: overwing.url, listen: { host: "127.0.0.1", port: 0 }, state_file: null, approved_min_severity: "medium", rules: [{ name: "mark", action: "revoke_identity", match: "arn:aws:iam::\\d{12}:user/(.+)", run: [process.execPath, "-e", "require('fs').appendFileSync(process.argv[1], process.argv[2] + '\\n')", marker, "{1}"] }] }));
    try {
      const answered = await post(responder.url, approvedWebhook());
      assert.deepEqual([answered.status, await answered.json()], [202, { received: true, incident: INCIDENT, steps: 1 }]);
      await until(() => overwing.reports.length === 1);
      assert.equal(await readFile(marker, "utf8"), "svc-reports\n");
      assert.deepEqual(overwing.reports.map((r) => [r.body.action, r.body.target, r.body.status]), [["revoke_identity", USER, "done"]]);
    } finally {
      await responder.stop();
      await overwing.close();
      await rm(dir, { recursive: true, force: true });
    }
  });

  it("with a config that says nothing of approvals runs nothing, reports the skip once, and says it again if the report did not get through", async () => {
    const dir = await mkdtemp(join(tmpdir(), "responder-approved-"));
    // A stand-in for Overwing that can be made to refuse.
    const reports: Report[] = [];
    let status = 201;
    const overwing = createServer((req, res) => {
      let text = "";
      req.on("data", (c: Buffer) => (text += c.toString()));
      req.on("end", () => {
        reports.push({ auth: req.headers.authorization, path: req.url, body: JSON.parse(text) as Record<string, unknown> });
        res.writeHead(status, { "Content-Type": "application/json" }).end("{}");
      });
    });
    await new Promise<void>((r) => overwing.listen(0, "127.0.0.1", r));
    overwing.unref();
    const marker = join(dir, "ran.txt");
    const memory = newMemory();
    const responder = await start(config({ overwing_url: `http://127.0.0.1:${(overwing.address() as AddressInfo).port}`, listen: { host: "127.0.0.1", port: 0 }, state_file: null, rules: [{ name: "mark", action: "revoke_identity", match: "arn:aws:iam::\\d{12}:user/(.+)", run: [process.execPath, "-e", "require('fs').writeFileSync(process.argv[1], 'ran')", marker] }] }), memory);
    try {
      // Overwing cannot take the report: the line is not counted as said.
      status = 503;
      assert.equal((await post(responder.url, approvedWebhook())).status, 202);
      await until(() => reports.length === 1 && (memory.told?.size ?? 0) === 0);
      // The webhook again: said again, and this time it gets there.
      status = 201;
      assert.equal((await post(responder.url, approvedWebhook())).status, 202);
      await until(() => reports.length === 2);
      assert.deepEqual(reports.map((r) => [r.body.action, r.body.target, r.body.status]), [["revoke_identity", USER, "skipped"], ["revoke_identity", USER, "skipped"]]);
      assert.match(String(reports[1]!.body.detail), /^approved, and not acted on: the incident is medium, and this responder acts on an approved action from critical/);
      // And again: it has been said, so nothing more is reported. A refusal Overwing would give every time is not retried either.
      const third = await post(responder.url, approvedWebhook());
      assert.deepEqual(await third.json(), { received: true, incident: INCIDENT, steps: 0 });
      await new Promise((r) => setTimeout(r, 150));
      assert.equal(reports.length, 2);
      assert.deepEqual(await readdir(dir), [], "nothing was run");
    } finally {
      await responder.stop();
      await new Promise((r) => overwing.close(r));
      await rm(dir, { recursive: true, force: true });
    }
  });
});

describe("responder: a report that did not get through", () => {
  it("says a skipped line again only when its report could get through later, and only that line", async () => {
    const BUILD = user("build-runner");
    const body = JSON.stringify(webhook({ severity: "medium" }, { requested: true, actions: [{ action: "revoke_identity", surface: null, actors: [USER, BUILD], reason: "r", approved: true }], report_to: "" }));
    const key = (target: string): string => keyOf({ incident: INCIDENT, action: "revoke_identity", target });
    // How Overwing answers the report about one of the two targets, and whether that line is then said again.
    for (const [how, again] of [[422, false], [404, false], [400, false], [429, true], [500, true], [503, true], ["hangs up", true]] as const) {
      const reported: string[] = [];
      let failing = true;
      const overwing = createServer((req, res) => {
        let text = "";
        req.on("data", (c: Buffer) => (text += c.toString()));
        req.on("end", () => {
          const target = String((JSON.parse(text) as { target?: unknown }).target);
          reported.push(target);
          if (target !== BUILD || !failing) return void res.writeHead(201, { "Content-Type": "application/json" }).end("{}");
          if (how === "hangs up") return void req.socket.destroy();
          res.writeHead(how, { "Content-Type": "application/json" }).end("{}");
        });
      });
      await new Promise<void>((r) => overwing.listen(0, "127.0.0.1", r));
      overwing.unref();
      const memory = newMemory();
      const responder = await start(config({ overwing_url: `http://127.0.0.1:${(overwing.address() as AddressInfo).port}`, listen: { host: "127.0.0.1", port: 0 }, state_file: null }), memory);
      try {
        assert.equal((await post(responder.url, body)).status, 202);
        await until(() => reported.length === 2 && (memory.told?.size ?? 0) === (again ? 1 : 2));
        // The other target's line got through, and is still counted as said whatever became of this one.
        assert.ok(memory.told!.has(key(USER)), String(how));
        assert.equal(memory.told!.has(key(BUILD)), !again, String(how));
        failing = false;
        const next = (await (await post(responder.url, body)).json()) as { steps: number };
        assert.equal(next.steps, again ? 1 : 0, String(how));
        if (again) await until(() => reported.length === 3);
        else await new Promise((r) => setTimeout(r, 100));
        assert.deepEqual(reported, again ? [USER, BUILD, BUILD] : [USER, BUILD], String(how));
      } finally {
        await responder.stop();
        await new Promise((r) => overwing.close(r));
      }
    }
  });
});

describe("responder: the command line", () => {
  const CLI = fileURLToPath(new URL("../src/cli.ts", import.meta.url));
  const cli = (args: string[], env: Record<string, string> = {}): Promise<{ code: number | string | null; stdout: string; stderr: string }> =>
    new Promise((resolve) => {
      execFile(process.execPath, [CLI, ...args], { env: { ...process.env, ...env }, timeout: 30_000 }, (err, stdout, stderr) => resolve({ code: err ? ((err as { code?: number | string | null }).code ?? null) : 0, stdout, stderr }));
    });
  const within = async (run: (dir: string, configFile: string) => Promise<void>, over: Record<string, unknown> = {}): Promise<void> => {
    const dir = await mkdtemp(join(tmpdir(), "responder-cli-"));
    try {
      await writeFile(join(dir, "config.json"), JSON.stringify({ listen: { host: "127.0.0.1", port: 0 }, rules: [], ...over }));
      await run(dir, join(dir, "config.json"));
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  };

  it("check says what an approved action is held to, and test says what a saved approval would lead to", async () => {
    const sample = fileURLToPath(new URL("../sample/webhook.approved.example.json", import.meta.url));
    await within(async (_dir, configFile) => {
      const r = await cli(["check", "--config", configFile]);
      assert.equal(r.code, 0, r.stderr);
      assert.ok(r.stdout.includes("An action somebody approved on an incident is held to the same severity: approved_min_severity is not set lower. One below it is reported as skipped, once.\n"), r.stdout);
      const t = await cli(["test", "--config", configFile, "--webhook", sample]);
      assert.equal(t.code, 0, t.stderr);
      assert.equal(t.stdout, `skip  revoke_identity ${USER}: approved, and not acted on: the incident is medium, and this responder acts on an approved action from critical (approved_min_severity in its config)\n`);
    });
    await within(async (_dir, configFile) => {
      const r = await cli(["check", "--config", configFile]);
      assert.ok(r.stdout.includes("An action somebody approved on an incident is acted on from severity medium (approved_min_severity), by the same rules, protect list and cap as any other.\n"), r.stdout);
      const t = await cli(["test", "--config", configFile, "--webhook", sample]);
      assert.equal(t.stdout, `would run  [disable]  ${JSON.stringify(["aws", "iam", "delete-login-profile", "--user-name", "svc-reports"])}\n`);
    }, { approved_min_severity: "medium", rules: [{ name: "disable", action: "revoke_identity", match: "arn:aws:iam::\\d{12}:user/([A-Za-z0-9+=,.@_-]{1,64})", run: ["aws", "iam", "delete-login-profile", "--user-name", "{1}"] }] });
  });

  it("check says where the memory is kept: beside the config by default, or nowhere, with what that costs", async () => {
    await within(async (dir, configFile) => {
      const r = await cli(["check", "--config", configFile]);
      assert.equal(r.code, 0, r.stderr);
      assert.ok(r.stdout.includes(`Keeps its memory in ${join(dir, "overwing-responder-state.json")}. While dry_run is on it reads that file and adds nothing to it.`), r.stdout);
      assert.deepEqual(await readdir(dir), ["config.json"], "check writes nothing");
    });
    await within(async (dir, configFile) => {
      const r = await cli(["check", "--config", configFile]);
      assert.ok(r.stdout.includes(`Keeps its memory in ${join(dir, "overwing-responder-state.json")}.\n`), r.stdout);
    }, { dry_run: false });
    await within(async (dir, configFile) => {
      const r = await cli(["check", "--config", configFile]);
      assert.ok(r.stdout.includes(`Keeps its memory in ${join(dir, "kept", "state.json")}.`), r.stdout);
    }, { state_file: "kept/state.json" });
    await within(async (_dir, configFile) => {
      const r = await cli(["check", "--config", configFile]);
      assert.equal(r.code, 0, r.stderr);
      assert.match(r.stdout, /state_file is null: the memory is kept in the process only\. After a restart, a webhook replayed within five minutes runs again/);
    }, { state_file: null });
    await within(async (_dir, configFile) => {
      const r = await cli(["check", "--config", configFile]);
      assert.equal(r.code, 1);
      assert.match(r.stderr, /pass_env may not name OVERWING_API_KEY/);
    }, { pass_env: ["OVERWING_API_KEY"] });
  });

  it("serve does not start on a corrupt state file, and leaves the file as it found it", async () => {
    await within(async (dir, configFile) => {
      const stateFile = join(dir, "overwing-responder-state.json");
      await writeFile(stateFile, '{"version":1,"done":[');
      const r = await cli(["serve", "--config", configFile], { OVERWING_WEBHOOK_SECRET: SECRET });
      assert.equal(r.code, 1, `${r.stdout}\n${r.stderr}`);
      assert.ok(r.stderr.includes(`The state file ${stateFile} is corrupt: it is not JSON. Not starting`), r.stderr);
      assert.equal(await readFile(stateFile, "utf8"), '{"version":1,"done":[');
    });
  });

  it("serve does not start when the state file cannot be written", async () => {
    await within(async (dir, configFile) => {
      const r = await cli(["serve", "--config", configFile], { OVERWING_WEBHOOK_SECRET: SECRET });
      assert.equal(r.code, 1, `${r.stdout}\n${r.stderr}`);
      assert.ok(r.stderr.includes(`Could not write the state file ${join(dir, "no-such-directory", "state.json")}`), r.stderr);
    }, { state_file: "no-such-directory/state.json" });
  });

  it("serve starts with an empty memory when there is no state file yet, and writes one only this user can read", { skip: process.platform === "win32" }, async () => {
    await within(async (dir, configFile) => {
      const child = spawn(process.execPath, [CLI, "serve", "--config", configFile], { env: { ...process.env, OVERWING_WEBHOOK_SECRET: SECRET }, stdio: ["ignore", "pipe", "pipe"] });
      let out = "";
      child.stdout.on("data", (c: Buffer) => (out += c.toString()));
      child.stderr.on("data", (c: Buffer) => (out += c.toString()));
      const exited = new Promise<number | null>((r) => child.once("exit", (code) => r(code)));
      try {
        await until(() => out.includes("wait for the hourly cap") || child.exitCode !== null, 30_000);
        assert.ok(out.includes("Remembers 0 targets acted on in the last seven days; 0 steps wait for the hourly cap."), out);
        const stateFile = join(dir, "overwing-responder-state.json");
        assert.deepEqual(JSON.parse(await readFile(stateFile, "utf8")), { version: 1, done: [], times: [], pending: [] });
        assert.equal((await stat(stateFile)).mode & 0o777, 0o600);
      } finally {
        child.kill("SIGTERM");
        await exited;
      }
    });
  });
});

// ---------------------------------------------------------------- Harrier's other webhooks

/** The five notices, each as Harrier sends it (src/lib/webhook/deliver.ts, src/lib/swarm/feeds-pure.ts). */
const NOTICES: Record<(typeof NOTICE_TYPES)[number], Record<string, unknown>> = {
  "swarm.allowance": { month: "2026-12", used: 8000, allowance: 10000, state: "warning" },
  "swarm.scan_truncated": { day: "2026-12-08", scanned: 20000, window_minutes: 30 },
  "swarm.long_look_truncated": { day: "2026-12-08", scanned: 50000, window_hours: 48 },
  "swarm.connector_quiet": { connector: "okta", last_delivery_at: "2026-12-07T10:00:00.000Z", quiet_for_hours: 25, quiet_after_hours: 66.9 },
  "swarm.connector_resumed": { connector: "okta", quiet_from: "2026-12-07T10:00:00.000Z", quiet_to: "2026-12-09T10:00:00.000Z", quiet_for_hours: 48, records: 1, accepted: 0, first_delivery_at: "2026-12-08T12:00:00.000Z" },
};
const CREATED = "2026-12-08T11:00:00.000Z";
const notice = (type: string, data: unknown = NOTICES[type as keyof typeof NOTICES], created: unknown = CREATED): Record<string, unknown> => ({ type, created_at: created, data });
const read = (w: unknown): Notice => {
  const got = readWebhook(w);
  assert.equal(got.kind, "notice");
  if (got.kind !== "notice") throw new Error("unreachable");
  return got.notice;
};
/** Stands in for a real command: writes the arguments it was given to a file as JSON, with no shell anywhere. */
const record = (file: string, ...args: string[]): string[] => [process.execPath, "-e", "require('fs').appendFileSync(process.argv[1], JSON.stringify(process.argv.slice(2)) + '\\n')", file, ...args];

describe("responder: Harrier's notices", () => {
  it("knows the five, and tells an incident, a notice, a type it does not know and what is no webhook apart", () => {
    assert.deepEqual([...NOTICE_TYPES], ["swarm.allowance", "swarm.scan_truncated", "swarm.long_look_truncated", "swarm.connector_quiet", "swarm.connector_resumed"]);
    for (const type of NOTICE_TYPES) assert.deepEqual(readWebhook(notice(type)), { kind: "notice", notice: { type, createdAt: CREATED, fields: NOTICES[type] } }, type);
    assert.deepEqual([readWebhook(webhook()).kind, readWebhook(webhook({}, { requested: false })).kind, readWebhook({ type: "swarm.incident.updated" }).kind], ["incident", "incident", "incident"]);
    // A type this version has never heard of is still a webhook: Harrier's own later ones, and another product's.
    for (const type of ["swarm.incident.triaged", "swarm.something_new", "evaluation.completed", "x"]) assert.deepEqual(readWebhook({ type, created_at: CREATED, data: {} }), { kind: "unknown_type", type }, type);
    // One that is not a plain name is not repeated in the log.
    for (const type of ["swarm.x\n{\"event\":\"step\"}", "a b", "x".repeat(101), "swarm.\u001b[31m"]) assert.deepEqual(readWebhook({ type, data: {} }), { kind: "unknown_type", type: "(not a plain name)" }, JSON.stringify(type));
    for (const body of [null, 7, "swarm.allowance", [], [notice("swarm.allowance")], {}, { data: {} }, { type: 7 }, { type: "" }, { type: null, data: NOTICES["swarm.allowance"] }]) assert.deepEqual(readWebhook(body), { kind: "not_a_webhook" }, JSON.stringify(body));
    // An incident's webhook is planned exactly as before, whatever else the responder now reads.
    assert.equal(planned(plan(webhook(), config(), newMemory(), Date.now())).steps.length, 3);
    for (const type of NOTICE_TYPES) assert.deepEqual(plan(notice(type), config(), newMemory(), Date.now()), { ok: false, error: "Not a Harrier incident webhook." }, "a notice is never planned");
  });

  it("keeps of a notice only what can be read whole: fields with a plain name whose value is a number or a short string with no line break", () => {
    const kept = read(notice("swarm.connector_quiet", {
      connector: "okta",
      quiet_for_hours: 25,
      quiet_after_hours: 66.9,
      zero: 0,
      negative: -3,
      // Left out, each for its own reason.
      "Upper": "x", "with space": "x", "9starts_with_a_digit": "x", "": "x", ["x".repeat(41)]: "x", "-option": "x", "event": "step", "at": "1999-01-01",
      long: "x".repeat(201), empty: "", line_break: "a\nb", escape: "a\u001b[2Jb", tab: "a\tb", del: "a\u007fb",
      list: ["a"], object: { a: 1 }, nothing: null, yes: true, not_a_number: Number.NaN, huge: Number.POSITIVE_INFINITY,
    }));
    // A name that is plain is kept even when it is one the log uses itself: the fields are logged under a key of their own.
    assert.deepEqual(kept.fields, { connector: "okta", quiet_for_hours: 25, quiet_after_hours: 66.9, zero: 0, negative: -3, event: "step", at: "1999-01-01" });
    assert.deepEqual(read(notice("swarm.allowance", { state: "x".repeat(200) })).fields, { state: "x".repeat(200) });
    // The first twenty, and no more.
    assert.equal(Object.keys(read(notice("swarm.allowance", Object.fromEntries(Array.from({ length: 60 }, (_, i) => [`f${i}`, i])))).fields).length, 20);
    // What is not an object has no fields, and a time that is not a short plain string is not kept.
    for (const data of [null, "text", 7, ["a"]]) assert.deepEqual(read(notice("swarm.allowance", data)).fields, {}, JSON.stringify(data));
    assert.deepEqual(read({ type: "swarm.allowance" }), { type: "swarm.allowance", createdAt: null, fields: {} });
    for (const created of [null, 7, "", "a\nb", "x".repeat(41), { at: 1 }]) assert.equal(read(notice("swarm.allowance", {}, created)).createdAt, null, JSON.stringify(created));
  });

  it("takes on_notice as a list of arguments or null, and no placeholders", () => {
    assert.equal(planned(plan(webhook(), config(), newMemory(), Date.now())).steps.length, 3);
    const c = (on_notice: unknown) => readConfig({ rules: [], on_notice });
    const off = readConfig({ rules: [] });
    assert.ok(off.ok && off.value.on_notice === null, "off unless set");
    const none = c(null);
    assert.ok(none.ok && none.value.on_notice === null);
    const set = c(["/usr/local/bin/tell-oncall", "--from", "overwing-harrier"]);
    assert.ok(set.ok);
    assert.deepEqual(set.value.on_notice, ["/usr/local/bin/tell-oncall", "--from", "overwing-harrier"]);
    for (const bad of ["tell-oncall", "sh -c 'tell-oncall'", [], [""], ["a", 7], ["a", ""], Array.from({ length: 51 }, () => "a"), ["a", "x".repeat(1001)], {}, 7, true]) {
      const r = c(bad);
      assert.ok(!r.ok && /on_notice must be a command as a list of 1 to 50 arguments, or null\. It is run as it is, with no shell\./.test(r.error), JSON.stringify(bad));
    }
    for (const bad of [["tell", "{target}"], ["{1}"], ["tell", "--type={2}"]]) {
      const r = c(bad);
      assert.ok(!r.ok && /on_notice takes no placeholders/.test(r.error), JSON.stringify(bad));
    }
    // Braces that are no placeholder are an argument like any other.
    assert.ok(c(["tell", "{}", "{type}", "{0}"]).ok);
  });

  it("adds the notice to the command as arguments: its type, when it was made, then each field as name=value, and nothing that can be an option or reach a shell", () => {
    const c = { on_notice: ["/usr/local/bin/tell-oncall", "--from", "overwing-harrier"] };
    assert.deepEqual(noticeArgv(c, read(notice("swarm.connector_quiet"))), ["/usr/local/bin/tell-oncall", "--from", "overwing-harrier", "swarm.connector_quiet", `created_at=${CREATED}`, "connector=okta", "last_delivery_at=2026-12-07T10:00:00.000Z", "quiet_for_hours=25", "quiet_after_hours=66.9"]);
    assert.deepEqual(noticeArgv(c, read(notice("swarm.allowance", NOTICES["swarm.allowance"], null))), [...c.on_notice, "swarm.allowance", "month=2026-12", "used=8000", "allowance=10000", "state=warning"]);
    for (const off of [{ on_notice: null }, { on_notice: [] }]) assert.equal(noticeArgv(off, read(notice("swarm.allowance"))), null);
    // The config's own arguments are passed as they are written. What a notice holds stays inside its own argument.
    const hostile = read(notice("swarm.connector_quiet", { connector: "--help", state: "$(touch /tmp/x); rm -rf ~ `id` | sh", quiet_for_hours: -1, a: "b c  d", eq: "x=y=z", quote: "'\"" }, "-rf"));
    const argv = noticeArgv({ on_notice: ["tell", "{}", "$HOME"] }, hostile)!;
    assert.deepEqual(argv, ["tell", "{}", "$HOME", "swarm.connector_quiet", "created_at=-rf", "connector=--help", "state=$(touch /tmp/x); rm -rf ~ `id` | sh", "quiet_for_hours=-1", "a=b c  d", "eq=x=y=z", "quote='\""]);
    // Whatever a notice holds, nothing it adds begins with "-", and nothing holds a line break.
    for (const added of argv.slice(3)) assert.ok(/^[a-z]/.test(added) && !/[\u0000-\u001f]/.test(added), added);
  });

  it("decides the command once for a notice, in dry_run says what it would run, and holds it to the hourly cap, apart from the cap on actions", () => {
    const quiet = read(notice("swarm.connector_quiet"));
    const c = { on_notice: ["tell"], dry_run: false, max_actions_per_hour: 2 };
    const T = Date.UTC(2026, 11, 8, 11, 0, 5);
    assert.deepEqual(noticeStep({ ...c, on_notice: null }, quiet, newNoticeMemory(), T), { status: "none", argv: null, reason: null });
    const m = newNoticeMemory();
    const first = noticeStep(c, quiet, m, T);
    assert.deepEqual([first.status, first.argv?.slice(0, 2), first.reason], ["run", ["tell", "swarm.connector_quiet"], null]);
    // The same signed request sent again while its signature is still good, and a little after: not run again.
    for (const later of [1, 299_000, NOTICE_REMEMBER_MS]) assert.deepEqual([noticeStep(c, quiet, m, T + later).status, noticeStep(c, quiet, m, T + later).reason], ["skipped", "the same notice arrived in the last ten minutes: sent again, or replayed"]);
    assert.equal(NOTICE_REMEMBER_MS, 600_000);
    // Another notice, or the same one about another moment, is another notice.
    assert.equal(noticeStep(c, read(notice("swarm.connector_quiet", NOTICES["swarm.connector_quiet"], "2026-12-09T11:00:00.000Z")), m, T + 1000).status, "run");
    // Two were decided in this hour, which is the cap: a third is not run, and is not queued for later.
    const third = noticeStep(c, read(notice("swarm.allowance")), m, T + 2000);
    assert.deepEqual([third.status, third.reason], ["skipped", "over this responder's cap of 2 commands an hour for notices: not run"]);
    assert.equal(noticeStep(c, read(notice("swarm.allowance")), m, T + 3_600_000 + 1001).status, "run", "and when the hour has passed there is room again");
    // Once forgotten, the first one is a notice like any other again.
    assert.equal(noticeStep({ ...c, max_actions_per_hour: 100 }, quiet, m, T + NOTICE_REMEMBER_MS + 1).status, "run");
    // dry_run: decided the same way, and marked as not to run.
    const dry = noticeStep({ ...c, dry_run: true }, quiet, newNoticeMemory(), T);
    assert.deepEqual([dry.status, dry.argv?.[0]], ["dry_run", "tell"]);
    // The cap on actions for incidents is not touched by any of it.
    const memory = newMemory();
    planned(plan(webhook(), config({ max_actions_per_hour: 1 }), memory, T));
    assert.equal(memory.times.length, 1);
    assert.equal(noticeStep({ on_notice: ["tell"], dry_run: false, max_actions_per_hour: 1 }, quiet, newNoticeMemory(), T).status, "run");
  });

  it("ships a sample notice, and the sample config leaves on_notice off", async () => {
    const sample = read(JSON.parse(await readFile(new URL("../sample/notice.example.json", import.meta.url), "utf8")));
    assert.deepEqual(sample, { type: "swarm.connector_quiet", createdAt: CREATED, fields: { connector: "okta", last_delivery_at: "2026-12-07T10:00:00.000Z", quiet_for_hours: 25, quiet_after_hours: 24 } });
    const c = readConfig(JSON.parse(await readFile(new URL("../sample/config.example.json", import.meta.url), "utf8")));
    assert.ok(c.ok && c.value.on_notice === null);
  });
});

describe("responder: Harrier's notices, end to end", () => {
  type Line = Record<string, unknown>;
  /** A responder whose rules would act on anything, beside a stand-in for Overwing, with the lines it logs about notices kept. */
  const withResponder = async (over: Record<string, unknown>, run: (r: { url: string; lines: Line[]; reports: Report[]; memory: Memory; dir: string; marker: string }) => Promise<void>): Promise<void> => {
    const dir = await mkdtemp(join(tmpdir(), "responder-notices-"));
    const overwing = await overwingStub();
    const marker = join(dir, "ran.txt");
    const lines: Line[] = [];
    const memory = newMemory();
    const responder = await start(config({ overwing_url: overwing.url, listen: { host: "127.0.0.1", port: 0 }, dry_run: false, state_file: null, rules: [{ name: "anything", action: "revoke_identity", match: ".+", run: append(marker, "{target}") }, { name: "any address", action: "block_source", match: ".+", run: append(marker, "{target}") }], ...over }), memory, { log: (o) => void lines.push(o) });
    try {
      await run({ url: responder.url, lines, reports: overwing.reports, memory, dir, marker });
    } finally {
      await responder.stop();
      await overwing.close();
      await rm(dir, { recursive: true, force: true });
    }
  };
  const settle = (): Promise<void> => new Promise((r) => setTimeout(r, 150));

  it("answers each of the five 200 when it is signed, logs it once, plans nothing, runs nothing and reports nothing", () =>
    withResponder({}, async ({ url, lines, reports, memory, marker }) => {
      for (const type of NOTICE_TYPES) {
        const body = JSON.stringify(notice(type));
        const res = await post(url, body);
        assert.equal(res.status, 200, type);
        assert.deepEqual(await res.json(), { received: true, notice: type });
      }
      await settle();
      assert.deepEqual(lines, NOTICE_TYPES.map((type) => ({ event: "notice", type, created_at: CREATED, fields: NOTICES[type] })));
      assert.deepEqual([reports.length, await text(marker), memory.done.size, memory.times.length, memory.pending.length], [0, "", 0, 0, 0]);
      // A notice that names what an incident names, in an incident's own words, is still a notice: nothing is planned from it.
      const dressed = JSON.stringify(notice("swarm.allowance", { id: INCIDENT, severity: "critical", response: { requested: true, actions: [{ action: "revoke_identity", actors: [USER] }] }, state: "refused" }));
      assert.equal((await post(url, dressed)).status, 200);
      await settle();
      assert.deepEqual(lines.at(-1), { event: "notice", type: "swarm.allowance", created_at: CREATED, fields: { id: INCIDENT, severity: "critical", state: "refused" } });
      assert.deepEqual([reports.length, await text(marker), memory.done.size], [0, "", 0]);
    }));

  it("answers a signed webhook of a type it does not know 200 too, and logs that", () =>
    withResponder({}, async ({ url, lines, reports, memory, marker }) => {
      for (const type of ["swarm.incident.triaged", "swarm.something_new", "evaluation.completed"]) {
        const res = await post(url, JSON.stringify({ type, created_at: CREATED, data: { id: INCIDENT, severity: "critical", response: { requested: true, actions: [{ action: "revoke_identity", actors: [USER] }] } } }));
        assert.equal(res.status, 200, type);
        assert.deepEqual(await res.json(), { received: true, steps: 0, note: "A type this responder does not know: accepted and logged, nothing done." });
      }
      await settle();
      assert.deepEqual(lines, ["swarm.incident.triaged", "swarm.something_new", "evaluation.completed"].map((type) => ({ event: "unknown_type", type })));
      assert.deepEqual([reports.length, await text(marker), memory.done.size], [0, "", 0]);
    }));

  it("refuses a notice with a bad signature or a stale time exactly as it refuses an incident's webhook, and logs no notice", () =>
    withResponder({ on_notice: record("unused") }, async ({ url, lines, marker }) => {
      const stale = Math.floor(Date.now() / 1000) - 301;
      for (const body of [JSON.stringify(notice("swarm.connector_quiet")), JSON.stringify(webhook()), JSON.stringify({ type: "swarm.something_new", data: {} })]) {
        const refused = [await fetch(url, { method: "POST", body }), await post(url, body, sign(body, undefined, "wrong")), await post(url, body, sign(body, stale)), await post(url, `${body} `, sign(body)), await post(url, body, "t=1,v1=zz")];
        assert.deepEqual(refused.map((r) => r.status), [401, 401, 401, 401, 401], body.slice(0, 40));
        assert.deepEqual((await Promise.all(refused.map((r) => r.json() as Promise<{ error: string }>))).map((r) => r.error), ["No signature.", "The signature does not match.", "The signature is too old, or this machine's clock is wrong.", "The signature does not match.", "The signature is not in the form t=...,v1=...."]);
      }
      await settle();
      assert.deepEqual([lines, await text(marker)], [[], ""]);
      // What is signed and is not JSON, or is no webhook, is answered as it always was.
      assert.equal((await post(url, "not json")).status, 400);
      const none = await post(url, JSON.stringify({ data: {} }));
      assert.deepEqual([none.status, await none.json()], [200, { received: true, steps: 0, note: "Not a webhook." }]);
      assert.deepEqual(lines, []);
    }));

  it("still acts on an incident's webhook as before, between notices", () =>
    withResponder({}, async ({ url, lines, reports, marker }) => {
      assert.equal((await post(url, JSON.stringify(notice("swarm.scan_truncated")))).status, 200);
      const res = await post(url, JSON.stringify(webhook()));
      assert.deepEqual([res.status, await res.json()], [202, { received: true, incident: INCIDENT, steps: 3 }]);
      assert.equal((await post(url, JSON.stringify(notice("swarm.connector_resumed")))).status, 200);
      await until(() => reports.length >= 3);
      assert.deepEqual(reports.map((r) => [r.body.action, r.body.status]), [["revoke_identity", "done"], ["block_source", "done"], ["rotate_secrets", "skipped"]]);
      assert.deepEqual((await text(marker)).trim().split("\n"), [USER, "ip:203.0.113.7"]);
      assert.deepEqual(lines.map((l) => [l.event, l.type]), [["notice", "swarm.scan_truncated"], ["notice", "swarm.connector_resumed"]]);
    }));

  it("runs on_notice with the notice as arguments and no shell, once for a notice, and reports nothing", () =>
    withResponder({}, async ({ dir }) => {
      const ran = join(dir, "notices.jsonl");
      const canary = join(dir, "canary");
      await withResponder({ on_notice: record(ran, "--from", "harrier") }, async ({ url, lines, reports }) => {
        // A field that would be a command line, if anything read it as one.
        const hostile = { ...NOTICES["swarm.connector_quiet"], connector: `$(touch ${canary}); touch ${canary} #`, note: "--help" };
        const body = JSON.stringify(notice("swarm.connector_quiet", hostile));
        assert.equal((await post(url, body)).status, 200);
        await until(async () => (await text(ran)).includes("\n"));
        const given = (await text(ran)).trim().split("\n").map((l) => JSON.parse(l) as string[]);
        assert.deepEqual(given, [["--from", "harrier", "swarm.connector_quiet", `created_at=${CREATED}`, `connector=$(touch ${canary}); touch ${canary} #`, "last_delivery_at=2026-12-07T10:00:00.000Z", "quiet_for_hours=25", "quiet_after_hours=66.9", "note=--help"]]);
        assert.equal(await text(canary), "", "nothing read it as a command line");
        await assert.rejects(stat(canary));
        // Each command's line is written when it finishes, after its notice's: wait for it before the next
        // notice, so the log's order is the order the notices came in. On a slow machine it was not (CI).
        const commands = (): number => lines.filter((l) => l.event === "notice_command").length;
        await until(() => commands() >= 1);
        // The same signed request again, as a replay would send it: accepted, logged, and the command is not run again.
        assert.equal((await post(url, body)).status, 200);
        await until(() => commands() >= 2);
        assert.equal((await post(url, JSON.stringify(notice("swarm.allowance")))).status, 200);
        await until(async () => (await text(ran)).trim().split("\n").length >= 2);
        // The allowance's line too is written when its command has finished, which is after the command wrote its file.
        await until(() => commands() >= 3);
        await settle();
        assert.equal((await text(ran)).trim().split("\n").length, 2, "once for the connector's notice, once for the allowance's");
        assert.deepEqual(lines.map((l) => [l.event, l.type, l.status ?? null]), [
          ["notice", "swarm.connector_quiet", null],
          ["notice_command", "swarm.connector_quiet", "done"],
          ["notice", "swarm.connector_quiet", null],
          ["notice_command", "swarm.connector_quiet", "skipped"],
          ["notice", "swarm.allowance", null],
          ["notice_command", "swarm.allowance", "done"],
        ]);
        assert.equal(lines[3]!.detail, "the same notice arrived in the last ten minutes: sent again, or replayed");
        assert.equal(reports.length, 0);
      });
    }));

  it("does not run on_notice a second time for a copy that arrives while the first is still running", () =>
    withResponder({}, async ({ dir }) => {
      const ran = join(dir, "notices.jsonl");
      const release = join(dir, "release");
      // A command that writes its line and then stays running until the test lets it go (or 20 seconds pass), so the copy
      // below arrives while it runs, on any machine. The test above only ever sends a copy after the command is done.
      const held = [process.execPath, "-e", "const fs = require('fs'); fs.appendFileSync(process.argv[1], 'ran\\n'); const began = Date.now(); const t = setInterval(() => (fs.existsSync(process.argv[2]) || Date.now() - began > 20000) && clearInterval(t), 20);", ran, release];
      await withResponder({ on_notice: held }, async ({ url, lines, reports }) => {
        const body = JSON.stringify(notice("swarm.connector_quiet"));
        const statuses = (): unknown[] => lines.filter((l) => l.event === "notice_command").map((l) => l.status);
        try {
          assert.equal((await post(url, body)).status, 200);
          await until(async () => (await text(ran)) === "ran\n");
          assert.equal((await post(url, body)).status, 200);
          await until(() => lines.filter((l) => l.event === "notice").length >= 2);
          // Commands take turns, and a line is written at each one's turn: none yet, so the first is still running.
          assert.deepEqual(statuses(), [], "the copy arrived while the first command had not finished");
        } finally {
          await writeFile(release, "");
        }
        await until(() => statuses().length >= 2);
        await settle();
        // Whether to run was decided when the copy arrived, not at its turn: it found the first one's mark.
        assert.deepEqual(statuses(), ["done", "skipped"]);
        assert.equal(await text(ran), "ran\n", "the command ran once");
        assert.equal(lines.filter((l) => l.event === "notice").length, 2, "both copies are in the log");
        assert.equal(reports.length, 0);
      });
    }));

  it("in dry_run runs nothing for a notice and says what it would have run; and a command that fails is logged as failed", () =>
    withResponder({}, async ({ dir }) => {
      const ran = join(dir, "notices.jsonl");
      await withResponder({ dry_run: true, on_notice: record(ran) }, async ({ url, lines, reports }) => {
        assert.equal((await post(url, JSON.stringify(notice("swarm.long_look_truncated")))).status, 200);
        await until(() => lines.length >= 2);
        assert.deepEqual(lines[1], { event: "notice_command", type: "swarm.long_look_truncated", status: "dry_run", command: [...record(ran), "swarm.long_look_truncated", `created_at=${CREATED}`, "day=2026-12-08", "scanned=50000", "window_hours=48"], detail: null });
        await settle();
        assert.deepEqual([await text(ran), reports.length], ["", 0]);
      });
      await withResponder({ on_notice: [process.execPath, "-e", "process.stderr.write('pager is down'); process.exit(4)"] }, async ({ url, lines }) => {
        assert.equal((await post(url, JSON.stringify(notice("swarm.connector_quiet")))).status, 200, "answered before the command is done, and whatever becomes of it");
        await until(() => lines.length >= 2);
        assert.deepEqual([lines[1]!.event, lines[1]!.status, lines[1]!.detail], ["notice_command", "failed", "exit 4: pager is down"]);
      });
    }));
});

describe("responder: the command line, for a notice", () => {
  const CLI = fileURLToPath(new URL("../src/cli.ts", import.meta.url));
  const SAMPLE = fileURLToPath(new URL("../sample/notice.example.json", import.meta.url));
  const cli = (args: string[]): Promise<{ code: number | string | null; stdout: string; stderr: string }> =>
    new Promise((resolve) => {
      execFile(process.execPath, [CLI, ...args], { timeout: 30_000 }, (err, stdout, stderr) => resolve({ code: err ? ((err as { code?: number | string | null }).code ?? null) : 0, stdout, stderr }));
    });
  const within = async (over: Record<string, unknown>, run: (dir: string, configFile: string) => Promise<void>): Promise<void> => {
    const dir = await mkdtemp(join(tmpdir(), "responder-cli-notice-"));
    try {
      await writeFile(join(dir, "config.json"), JSON.stringify({ listen: { host: "127.0.0.1", port: 0 }, rules: [], ...over }));
      await run(dir, join(dir, "config.json"));
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  };

  it("test says what a saved notice would lead to: logged and nothing to do, or the command on_notice would run", () =>
    within({}, async (dir, configFile) => {
      const off = await cli(["test", "--config", configFile, "--webhook", SAMPLE]);
      assert.deepEqual([off.code, off.stdout, off.stderr], [0, "notice swarm.connector_quiet: logged, nothing to do\n", ""]);
      await writeFile(configFile, JSON.stringify({ rules: [], on_notice: ["/usr/local/bin/tell-oncall", "--from", "overwing-harrier"] }));
      const on = await cli(["test", "--config", configFile, "--webhook", SAMPLE]);
      assert.deepEqual([on.code, on.stdout], [0, `notice swarm.connector_quiet: logged; on_notice would run  ${JSON.stringify(["/usr/local/bin/tell-oncall", "--from", "overwing-harrier", "swarm.connector_quiet", `created_at=${CREATED}`, "connector=okta", "last_delivery_at=2026-12-07T10:00:00.000Z", "quiet_for_hours=25", "quiet_after_hours=24"])}\n`]);
      const unknown = join(dir, "new.json");
      await writeFile(unknown, JSON.stringify({ type: "swarm.something_new", data: {} }));
      const later = await cli(["test", "--config", configFile, "--webhook", unknown]);
      assert.deepEqual([later.code, later.stdout], [0, "unknown type swarm.something_new: accepted and logged, nothing to do\n"]);
      // An incident's webhook is explained as before, and what is no webhook is still an error.
      const incident = await cli(["test", "--config", fileURLToPath(new URL("../sample/config.example.json", import.meta.url)), "--webhook", fileURLToPath(new URL("../sample/webhook.example.json", import.meta.url))]);
      assert.match(incident.stdout, /^skip  quarantine_surface .*\nwould run  \[quarantine an IAM user\]  \["aws","iam","put-user-policy"/);
      await writeFile(unknown, JSON.stringify({ data: {} }));
      const none = await cli(["test", "--config", configFile, "--webhook", unknown]);
      assert.deepEqual([none.code, none.stderr], [1, "Not a webhook.\n"]);
    }));

  it("check says what becomes of a notice, with on_notice and without", () =>
    within({}, async (_dir, configFile) => {
      const off = await cli(["check", "--config", configFile]);
      assert.match(off.stdout, /\nHarrier's notices \(swarm\.allowance, swarm\.scan_truncated, swarm\.long_look_truncated, swarm\.connector_quiet, swarm\.connector_resumed\) are accepted and logged, and so is a signed webhook of a type this version does not know\. on_notice is not set: nothing is run for one\.\n/);
      await writeFile(configFile, JSON.stringify({ rules: [], on_notice: ["tell-oncall"], max_actions_per_hour: 7 }));
      assert.match((await cli(["check", "--config", configFile])).stdout, /For a notice, on_notice would run \["tell-oncall"\] with the notice's type and fields added as arguments, at most 7 times an hour\./);
      await writeFile(configFile, JSON.stringify({ rules: [], on_notice: ["tell-oncall"], dry_run: false }));
      assert.match((await cli(["check", "--config", configFile])).stdout, /For a notice, on_notice runs \["tell-oncall"\] with/);
    }));

  it("says the same version everywhere it says one", async () => {
    const pkg = JSON.parse(await readFile(new URL("../package.json", import.meta.url), "utf8")) as { version: string };
    assert.equal(pkg.version, "0.4.0");
    const readme = await readFile(new URL("../README.md", import.meta.url), "utf8");
    assert.match(readme, /\n## Changes in 0\.4\n/);
    assert.match(readme, /\n## Changes in 0\.3\n/);
    assert.match(readme, /\n### An action somebody approved: `approved_min_severity`\n/);
    assert.ok(readme.includes("| `approved_min_severity` | the same as `min_severity` |"));
    assert.match(readme, /\n## Harrier's other webhooks\n/);
    for (const type of NOTICE_TYPES) assert.ok(readme.includes(`| \`${type}\` |`), type);
    assert.match(readme, /A signed webhook of a type this version does not know is accepted the same way: answered `200`\s+and logged as `"event": "unknown_type"`\./);
  });
});
