#!/usr/bin/env node
// payment_rivals — differential harness, not a verifier (1.12.0, SPEC §14.6): the payment-constraint evaluators of two
// other AP2 implementations, run on the cases verifiers/payment_rivals.py writes. Read and run, never copied:
// @ar-agents/ap2 0.3.1 (MIT) and ap2-protocol-js 0.1.0 (Apache-2.0), installed by the caller outside this repository.
// Usage: node payment_rivals.mjs <node_modules dir> <cases.json>   stdout: [{"ar": "ok"|"fail"|"crash", "proto": ..., "ar_why", "proto_why"}]
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

const [, , nm, casesPath] = process.argv;
const ar = await import(pathToFileURL(join(nm, "@ar-agents", "ap2", "dist", "index.js")).href);
const proto = await import(pathToFileURL(join(nm, "ap2-protocol-js", "dist", "index.mjs")).href);
const out = [];
for (const k of JSON.parse(readFileSync(casesPath, "utf8"))) {
  const row = {};
  try {   // ap2-protocol-js: presets, the recurrence rule, every evaluator; context = the previous spend and uses
    const v = proto.checkPaymentConstraints(k.open, k.closed, { context: { totalAmount: k.prior_spend, totalUses: k.prior_uses } });
    row.proto = v.length ? "fail" : "ok"; row.proto_why = v;
  } catch (e) { row.proto = "crash"; row.proto_why = String(e?.message ?? e); }
  try {   // @ar-agents/ap2: one evaluator per constraint, a budget tracker holding the previous payments
    const tracker = new ar.InMemoryBudgetTracker();
    for (const p of k.prior) await tracker.recordPresentation({ openMandateDigest: "d", amountMinor: p.amount, executedAt: p.iat });
    const rec = k.open.constraints.find((c) => c.type === "payment.agent_recurrence");
    const why = [];
    for (const c of k.open.constraints) {
      const r = await ar.evaluatePaymentConstraint(c, { closedMandate: k.closed, tracker, openMandateDigest: "d", nowSeconds: k.now,
        ...(rec && rec.max_occurrences !== undefined ? { budgetRecurrence: rec } : {}) });
      if (!r.ok) why.push(r.reason ?? r.code);
    }
    row.ar = why.length ? "fail" : "ok"; row.ar_why = why;
  } catch (e) { row.ar = "crash"; row.ar_why = String(e?.message ?? e); }
  out.push(row);
}
process.stdout.write(JSON.stringify(out));
