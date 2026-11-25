#!/usr/bin/env node
// payments_many — test harness, not a verifier: runs the JS verifier's evaluatePayments (SPEC §14) in-process on every
// entry of a manifest. Usage: node payments_many.mjs <ap2-verify.mjs> <manifest.json>
//   manifest: [{"name": ..., "path": ..., "flags": ["--accept-integral-floats"]}]; stdout: {"<name>": <receipt or {"crash": ...}>}
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

const [, , verifierPath, manifestPath] = process.argv;
if (!verifierPath || !manifestPath) { console.error("usage: payments_many.mjs <ap2-verify.mjs> <manifest.json>"); process.exit(2); }
const { evaluatePayments } = await import(pathToFileURL(verifierPath).href);
const out = {};
for (const m of JSON.parse(readFileSync(manifestPath, "utf8"))) {
  try {
    if (typeof evaluatePayments !== "function") throw new Error("this verifier has no evaluatePayments");
    out[m.name] = evaluatePayments(m.path, { acceptIntegralFloats: (m.flags ?? []).includes("--accept-integral-floats") });
  } catch (e) { out[m.name] = { crash: String(e?.message ?? e) }; }
}
process.stdout.write(JSON.stringify(out));
