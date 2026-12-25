#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Roberto Locatelli
"""Third-party AP2 test vectors, each with the outcome its AUTHOR expects, read by this package (SPEC §15.4).

  python3 verifiers/third_party_vectors.py <dir> [--context] [--json]

<dir> is `tests/fixtures/third-party` of a clone of lifst-coder/ap2-evidence at the commit of SOURCES.json
(`ap2-evidence-third-party-vectors`): the vectors of goodmeta/ap2-conformance, NagaYu/kya-bench,
cuichangquan/ap2-mandate-verifier and of this package, re-wrapped by that project into one bundle each
(`*.bundle.json`), with a MANIFEST.json per source that records the author's expected outcome and that project's own
verdicts. Nothing of the clone is run and nothing of it is copied here: the files are read as data. The other
verifiers' columns are what their authors publish (declared), ours is measured by this script.

A bundle becomes one pack: each mandate chain an artifact (`checkout`, `payment`), each signed receipt an artifact;
the root key is the bundle's `mandate_issuer` key, a receipt's key the `merchant` or `payment_processor` one.
Outcome of this package for a bundle:
  reject      `build` refuses it, or the pack is not valid, or `payments` has a contradicted check
  accept      the pack is valid and `payments` is met
  incomplete  the bundle has no key for a token, or the pack is valid and `payments` is not met with nothing contradicted
With --context the verifier is also told what the author's verifier is told: the expected `aud` and `nonce` of the
terminal hop of each chain and the evaluation time (SPEC §15), that each receipt must reference its mandate, that
the bundle is one transaction, and the merchant's key for the checkout_jwt (SPEC §15.3)."""
import base64
import collections
import json
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import ap2_evidence as ap2  # noqa: E402

SOURCES = ("goodmeta", "kya-bench", "cuichangquan", "evidence-pack")
RECEIPT_KEY = {"checkout_receipt": "merchant", "payment_receipt": "payment_processor"}
RECEIPT_OF = {"checkout_receipt": "checkout", "payment_receipt": "payment"}


def _pub(jwk):
    return {k: jwk[k] for k in ("kty", "crv", "x", "y") if k in jwk}


def _names_x5c(token):
    head = token.split(".")[0]
    try:
        return b'"x5c"' in base64.urlsafe_b64decode(head + "=" * (-len(head) % 4))
    except ValueError:
        return False


def outcome(bundle, options, context, folder):
    """(outcome, reason) of this package for one bundle."""
    arts, keys = [], {}
    bkeys, trusted = bundle.get("keys", {}), options.get("trusted_keys", {}) if context else {}
    bkeys, trusted = ({} if bkeys is None else bkeys), ({} if trusted is None else trusted)   # null reads as absent
    if not isinstance(bkeys, dict) or not isinstance(trusted, dict):
        return "incomplete", "keys or trusted_keys is not an object"
    for name in ("checkout", "payment"):
        chain = bundle.get(name + "_mandate")
        if isinstance(chain, str):
            arts.append({"name": name, "sd_jwt": chain})
            root = bkeys.get("mandate_issuer") or trusted.get("mandate_issuer") or []
            if len(root) == 1:
                keys[name] = _pub(root[0])
            elif root:   # more than one key: the one the root's header names
                try:
                    kid = ap2.parse_sd_jwt(chain.split("~~")[0].rstrip("~") + "~")["header"].get("kid")
                except Exception:
                    kid = None
                for k in root:
                    if k.get("kid") == kid:
                        keys[name] = _pub(k)
    for name, role in RECEIPT_KEY.items():
        rec = bundle.get(name)
        if isinstance(rec, str) and rec.count(".") == 2:
            arts.append({"name": name, "sd_jwt": rec + "~"})
            ks = bkeys.get(role) or trusted.get(role) or []
            if ks:
                keys[name] = _pub(ks[0])
    if not arts:
        return "incomplete", "no signed token in the bundle"
    nokey = [a["name"] for a in arts if a["name"] not in keys and not _names_x5c(a["sd_jwt"])]
    if nokey:   # the bundle gives no key for it: nothing this package could say is about the vector
        return "incomplete", "no key in the bundle for " + ", ".join(nokey)
    out = os.path.join(folder, "pack.json")
    if os.path.exists(out):
        os.remove(out)
    try:
        built = ap2.build_evidence(arts, out, keys=keys, accept_integral_floats=True)
    except (ap2.Ap2EvidenceError, ValueError) as e:
        return "reject", "build: " + str(e)[:90]
    chains = built.get("ap2_chains") or {}
    kwargs = {"accept_integral_floats": True}
    if context:
        ctx, exp = {}, bundle.get("expected") or {}
        for name in ("checkout", "payment"):
            if name in chains:
                last = chains[name][-1]
                for claim in ("aud", "nonce"):
                    if isinstance((exp.get(name) or {}).get(claim), str):
                        ctx.setdefault(claim, {})[last] = exp[name][claim]
        if isinstance(options.get("at"), int):
            ctx["at"] = options["at"]
        if ctx:
            if not hasattr(ap2, "CONTEXT_KEYS"):
                return "error", "this ap2_evidence has no expected context (SPEC §15)"
            kwargs["context"] = ctx
        need = [(r, chains[m][-1]) for r, m in RECEIPT_OF.items() if any(a["name"] == r for a in arts) and m in chains]
        if need:
            kwargs["require_bindings"] = need
    rv = ap2.verify_evidence(out, **kwargs)
    if not rv["valid"]:
        why = rv["policy"]["unmet"] or [a.get("error") for a in rv["artifacts"] if a.get("error")]
        if rv.get("context") and not rv["context"]["met"]:
            why = ["%s:%s:%s" % (c["artifact"], c["check"], c.get("reason")) for c in rv["context"]["checks"] if c["state"] != "verified"]
        return "reject", "verify: " + json.dumps(why)[:120]
    more = {}
    if context:   # SPEC §15.3: the bundle is one transaction, and its `merchant` key is the one of the checkout_jwt
        more["one_transaction"] = len(chains) == 2 or len(arts) > len(chains)   # both mandates, or a receipt to read
        mk = bkeys.get("merchant") or trusted.get("merchant") or []
        if mk and "checkout" in chains and len(chains["checkout"]) > 1:
            more["merchant_keys"] = {chains["checkout"][-1]: _pub(mk[0])}
        past = options.get("history")   # 1.15.0, SPEC §14.7: what the bundle states was spent before
        if past and "payment" in chains:
            more["prior"] = {chains["payment"][0]: {"uses": past["prior_uses"], "total_minor": past["prior_total"]["amount"],
                                                    "currency": past["prior_total"]["currency"]}}
    try:
        pay = ap2.evaluate_payments(out, accept_integral_floats=True, **more)
    except ValueError:   # the last hop is not a closed checkout mandate: no key applies
        more.pop("merchant_keys", None)
        pay = ap2.evaluate_payments(out, accept_integral_floats=True, **more)
    if pay["met"]:
        return "accept", "valid, payments met (%d evaluations)" % len(pay["evaluations"])
    bad = ["%s:%s:%s" % (e["closed"], c["check"], c["reason"]) for e in pay["evaluations"] for c in e["results"] if c["state"] == "contradicted"]
    bad += ["budget:%s" % json.dumps(x.get("reason")) for x in pay["budgets"] if x.get("state") == "contradicted"]
    bad += ["%s:%s" % (x["receipt"], ",".join(x["reasons"])) for x in pay.get("receipts", []) if x["state"] == "contradicted"]
    if bad:
        return "reject", "payments: " + ", ".join(bad)[:110]
    return "incomplete", "payments not met, nothing contradicted"


def classify(expected, ours):
    """agree / stricter / laxer / incomplete, against the author's expectation (accept, reject, indeterminate)."""
    if ours == "error":
        return "error"
    if expected == "indeterminate":
        return {"incomplete": "agree", "reject": "stricter", "accept": "laxer"}[ours]
    if ours == "incomplete":
        return "incomplete"
    return "agree" if ours == expected else ("stricter" if ours == "reject" else "laxer")


def run(root, context):
    rows = []
    with tempfile.TemporaryDirectory() as folder:
        for src in SOURCES:
            with open(os.path.join(root, src, "MANIFEST.json"), encoding="utf-8") as f:
                manifest = json.load(f)
            for v in manifest["vectors"]:
                with open(os.path.join(root, src, v["bundle"]), encoding="utf-8") as f:
                    bundle = json.load(f)
                opts = v["context_options"] if context else v["options"]
                ours, why = outcome(bundle, opts, context, folder)
                theirs = v["result_with_context" if context else "result"]
                rows.append({"source": src, "id": v["id"], "expected": v["expected"], "ours": ours, "why": why,
                             "class": classify(v["expected"], ours), "lifst": theirs["verdict"], "lifst_class": theirs["classification"]})
    return rows


def main(argv):
    args = [a for a in argv if not a.startswith("--")]
    if len(args) != 1 or any(a not in ("--context", "--json") for a in argv if a.startswith("--")):
        print(__doc__, file=sys.stderr)
        return 2
    rows = run(args[0], "--context" in argv)
    if "--json" in argv:
        json.dump(rows, sys.stdout, indent=1)
        return 0
    for src in SOURCES:
        mine = collections.Counter(r["class"] for r in rows if r["source"] == src)
        other = collections.Counter(r["lifst_class"] for r in rows if r["source"] == src)
        print("%-13s %3d  this package: %s | ap2-evidence 0.2.0 (declared): %s" % (
            src, sum(mine.values()), dict(sorted(mine.items())), dict(sorted(other.items()))))
    for r in rows:
        if r["class"] != "agree":
            print("  %-10s %-12s %-44s expected %-13s ours %-10s %s" % (r["class"], r["source"], r["id"][:44], r["expected"], r["ours"], r["why"]))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
