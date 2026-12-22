#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Roberto Locatelli
"""1.12.0 — SPEC §14.6: differential comparison of this package's payment evaluation with two other AP2 implementations,
@ar-agents/ap2 0.3.1 (MIT) and ap2-protocol-js 0.1.0 (Apache-2.0), on generated single-payment cases. Their code is run,
not copied; this repository does not ship them. Each case holds ONE constraint (or one preset), so every disagreement
belongs to that constraint; the table counts them per constraint and rival with the reasons each side gave. A
disagreement is explained in SPEC §14.6 by the sentence of AP2's specification it rests on.

Usage: python3 verifiers/payment_rivals.py <node_modules dir holding both packages> [--n N] [--json out.json]
"""
import json
import os
import random
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import ap2_evidence as ap2  # noqa: E402
from ap2_nucleo.programs import which_absolute  # noqa: E402

M1 = {"id": "m1", "name": "Merchant One", "website": "https://m1.example"}
PI = {"id": "pi-1", "type": "card"}
PISP = {"legal_name": "PayCo Ltd", "brand_name": "PayCo", "domain_name": "payco.example"}
DAY = 86400


def gen(rnd):
    """One open payment mandate with one constraint or one preset, a closed one, the previous spend and uses."""
    amount = rnd.choice([0, 1, 99, 100, 4999, 5000, 5001, 10000, 10001])
    cur = rnd.choice(["EUR", "EUR", "EUR", "eur", "USD", "JPY"])
    closed = {"vct": "mandate.payment.1", "transaction_id": "t", "payee": rnd.choice([dict(M1), {"id": "m2", "name": "Two"},
              {"name": "Merchant One", "website": "https://m1.example", "id": ""}]),
              "payment_amount": {"currency": cur, "amount": amount},
              "payment_instrument": rnd.choice([dict(PI), {"id": "pi-2", "type": "card"}, {"id": "pi-3", "type": "UPI"}])}
    if rnd.random() < 0.5:
        closed["pisp"] = rnd.choice([dict(PISP), dict(PISP, brand_name="Other")])
    if rnd.random() < 0.6:
        closed["execution_date"] = rnd.choice(["2026-03-30", "2026-03-31", "2026-04-30", "2026-05-01", "2026-04-15T00:00:00Z"])
    kind = rnd.choice(["payment.amount_range", "payment.budget", "payment.agent_recurrence", "payment.allowed_payees",
                       "payment.allowed_payment_instruments", "payment.allowed_pisps", "payment.execution_date", "preset"])
    o = {"vct": "mandate.payment.open.1", "constraints": [], "cnf": {"jwk": {"kty": "EC"}}}
    if kind == "payment.amount_range":
        c = {"type": kind, "currency": rnd.choice(["EUR", "EUR", "eur", "USD"]), "max": rnd.choice([100, 5000, 10000])}
        if rnd.random() < 0.5:
            c["min"] = rnd.choice([1, 100])
        o["constraints"] = [c]
    elif kind == "payment.budget":
        o["constraints"] = [{"type": kind, "currency": rnd.choice(["EUR", "JPY", "USD"]), "max": rnd.choice([1, 50, 100])}]
    elif kind == "payment.agent_recurrence":
        rec = {"type": kind, "frequency": rnd.choice(["ON_DEMAND", "DAILY", "MONTHLY"])}
        if rnd.random() < 0.7:
            rec["max_occurrences"] = rnd.choice([1, 2, 3])
        o["constraints"] = [rec, {"type": "payment.budget", "currency": "EUR", "max": 1000000}]   # a budget beside it (the SDK's rule)
        if rnd.random() < 0.5:
            o["constraints"].append({"type": "payment.amount_range", "currency": "EUR", "max": 100000000})
    elif kind == "payment.allowed_payees":
        o["constraints"] = [{"type": kind, "allowed": rnd.choice([[dict(M1)], [{"name": "Merchant One", "website": "https://m1.example", "id": ""}], [{"id": "m2", "name": "x"}]])}]
    elif kind == "payment.allowed_payment_instruments":
        o["constraints"] = [{"type": kind, "allowed": rnd.choice([[dict(PI)], [{"id": "", "type": "card"}], [{"id": "pi-9", "type": "UPI"}]])}]
    elif kind == "payment.allowed_pisps":
        o["constraints"] = [{"type": kind, "allowed": [dict(PISP)]}]
    elif kind == "payment.execution_date":
        c = {"type": kind}
        for b, v in (("not_before", "2026-03-31"), ("not_after", "2026-04-30")):
            if rnd.random() < 0.7:
                c[b] = v
        o["constraints"] = [c]
    else:
        k = rnd.choice(["payee", "payment_amount", "payment_instrument", "pisp", "execution_date"])
        o[k] = rnd.choice([closed.get(k, dict(PISP) if k == "pisp" else "2026-04-30"), {"id": "zz", "currency": "EUR", "amount": 7}, "2026-01-01"])
    uses = rnd.choice([0, 0, 1, 2, 3])
    spend = 0 if uses == 0 else rnd.choice([0, 100, 5000, 9999, 10000])
    now = 1767225600 + 400 * DAY * 4
    prior = [{"amount": spend if i == 0 else 0, "iat": now - 400 * DAY * (uses - i)} for i in range(uses)]
    if kind == "payment.agent_recurrence" and prior and rnd.random() < 0.5:
        prior[-1]["iat"] = now - rnd.choice([DAY // 2, 20 * DAY, 29 * DAY, 31 * DAY])   # the previous payment close to this one
    return {"kind": kind, "open": o, "closed": closed, "prior_spend": spend, "prior_uses": uses, "prior": prior, "now": now}


def ours(k):
    """This package's verdict on the case: the closed payment last of the pack, after the prior ones (SPEC §14.3, §14.4)."""
    res = []
    o = {x: v for x, v in k["open"].items() if x != "cnf"}
    ap2._eval_payment(o, k["closed"], [], res, set())
    pays = [{"name": f"prior{i}", "index": i, "iat": p["iat"], "amount": {"currency": k["closed"]["payment_amount"]["currency"], "amount": p["amount"]},
             "issuer_jwt_hash": f"h{i}", "same_payment": [], "hidden": False} for i, p in enumerate(k["prior"])]
    pays.append({"name": "this", "index": len(pays), "iat": k["now"], "amount": k["closed"]["payment_amount"], "issuer_jwt_hash": "h", "same_payment": [], "hidden": False})
    res += ap2._aggregate(["o"], "oh", o, pays)["per"]["this"]
    st = ap2._state_of(res)
    return ("ok" if st == "verified" else "fail" if st == "contradicted" else "undetermined"), [x["reason"] for x in res if x["state"] != "verified"]


def main(argv):
    nm = argv[1]
    n = int(argv[argv.index("--n") + 1]) if "--n" in argv else 400
    rnd = random.Random(1203)
    cases = [gen(rnd) for _ in range(n)]
    node = which_absolute("node")   # never the current folder (Windows: shutil.which looks there first)
    if node is None:
        print("node absent: the rivals cannot be measured"); return 2
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "cases.json")
        with open(p, "w", encoding="utf-8") as f:
            json.dump(cases, f)
        out = subprocess.run([node, os.path.join(HERE, "js", "payment_rivals.mjs"), nm, p], capture_output=True, text=True, timeout=600, encoding="utf-8")
    if out.returncode:
        print(out.stderr[-2000:]); return 2
    rivals = json.loads(out.stdout)
    table = {}
    for k, r in zip(cases, rivals):
        mine, why = ours(k)
        for rv in ("ar", "proto"):
            row = table.setdefault((k["kind"], rv), {"agree": 0, "disagree": 0, "ours_undetermined": 0, "rival_crash": 0, "examples": {}})
            if r[rv] == "crash":
                row["rival_crash"] += 1; row["examples"].setdefault("crash: " + str(r[rv + "_why"])[:90], 0); row["examples"]["crash: " + str(r[rv + "_why"])[:90]] += 1; continue
            if mine == "undetermined":
                row["ours_undetermined"] += 1; key = f"ours not_evaluated {why} / {rv} {r[rv]}"; row["examples"][key] = row["examples"].get(key, 0) + 1; continue
            if mine == r[rv]:
                row["agree"] += 1
            else:
                row["disagree"] += 1
                key = f"ours {mine} {why} / {rv} {r[rv]} {str(r[rv + '_why'])[:110]}"
                row["examples"][key] = row["examples"].get(key, 0) + 1
    summary = [{"constraint": kind, "rival": rv, **{x: v for x, v in row.items() if x != "examples"},
                "reasons": sorted(row["examples"].items(), key=lambda kv: -kv[1])} for (kind, rv), row in sorted(table.items())]
    for s in summary:
        print(f"{s['constraint']:38} {s['rival']:6} agree {s['agree']:4} disagree {s['disagree']:4} ours-undetermined {s['ours_undetermined']:3} crash {s['rival_crash']:3}")
        for reason, c in s["reasons"][:6]:
            print(f"      {c:4}  {reason}")
    if "--json" in argv:
        with open(argv[argv.index("--json") + 1], "w", encoding="utf-8", newline="\n") as f:
            json.dump(summary, f, indent=1)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
