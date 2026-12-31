#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Roberto Locatelli
"""Generator of the 1.17.0 vector (SPEC §14.3) — provenance of the frozen file. The expected block is written by hand from the
SPEC; the generator then runs the reference and fails if it answers anything else. Mandates, shops and keys are invented for
the vector.

  python3 make_vectors_1170.py       write the vector (fresh keys: rebuild only deliberately)
"""
import json
import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _HERE)
import make_vectors_1120 as mv  # noqa: E402

ap2, cs = mv.ap2, mv.cs
mv.SUBJECT = "ap2 conformance vector (1.17.0)"


def main() -> int:
    sk, jwk = cs._signer()
    ds = [mv._disclosure("salt-%d" % i, None, {"id": "invented-%d" % i, "name": "Invented Shop %d" % i}) for i in (1, 2)]
    issued = mv.M.token(sk, "ap2-mandate+sd-jwt", {"vct": "mandate.checkout.open.1", "constraints": [
        {"type": "checkout.allowed_merchants", "allowed": [{"...": ap2._disclosure_digest(d)} for d in ds]}]}) + "".join(d + "~" for d in ds)
    pay = {"vct": "mandate.payment.1", "transaction_id": "t", "payee": {"id": "invented-1", "name": "Invented Shop 1"},
           "payment_amount": {"amount": 5000, "currency": "EUR"}, "payment_instrument": {"id": "i", "type": "card"}}
    root, _, chain = mv.M.chain([{"vct": "mandate.payment.open.1", "constraints": [
        {"type": "payment.reference", "conditional_transaction_id": ap2._sha256_b64url(issued.encode("ascii"))}]}, pay], iats=[mv.T0, mv.T0 + 1])
    pack = mv.build([{"name": "co", "sd_jwt": issued.replace(ds[1] + "~", "")}, {"name": "p", "sd_jwt": chain}], {"co": mv.pub(jwk), "p": mv.pub(root)})
    of = {a["name"]: ap2.issuer_jwt_hash(a["sd_jwt_compact"]) for a in pack["artifacts"]}
    mv.put("payments_checkout_may_be_undisclosed", "SPEC §14.3: the payment names the open checkout mandate as issued; the pack holds it "
           "with one disclosure left out, whose hash is another. Invented mandates.", pack, mv.OK, mv.states(3, hop=True),
           {"payments": {"met": False, "undisclosed": ["co"],
                         "evaluations": [{"closed": "p.1", "open": "p.0", "kind": "payment", "state": "not_evaluated", "results": [
                             {"check": "mandate_time", "at": "payload.iat", "state": "verified", "reason": None},
                             {"check": "payment.reference", "at": "constraints[0]", "state": "not_evaluated", "reason": "checkout_may_be_undisclosed:co"}]}],
                         "budgets": [{"open": ["p.0"], "open_issuer_jwt_hash": of["p.0"], "order": "iat", "budget": [], "recurrence": [],
                                      "payments": [{"closed": "p.1", "amount": {"currency": "EUR", "amount": 5000}, "iat": mv.T0 + 1,
                                                    "issuer_jwt_hash": of["p.1"], "same_payment": []}]}]}})
    import run_ap2_conformance as rc
    bad = [x for x in rc.run()["results"] if x["status"] == "FAIL"]
    print(json.dumps(bad, indent=1))
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
