#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Roberto Locatelli
"""Generator of the 1.15.0 vectors (SPEC §16) — provenance of the frozen files. Every expected block is written by hand
from the SPEC; the generator then runs the reference and fails if it answers anything else. The checkout is the one of a
vector of vishkaty/ucp-conformance (MIT, ../ucp_conformance/), in chains signed with keys made here.

  python3 make_vectors_1150.py       write the vectors (fresh keys: rebuild only deliberately)
"""
import json
import os
import sys
from unittest import mock

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _HERE)
import make_vectors_1120 as mv  # noqa: E402

ap2, cs = mv.ap2, mv.cs
mv.SUBJECT = "ap2 conformance vector (1.15.0)"


def main() -> int:
    with open(os.path.join(_HERE, "..", "ucp_conformance", "nested_ucp.valid.json"), encoding="utf-8") as f:
        hop = ap2.parse_sd_jwt(json.load(f)["wire"].split("~~")[1])
    cj = ap2.resolve_disclosures(hop["payload"], hop["disclosures"])["delegate_payload"][0]["checkout_jwt"]
    h, p, s = cj.split(".")
    checkout = json.loads(ap2._b64url_decode(p))
    auth = checkout["ap2"]["merchant_authorization"]

    def with_ap2(value):
        """The same checkout with another `ap2`: the merchant's signature is not one over these bytes, and without a key it is not read."""
        c = {k: v for k, v in checkout.items() if k != "ap2"}
        if value is not None:
            c["ap2"] = value
        return h + "." + cs._b64u(json.dumps(c, separators=(",", ":")).encode()) + "." + s
    none = cs._b64u(b'{"alg":"none","kid":"merchant-2026"}') + ".." + auth.split("..")[1]
    kid = {"kid": "merchant-2026"}
    for name, desc, jwt, named, state, reason, more in (
            ("ucp_binding_no_key", "a UCP checkout with the business's authorization, no key given: not_evaluated, valid", cj, cj, "not_evaluated", "merchant_key_not_given", kid),
            ("ucp_checkout_hash_mismatch", "a checkout_hash that names another checkout_jwt", cj, cj + "x", "contradicted", "checkout_hash_mismatch", {}),
            ("ucp_merchant_authorization_missing", "a UCP checkout without ap2.merchant_authorization", with_ap2(None), None, "contradicted", "merchant_authorization_missing", {}),
            ("ucp_merchant_authorization_alg", "an authorization whose header says alg none", with_ap2({"merchant_authorization": none}), None,
             "contradicted", "merchant_authorization_alg_not_allowed", kid)):
        content = {"vct": "mandate.checkout.1", "checkout_jwt": jwt, "checkout_hash": ap2._sha256_b64url((named or jwt).encode("ascii"))}
        root, _, chain = mv.M.chain([{"vct": "mandate.checkout.open.1", "constraints": []}, content], iats=[mv.T0, mv.T0 + 1])
        with mock.patch.object(ap2, "ucp_bindings", lambda *a: []):   # as a producer that does not follow §16 writes it
            pack = mv.build([{"name": "c", "sd_jwt": chain}], {"c": mv.pub(root)})
        mv.put(name, "SPEC §16.1: " + desc + ".", pack, dict(mv.OK, valid=state != "contradicted"), mv.states(2, hop=True),
               {"ucp_binding": [dict({"mandate": "c.1", "state": state, "reason": reason}, **more)]})
    import run_ap2_conformance as rc
    bad = [x for x in rc.run()["results"] if x["status"] == "FAIL"]
    print(json.dumps(bad, indent=1))
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
