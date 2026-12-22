#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Roberto Locatelli
"""Generator of the 1.12.0 vectors (SPEC §2.2, §2.3, §2.4, §4.1, §14) — provenance of the frozen files.

Every expected block below is written by hand from the SPEC, not read from a verifier; the generator then runs the
reference and stops if it answers anything else. Vectors that `build` refuses to write are altered by hand after it, the
digest recomputed, as a producer that does not follow the SPEC would write them.

  python3 make_vectors_1120.py       write the vectors (fresh keys: rebuild only deliberately)
"""
import copy
import json
import os
import sys
import tempfile
import zlib

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _HERE)
import make_vectors_closed_schema as cs  # noqa: E402

sys.path.insert(0, os.path.abspath(os.path.join(_HERE, "..", "..", "..")))
from cryptography.exceptions import UnsupportedAlgorithm  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import mldsa  # noqa: E402
from test_ap2_evidence import _disclosure  # noqa: E402
from test_ap2_mandate_type import Mandates  # noqa: E402

ap2 = cs.ap2
M = Mandates(1120)
SUBJECT = "ap2 conformance vector (1.12.0)"
URI = "https://status.example/lists/1"
T0 = 1767225600   # 2026-01-01T00:00:00Z
NP = {"state": "not_evaluated", "reasons": ["not_present"]}
OK, BAD, REFUSED = cs.ACCEPT_PLAIN, cs.ARTIFACT_ERROR, cs.REFUSAL
REFUSED_STATES = {"admission": "refused", "refusal_class": "unknown_member", "subjects": None, "policy": None}


def states(n, bad=0, hop=False):
    """n artifacts that verified (each self-asserted), `bad` that did not, no time, no producer; `hop`: a chain hop verified
    under the cnf of the one before it, which is the holder's binding (SPEC §2.1, §6.9)."""
    return {"admission": "admitted", "refusal_class": None,
            "subjects": {"sealed_content": {"state": "contradicted", "reasons": ["artifact_invalid"] * bad} if bad else {"state": "verified", "reasons": []},
                         "holder_binding": {"state": "verified", "reasons": []} if hop else NP, "time_anchor": NP, "producer_signature": NP,
                         "issuer_identity": {"state": "not_evaluated", "reasons": ["self_asserted"] * n if n else ["not_present"]}},
            "policy": {"met": True, "unmet": []}}


def build(arts, keys, **kw):
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "p.json")
        ap2.build_evidence(arts, p, keys=keys, subject=SUBJECT, **kw)
        with open(p, encoding="utf-8") as f:
            return json.load(f)


def pub(jwk):
    return {k: jwk[k] for k in ("kty", "crv", "x", "y")}


def put(name, desc, pack, normative, st, report, backend=False, full=None):
    if full is not None:   # altered after build: the digest over what the pack now says
        full(pack)
        pack = cs.rehash(pack)
    exp = cs._expected(name, desc, {}, normative, report)
    exp["states"] = st
    if backend:
        exp["requires_backend"] = ["ml-dsa-65"]
    cs._write(name, pack, exp)


def status_vectors():
    sk, jwk = cs._signer()
    ssk, sjwk = cs._signer()

    def mandate(idx):
        return M.token(sk, "ap2-mandate+sd-jwt", {"vct": "mandate.payment.open.1", "constraints": []},
                       top={"iss": "user", "iat": T0, "status": {"status_list": {"idx": idx, "uri": URI}}})

    def token(data=b"\x24", exp=4102444800, sub=URI, tail=b"", signer=ssk):   # 0x24 at 2 bits: 0, 1, 2, 0 (index 0 the low bits)
        p = {"sub": sub, "iat": T0, "status_list": {"bits": 2, "lst": cs._b64u(zlib.compress(data, 9) + tail)}}
        if exp is not None:
            p["exp"] = exp
        return cs._sign_jwt(signer, {"alg": "ES256", "typ": "statuslist+jwt"}, p)

    def rep(state, value, idx):
        return {"state": state, "value": value, "at": "2026-01-01T00:00:00Z", "iat": T0, "exp": 4102444800, "uri": URI, "idx": idx,
                "captured": "supplied", "key_source": "supplied", "draft": "draft-ietf-oauth-status-list-21"}
    names = ["a", "b", "c", "d"]
    pack = build([{"name": n, "sd_jwt": mandate(i)} for i, n in enumerate(names)], {n: pub(jwk) for n in names},
                 status_tokens={n: token() for n in names[:3]}, status_keys={n: pub(sjwk) for n in names[:3]})
    put("status_snapshots", "Four mandates naming entries 0-3 of a Token Status List (SPEC §2.3): valid, invalid (revoked), suspended "
        "at the token's iat, and one with no snapshot — not_captured. A revoked mandate does not make the pack invalid.",
        pack, OK, states(4), {"statuses": [rep("valid", 0, 0), rep("invalid", 1, 1), rep("suspended", 2, 2),
                                          {"state": "not_captured", "uri": URI, "idx": 3}]})
    one = build([{"name": "a", "sd_jwt": mandate(1)}], {"a": pub(jwk)}, status_tokens={"a": token()}, status_keys={"a": pub(sjwk)})

    def snap(**kw):
        return lambda e: e["status_snapshots"][0].update(kw)
    for name, why, desc, change in (
            ("status_expired_at_capture", "status_token_expired_at_capture", "a Status List Token whose exp is before the pack's created_utc (draft-21 §8.3 step 4.c)", snap(token=token(exp=T0 + 1))),
            ("status_sub_mismatch", "status_token_sub_mismatch", "a Status List Token whose sub is another uri (§8.3 step 4.a)", snap(token=token(sub=URI + "x"))),
            ("status_signature_other_key", "status_token_signature_invalid", "a Status List Token signed by another key", snap(token=token(signer=sk))),
            ("status_index_out_of_bounds", "status_index_out_of_bounds", "an empty list: idx 1 is beyond it (§8.3 step 6)", snap(token=token(data=b""))),
            ("status_list_trailing_byte", "status_list_malformed", "a ZLIB stream followed by one byte", snap(token=token(tail=b"\x00"))),
            ("status_list_too_large", "status_list_too_large", "a list of 16 MiB and one byte once decompressed, 16 KiB compressed", snap(token=token(data=bytes((16 << 20) + 1)))),
            ("status_key_private", "issuer_key_private", "a snapshot key with a private member (d)", lambda e: e["status_snapshots"][0]["key"]["jwk"].update(d="AA")),
            ("status_reference_mismatch", "status_reference_mismatch", "a snapshot whose idx is not the claim's", snap(idx=0))):
        put(name, "SPEC §2.3: " + desc + " — that artifact's error, the reason first.", copy.deepcopy(one), BAD, states(0, 1),
            {"errors": [why]}, full=change)
    put("status_snapshot_unknown_key", "SPEC §2.3, §9.1: an unknown key in a status_snapshots entry — a refusal.", copy.deepcopy(one),
        REFUSED, REFUSED_STATES, {"refused": 'status_snapshots[0]: unknown key "note" (SPEC §9.1)'}, full=snap(note="x"))


def mandate_type_vectors():
    op = {"vct": "mandate.payment.open.1", "constraints": []}
    cl = {"vct": "mandate.payment.1", "transaction_id": "t", "payee": {"id": "m", "name": "M"}, "payment_amount": {"currency": "EUR", "amount": 1},
          "payment_instrument": {"id": "p", "type": "card"}}
    root, _, chain = M.chain([op, cl], iats=[T0, T0 + 1])
    good = build([{"name": "pay", "sd_jwt": chain}], {"pay": pub(root)}, mandate_types={"pay.0": op["vct"], "pay.1": cl["vct"]})
    put("mandate_type_declared", "SPEC §2.2: an AP2 chain, open then closed payment mandate, both with the mandate type they declare.",
        copy.deepcopy(good), OK, states(2, hop=True), {"mandate_types": [op["vct"], cl["vct"]]})
    for name, errs, desc, change in (
            ("mandate_type_mismatch", [None, "vct_mismatch"], "the closed mandate declared mandate.checkout.1", lambda e: e["artifacts"][1].update(mandate_type="mandate.checkout.1")),
            ("mandate_type_version_suffix", ["vct_mismatch", "other"], "the open mandate declared mandate.payment.1 (a suffix is part of the string); the hop after it has no hop to verify against",
             lambda e: e["artifacts"][0].update(mandate_type="mandate.payment.1"))):
        put(name, "SPEC §2.2: " + desc + " — that artifact's error, vct_mismatch.", copy.deepcopy(good), BAD, states(errs.count(None), len(errs) - errs.count(None)), {"errors": errs}, full=change)
    r2, _, ch2 = M.chain([{"vct": "mandate.checkout.open.1", "constraints": []}, cl], iats=[T0, T0 + 1])
    put("mandate_type_chain", "SPEC §2.2 point 4: a closed payment mandate after an open checkout one, each of the type it declares — mandate_type_chain.",
        build([{"name": "x", "sd_jwt": ch2}], {"x": pub(r2)}), BAD, states(1, 1), {"errors": [None, "mandate_type_chain"]},
        full=lambda e: (e["artifacts"][0].update(mandate_type="mandate.checkout.open.1"), e["artifacts"][1].update(mandate_type=cl["vct"])))
    sk, jwk = cs._signer()
    bare = build([{"name": "n", "sd_jwt": cs._sign_jwt(sk, {"alg": "ES256"}, {"iss": "u", "constraints": []}) + "~"}], {"n": pub(jwk)})
    put("mandate_type_vct_missing", "SPEC §2.2 point 2: a declared type over a payload with no vct — vct_missing.", bare, BAD, states(0, 1),
        {"errors": ["vct_missing"]}, full=lambda e: e["artifacts"][0].update(mandate_type="mandate.payment.open.1"))


def reference_vector():
    sk, jwk = cs._signer()
    d = _disclosure("salt", "amount", 1)
    mand = cs._sign_jwt(sk, {"alg": "ES256"}, {"iss": "agent", "_sd": [ap2._disclosure_digest(d)], "_sd_alg": "sha-256"}) + "~" + d + "~"
    refs = [ap2.issuer_jwt_hash(mand), ap2._sha256_b64url(mand.encode("ascii")), ap2._sha256_b64url(mand.rstrip("~").encode("ascii"))]
    arts = [{"name": "mandate", "sd_jwt": mand}] + [
        {"name": n, "sd_jwt": cs._sign_jwt(sk, {"alg": "ES256"}, {"iss": "psp", "reference": v}) + "~"} for n, v in zip(("r_sdk", "r_spec", "r_none"), refs)]
    put("receipt_references", "SPEC §4.1: three receipts of one mandate — the SDK's reference, the specification's, and a hash that is neither — "
        "reported by name under each definition; no verdict depends on it.", build(arts, {a["name"]: pub(jwk) for a in arts}), OK, states(4),
        {"receipt_references": [{"in": "r_sdk", "reference": refs[0], "issuer_jwt": ["mandate"], "sd_hash": []},
                                {"in": "r_spec", "reference": refs[1], "issuer_jwt": [], "sd_hash": ["mandate"]},
                                {"in": "r_none", "reference": refs[2], "issuer_jwt": [], "sd_hash": []}]})


def mldsa_vectors():
    sk = mldsa.MLDSA65PrivateKey.generate()
    jwk = {"kty": "AKP", "alg": "ML-DSA-65", "pub": cs._b64u(sk.public_key().public_bytes_raw())}

    def tok(header):
        si = cs._b64u(json.dumps(header, separators=(",", ":")).encode()) + "." + cs._b64u(b'{"iss":"user-wallet"}')
        return si + "." + cs._b64u(sk.sign(si.encode("ascii"))) + "~"
    good = build([{"name": "a", "sd_jwt": tok({"alg": "ML-DSA-65"})}, {"name": "b", "sd_jwt": tok({"alg": "ML-DSA-65", "jwk": jwk})}], {"a": jwk})
    put("issuer_mldsa_valid", "SPEC §2.4, RFC 9964: two issuer signatures in ML-DSA-65, one under a supplied AKP key, one under the header's.",
        copy.deepcopy(good), OK, states(2), {"errors": [None, None]}, backend=True)

    def first(e):
        return e["artifacts"][0]
    c = first(good)["sd_jwt_compact"]
    i = c.rindex(".") + 100
    for name, why, desc, change, backend in (
            ("issuer_mldsa_signature_altered", "signature_invalid", "one character of the signature changed",
             lambda e: first(e).update(sd_jwt_compact=c[:i] + ("A" if c[i] != "A" else "B") + c[i + 1:]), True),
            ("issuer_mldsa_key_private", "issuer_key_private", "an AKP key with priv", lambda e: first(e)["key"]["jwk"].update(priv="AA"), False),
            ("issuer_mldsa_key_length", "issuer_key_malformed", "a pub of 1951 bytes", lambda e: first(e)["key"]["jwk"].update(pub=cs._b64u(bytes(1951))), False),
            ("issuer_mldsa_key_alg", "issuer_key_alg_mismatch", "an AKP key whose alg is ML-DSA-44", lambda e: first(e)["key"]["jwk"].update(alg="ML-DSA-44"), False),
            ("issuer_mldsa_key_source", "issuer_mldsa_key_source", "a key of class jwks_fetched",
             lambda e: first(e)["key"].update(provenance_class="jwks_fetched", jwks_url="https://i.example/jwks", jwks_sha256="00" * 32, fetched_utc="2026-11-25T00:00:00Z"), False)):
        e = copy.deepcopy(good)
        e["artifacts"] = e["artifacts"][:1]
        if why == "signature_invalid":   # no error: signature_ok false, as for ES256
            put(name, "SPEC §2.4: " + desc + " — the signature does not verify.", e, BAD, states(1, 1), {"errors": [None]}, backend=backend, full=change)
        else:
            put(name, "SPEC §2.4: " + desc + " — that artifact's error, the reason first.", e, BAD, states(0, 1), {"errors": [why]}, backend=backend, full=change)


def payment_vectors():
    usk, ujwk = cs._signer()
    ask, ajwk = cs._signer()
    msk, _ = cs._signer()
    inst, payee = {"id": "pi", "type": "card"}, {"id": "m1", "name": "Merchant One"}

    def closed(amount):
        return {"vct": "mandate.payment.1", "transaction_id": "t", "payee": payee, "payment_amount": {"currency": "EUR", "amount": amount}, "payment_instrument": inst}

    def root(content, hide=()):
        """An open mandate whose constraints are disclosed one by one; returns the presentation with those of `hide` left out."""
        ds = [_disclosure("s%d" % i, None, x) for i, x in enumerate(content["constraints"])]
        c = dict(content, cnf={"jwk": ajwk}, constraints=[{"...": ap2._disclosure_digest(x)} for x in ds])
        dc = _disclosure("sc", None, c)
        jwt = cs._sign_jwt(usk, {"alg": "ES256", "typ": "ap2-mandate+sd-jwt"},
                           {"iss": "user", "iat": T0, "delegate_payload": [{"...": ap2._disclosure_digest(dc)}], "_sd_alg": "sha-256"})
        return "~".join([jwt, dc] + [x for i, x in enumerate(ds) if i not in hide]) + "~"

    def pack(r, pays):
        arts = [{"name": f"p{i}", "sd_jwt": r[:-1] + "~~" + M.token(ask, "kb+sd-jwt", c, r, "sd_hash", {"iss": "agent", "iat": iat})} for i, (c, iat) in enumerate(pays)]
        return build(arts, {a["name"]: pub(ujwk) for a in arts})

    def res(check, at, state="verified", reason=None):
        return {"check": check, "at": at, "state": state, "reason": reason}
    rng = {"type": "payment.amount_range", "currency": "EUR", "max": 5000}
    bud = {"type": "payment.budget", "currency": "EUR", "max": 100}
    rec = {"type": "payment.agent_recurrence", "frequency": "MONTHLY", "max_occurrences": 3}
    iat_ok, rng_ok = res("mandate_time", "payload.iat"), res("payment.amount_range", "constraints[0]")
    r = root({"vct": "mandate.payment.open.1", "constraints": [rng, bud, rec]})
    three = pack(r, [(closed(4000), T0 + 10), (closed(4000), T0 + 10 + 31 * 86400), (closed(2001), T0 + 10 + 45 * 86400)])
    oh = ap2.issuer_jwt_hash(r)
    closed_hash = [ap2.issuer_jwt_hash(a["sd_jwt_compact"]) for a in three["artifacts"] if a["name"].endswith(".1")]

    def ev(i, *rs):
        st = [x["state"] for x in rs]
        return {"closed": f"p{i}.1", "open": f"p{i}.0", "kind": "payment", "results": list(rs),
                "state": "contradicted" if "contradicted" in st else "not_evaluated" if "not_evaluated" in st else "verified"}
    put("payments_budget_and_recurrence", "SPEC §14.4: three payments under one open mandate (budget 100 EUR, MONTHLY, at most 3): the first two are within "
        "both; the third exceeds the budget by 0.01 EUR and comes 14 days after the second.", three, OK, states(6, hop=True),
        {"payments": {"met": False, "budgets": [{"open": ["p0.0", "p1.0", "p2.0"], "open_issuer_jwt_hash": oh, "order": "iat",
            "payments": [{"closed": f"p{i}.1", "amount": {"currency": "EUR", "amount": a}, "iat": t, "issuer_jwt_hash": closed_hash[i], "same_payment": []}
                         for i, (a, t) in enumerate(((4000, T0 + 10), (4000, T0 + 10 + 31 * 86400), (2001, T0 + 10 + 45 * 86400)))],
            "budget": [{"currency": "EUR", "max": 100, "max_minor": 10000, "spent_minor": 10001, "at": "constraints[1]"}],
            "recurrence": [{"frequency": "MONTHLY", "max_occurrences": 3, "count": 3, "at": "constraints[2]"}]}],
            "evaluations": [ev(0, iat_ok, rng_ok, res("payment.budget", "constraints[1]"), res("payment.agent_recurrence", "constraints[2]")),
                            ev(1, iat_ok, rng_ok, res("payment.budget", "constraints[1]"), res("payment.agent_recurrence", "constraints[2]")),
                            ev(2, iat_ok, rng_ok, res("payment.budget", "constraints[1]", "contradicted", "budget_exceeded"),
                               res("payment.agent_recurrence", "constraints[2]", "contradicted", "frequency_too_close"))]}})

    def single(name, desc, content, amount, t, rs, hide=()):
        rr = root(content, hide)
        p = pack(rr, [(closed(amount), t)])
        e = ev(0, *rs)
        put(name, desc, p, OK, states(2, hop=True), {"payments": {"met": e["state"] == "verified", "evaluations": [e], "budgets": [
            {"open": ["p0.0"], "open_issuer_jwt_hash": ap2.issuer_jwt_hash(rr), "order": "iat", "budget": [], "recurrence": [],
             "payments": [{"closed": "p0.1", "amount": {"currency": "EUR", "amount": amount}, "iat": t,
                           "issuer_jwt_hash": ap2.issuer_jwt_hash(p["artifacts"][1]["sd_jwt_compact"]), "same_payment": []}]}]}})
    o1 = {"vct": "mandate.payment.open.1", "constraints": [rng]}
    single("payments_met", "SPEC §14: one payment within the amount range of its open mandate — met.", o1, 5000, T0 + 10, [iat_ok, rng_ok])
    single("payments_hidden_budget", "SPEC §14.1: the open mandate's budget is a digest with no disclosure — the payment is not_evaluated, never met.",
           {"vct": "mandate.payment.open.1", "constraints": [rng, bud]}, 5000, T0 + 10,
           [res("disclosure", "open", "not_evaluated", "undisclosed_digests"), iat_ok, rng_ok], hide=(1,))
    single("payments_after_expiry", "SPEC §14.3: a payment 301 seconds after the open mandate's exp — contradicted.", dict(o1, exp=T0 + 100), 1, T0 + 401,
           [iat_ok, res("mandate_time", "content.exp", "contradicted", "open_mandate_expired"), rng_ok])
    single("payments_unknown_constraint", "SPEC §14.3: a constraint type AP2 does not define fails evaluation.",
           {"vct": "mandate.payment.open.1", "constraints": [{"type": "com.example.x"}]}, 1, T0 + 10,
           [iat_ok, res("com.example.x", "constraints[0]", "contradicted", "unknown_constraint")])

    def checkout(name, desc, carts, state, reason):
        content = {"vct": "mandate.checkout.open.1", "constraints": [{"type": "checkout.line_items", "items": [
            {"id": "shoes", "acceptable_items": [{"id": "A"}, {"id": "B"}], "quantity": 1}, {"id": "socks", "acceptable_items": [{"id": "B"}], "quantity": 1}]}]}
        cj = cs._sign_jwt(msk, {"alg": "ES256"}, {"merchant": payee, "line_items": [{"item": {"id": x}, "quantity": 1} for x in carts]})
        r3 = root(content)
        p = pack(r3, [({"vct": "mandate.checkout.1", "checkout_jwt": cj, "checkout_hash": ap2._sha256_b64url(cj.encode("ascii"))}, T0 + 10)])
        e = {"closed": "p0.1", "open": "p0.0", "kind": "checkout", "state": state,
             "results": [iat_ok, res("checkout_jwt", "checkout_jwt", "verified", "merchant_signature_not_verified"), res("checkout.line_items", "constraints[0]", state, reason)]}
        put(name, desc, p, OK, states(2, hop=True), {"payments": {"met": state == "verified", "evaluations": [e], "budgets": []}})
    checkout("payments_line_items_met", "SPEC §14.5: a cart the maximal flow fills only by giving the first requirement the item the second cannot take.",
             ["B", "A"], "verified", None)
    checkout("payments_line_items_unmatched", "SPEC §14.5: a cart with two items of which one no requirement takes.", ["B", "C"], "contradicted", "line_items_unmatched")


def main() -> int:
    try:   # before any file is written: a cryptography with the mldsa module but not the algorithm (47.0.0) cannot build them
        mldsa.MLDSA65PrivateKey.generate()
    except UnsupportedAlgorithm as e:
        print(f"ML-DSA-65 is not available here ({e}): the 1.12.0 vectors are not rebuilt (nothing written)", file=sys.stderr)
        return 2
    mandate_type_vectors()
    status_vectors()
    mldsa_vectors()
    reference_vector()
    payment_vectors()
    import run_ap2_conformance as rc
    bad = [x for x in rc.run()["results"] if x["status"] == "FAIL"]
    print(json.dumps(bad, indent=1))
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
