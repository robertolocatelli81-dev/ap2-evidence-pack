#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Roberto Locatelli
"""1.12.0 — SPEC §2.2: the AP2 mandate type an artifact is declared to be (`mandate_type`, sealed at build) against the
`vct` of its Mandate Content, in `build`, in the reference verifier and in the JS verifier.

AP2 at e1ea56d: "Implementations MUST match the exact vct string, including the version suffix" (specification.md,
"Mandate Versioning"); the SDK validates the vct against the payload type its caller chooses (the generated models'
`Literal`). Up to 1.11.1 this package did not check it (README, 2026-11-24: "What this package does NOT yet do is validate
the vct against the mandate type"). Positive control: the tests that state the new behaviour fail on v1.11.1 (b00df7e),
measured with this file run against that commit's ap2_evidence.py (the build has no `mandate_types`)."""
import copy
import json
import os
import random
import shutil
import sys
import tempfile
import unittest

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _HERE)
import ap2_evidence as ap2  # noqa: E402
from test_ap2_evidence import _b64u, _disclosure, _make_signer, _sign_jwt  # noqa: E402
from test_ap2_chains import _js_many, _rehash  # noqa: E402

# written out, not read from the module: the positive control runs this file against v1.11.1, which has no such constant
TYPES = ("mandate.checkout.1", "mandate.checkout.open.1", "mandate.payment.1", "mandate.payment.open.1")


class Mandates:
    """AP2-shaped tokens as the SDK at e1ea56d writes them: the root an SD-JWT whose `delegate_payload` holds one
    array-element disclosure (the Mandate Content), every later hop a KB-SD-JWT signed with the previous hop's cnf.jwk,
    bound by sd_hash or issuer_jwt_hash, its content in `delegate_payload[0]` too."""

    def __init__(self, seed=0):
        self.rnd = random.Random(seed)

    def token(self, sk, typ, content, prev=None, mode="sd_hash", top=None):
        d = _disclosure(_b64u(self.rnd.randbytes(8) if hasattr(self.rnd, "randbytes") else os.urandom(8)), None, content)
        payload = dict(top or {"iss": "user", "iat": 1700000000}, delegate_payload=[{"...": ap2._disclosure_digest(d)}],
                       _sd_alg="sha-256")
        if prev is not None:
            payload.update(aud="merchant", nonce="n", iat=payload.get("iat", 1700000000))
            payload[mode] = ap2._sha256_b64url(prev.encode("ascii")) if mode == "sd_hash" else ap2.issuer_jwt_hash(prev)
        return _sign_jwt(sk, {"alg": "ES256", "typ": typ}, payload) + "~" + d + "~"

    def chain(self, contents, mode="sd_hash", iats=None):
        """contents: Mandate Contents root first; every content but the last gets the next hop's cnf. Returns
        (root signer jwk, [hop tokens], joined chain)."""
        keys = [_make_signer() for _ in contents]
        hops = []
        for i, c in enumerate(contents):
            c = dict(c)
            if i < len(contents) - 1:
                c["cnf"] = {"jwk": keys[i + 1][1]}
            last = i == len(contents) - 1
            typ = "ap2-mandate+sd-jwt" if i == 0 else ("kb+sd-jwt" if last else "kb+sd-jwt+kb")
            top = {"iss": "user", "iat": (iats[i] if iats else 1700000000 + i)}
            hops.append(self.token(keys[i][0], typ, c, hops[-1] if hops else None, mode, top))
        return keys[0][1], hops, "~~".join(h[:-1] for h in hops[:-1]) + "~~" + hops[-1]


OPEN_PAY = {"vct": "mandate.payment.open.1", "constraints": [{"type": "payment.amount_range", "currency": "EUR", "max": 10000}]}
CLOSED_PAY = {"vct": "mandate.payment.1", "transaction_id": "t", "payee": {"id": "m1", "name": "M"},
              "payment_amount": {"currency": "EUR", "amount": 2500}, "payment_instrument": {"id": "pi1", "type": "card"}}
OPEN_CO = {"vct": "mandate.checkout.open.1", "constraints": []}
CLOSED_CO = {"vct": "mandate.checkout.1", "checkout_jwt": "a.b.c", "checkout_hash": "h"}


def _pub(jwk):
    return {k: jwk[k] for k in ("kty", "crv", "x", "y")}


def expected_ok(declared, content_vct, prev_declared=None):
    """The rule of SPEC §2.2, written here independently of the code under test."""
    if not (type(declared) is str and declared in TYPES):
        return False
    if content_vct is _ABSENT or content_vct != declared or type(content_vct) is not str:
        return False
    if prev_declared is not None:
        return prev_declared.endswith(".open.1") and prev_declared.split(".")[1] == declared.split(".")[1]
    return True


_ABSENT = object()


class MandateType(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="ap2-mt-"); self.addCleanup(shutil.rmtree, self.d, ignore_errors=True)
        self.m = Mandates(7)
        self.root, self.hops, self.chain = self.m.chain([OPEN_PAY, CLOSED_PAY])

    def _build(self, mt, name="p", chain=None, root=None):
        out = os.path.join(self.d, name + ".json")
        res = ap2.build_evidence([{"name": "pay", "sd_jwt": chain or self.chain}], out,
                                 keys={"pay": _pub(root or self.root)}, mandate_types=mt)
        return res, out

    def _both(self, entries):
        py = {n: ap2.verify_evidence(p) for n, p in entries}
        js = _js_many(self, [(n, p, []) for n, p in entries])
        return py, js

    def test_the_library_call_is_closed_too(self):
        for bad in ("mandate.payment.2", None, 1, [], ["mandate.payment.1"], "x" * 100):
            with self.assertRaisesRegex(ap2.Ap2EvidenceError, "^mandate_type_unknown: .{1,40} is not an AP2 mandate type"):
                ap2.check_mandate_type(bad, dict(CLOSED_PAY, vct=bad))
        ap2.check_mandate_type("mandate.payment.1", CLOSED_PAY)   # control

    def test_declared_types_verify_and_are_reported_by_both(self):
        res, out = self._build({"pay.0": "mandate.payment.open.1", "pay.1": "mandate.payment.1"})
        self.assertEqual(res["mandate_types"], {"pay.0": "mandate.payment.open.1", "pay.1": "mandate.payment.1"})
        with open(out, encoding="utf-8") as f:
            ev = json.load(f)
        self.assertEqual([a.get("mandate_type") for a in ev["artifacts"]], ["mandate.payment.open.1", "mandate.payment.1"])
        py, js = self._both([("p", out)])
        for r in (py["p"], js["p"]):
            self.assertTrue(r["valid"], r)
            self.assertEqual([a.get("mandate_type") for a in r["artifacts"]], ["mandate.payment.open.1", "mandate.payment.1"])

    def test_one_hop_declared_alone(self):
        _, out = self._build({"pay.1": "mandate.payment.1"})
        py, js = self._both([("p", out)])
        for r in (py["p"], js["p"]):
            self.assertTrue(r["valid"])
            self.assertEqual([a.get("mandate_type") for a in r["artifacts"]], [None, "mandate.payment.1"])

    def test_without_declaration_nothing_is_checked_or_written(self):
        _, out = self._build(None)
        with open(out, encoding="utf-8") as f:
            self.assertNotIn("mandate_type", json.dumps(json.load(f)["artifacts"]))
        self.assertTrue(ap2.verify_evidence(out)["valid"])

    def test_build_refusals_name_the_reason(self):
        cases = [({"pay.1": "mandate.payment.open.1"}, "vct_mismatch"), ({"pay.0": "mandate.checkout.open.1"}, "vct_mismatch"),
                 ({"pay.1": "mandate.payment.2"}, "mandate_type_unknown"), ({"pay": "mandate.payment.1"}, "no artifact named"),
                 ({"pay.1": "Mandate.Payment.1"}, "mandate_type_unknown"), ({"pay.1": 1}, "mandate_type_unknown"),
                 ({"pay.1": None}, "mandate_type_unknown")]
        for mt, why in cases:
            with self.subTest(mt=mt):
                with self.assertRaisesRegex(ap2.Ap2EvidenceError, why):
                    self._build(mt, name="r")
                self.assertFalse(os.path.exists(os.path.join(self.d, "r.json")))
        with self.assertRaisesRegex(ap2.Ap2EvidenceError, "mandate_types must be an object"):
            self._build([("pay.1", "mandate.payment.1")], name="r")

    def test_missing_vct_and_form(self):
        root, _, chain = self.m.chain([dict(OPEN_PAY), {k: v for k, v in CLOSED_PAY.items() if k != "vct"}])
        with self.assertRaisesRegex(ap2.Ap2EvidenceError, "vct_missing"):
            self._build({"pay.1": "mandate.payment.1"}, chain=chain, root=root)
        sk, jwk = _make_signer()
        d1, d2 = _disclosure("s1", None, OPEN_PAY), _disclosure("s2", None, OPEN_PAY)
        two = _sign_jwt(sk, {"alg": "ES256"}, {"delegate_payload": [{"...": ap2._disclosure_digest(d1)},
                                                                     {"...": ap2._disclosure_digest(d2)}], "_sd_alg": "sha-256"}) + "~" + d1 + "~" + d2 + "~"
        out = os.path.join(self.d, "f.json")
        with self.assertRaisesRegex(ap2.Ap2EvidenceError, "vct_form_unsupported"):
            ap2.build_evidence([{"name": "m", "sd_jwt": two}], out, keys={"m": jwk}, mandate_types={"m": "mandate.payment.open.1"})
        plain = _sign_jwt(sk, {"alg": "ES256"}, dict(CLOSED_PAY)) + "~"   # the payload itself is the Mandate Content
        ap2.build_evidence([{"name": "m", "sd_jwt": plain}], out, keys={"m": jwk}, mandate_types={"m": "mandate.payment.1"})
        self.assertTrue(ap2.verify_evidence(out)["valid"])

    def test_forms_without_a_mandate_content_in_both(self):
        sk, jwk = _make_signer()
        entries = []
        for i, dp in enumerate((None, 1, "x", [], [1], [[]], [None], [{}, {}], {"vct": "mandate.payment.1"}, [{"vct": "mandate.payment.1"}], [{"x": 1}])):
            out = os.path.join(self.d, f"fm{i}.json")
            ap2.build_evidence([{"name": "m", "sd_jwt": _sign_jwt(sk, {"alg": "ES256"}, {"vct": "mandate.payment.1", "delegate_payload": dp}) + "~"}], out, keys={"m": jwk})
            with open(out, encoding="utf-8") as f:
                e = json.load(f)
            e["artifacts"][0]["mandate_type"] = "mandate.payment.1"
            with open(out, "w", encoding="utf-8") as f:
                json.dump(_rehash(e), f)
            entries.append((str(i), out))
        py, js = self._both(entries)
        for n, _ in entries:
            for r in (py[n], js[n]):
                if n == "10":
                    self.assertRegex(r["artifacts"][0].get("error", ""), "^(Ap2EvidenceError: )?vct_missing:")
                elif n == "9":   # the control: exactly one object
                    self.assertTrue(r["valid"], r["artifacts"])
                else:
                    self.assertRegex(r["artifacts"][0].get("error", ""), "^(Ap2EvidenceError: )?vct_form_unsupported:")

    def test_chain_rule(self):
        root, _, chain = self.m.chain([OPEN_PAY, dict(OPEN_PAY), CLOSED_PAY])   # open -> open -> closed, one family
        _, out = self._build({"pay.0": "mandate.payment.open.1", "pay.1": "mandate.payment.open.1", "pay.2": "mandate.payment.1"},
                             chain=chain, root=root)
        self.assertTrue(ap2.verify_evidence(out)["valid"])
        root, _, chain = self.m.chain([OPEN_CO, CLOSED_PAY])   # open checkout -> closed payment: no typed chain of the SDK
        with self.assertRaisesRegex(ap2.Ap2EvidenceError, "mandate_type_chain"):
            self._build({"pay.0": "mandate.checkout.open.1", "pay.1": "mandate.payment.1"}, chain=chain, root=root)
        root, _, chain = self.m.chain([CLOSED_PAY, CLOSED_PAY])   # a closed mandate is a terminal hop
        with self.assertRaisesRegex(ap2.Ap2EvidenceError, "mandate_type_chain"):
            self._build({"pay.0": "mandate.payment.1", "pay.1": "mandate.payment.1"}, chain=chain, root=root)

    def test_cli(self):
        import subprocess
        p = os.path.join(self.d, "c.sdjwt")
        with open(p, "w", encoding="utf-8") as f:
            f.write(self.chain)
        k = os.path.join(self.d, "k.json")
        with open(k, "w", encoding="utf-8") as f:
            json.dump(_pub(self.root), f)
        cli = [sys.executable, "-B", os.path.join(_HERE, "ap2_evidence.py"), "build", os.path.join(self.d, "o.json"), "pay=" + p, "--key", "pay=" + k]
        ok = subprocess.run(cli + ["--mandate-type", "pay.1=mandate.payment.1"], capture_output=True, text=True, encoding="utf-8", timeout=120)
        self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)
        bad = subprocess.run(cli + ["--mandate-type", "pay.1=mandate.payment.open.1"], capture_output=True, text=True, encoding="utf-8", timeout=120)
        self.assertEqual(bad.returncode, 1)
        self.assertIn("vct_mismatch", bad.stdout + bad.stderr)
        for argv in (["--mandate-type", "pay.1"], ["--mandate-type", "=x"], ["--mandate-type"], ["--mandate-type", ""],
                     ["--mandate-type", "pay.1=mandate.payment.1", "--mandate-type", "pay.1=mandate.payment.1"]):
            r = subprocess.run(cli + argv, capture_output=True, text=True, encoding="utf-8", timeout=120)
            self.assertEqual(r.returncode, 2, (argv, r.stdout, r.stderr))

    def test_tampered_member_is_that_artifacts_error_in_both(self):
        _, out = self._build({"pay.0": "mandate.payment.open.1", "pay.1": "mandate.payment.1"})
        with open(out, encoding="utf-8") as f:
            base = json.load(f)
        entries = []

        def put(name, f):
            e = copy.deepcopy(base); f(e)
            p = os.path.join(self.d, name + ".json")
            with open(p, "w", encoding="utf-8") as fh:
                json.dump(_rehash(e), fh)
            entries.append((name, p))
        put("mismatch", lambda e: e["artifacts"][1].__setitem__("mandate_type", "mandate.checkout.1"))
        put("unknown", lambda e: e["artifacts"][1].__setitem__("mandate_type", "mandate.payment.2"))
        put("not-a-string", lambda e: e["artifacts"][1].__setitem__("mandate_type", ["mandate.payment.1"]))
        put("null", lambda e: e["artifacts"][1].__setitem__("mandate_type", None))
        put("chain", lambda e: e["artifacts"][0].__setitem__("mandate_type", "mandate.checkout.open.1"))   # root: vct_mismatch
        put("removed", lambda e: e["artifacts"][1].pop("mandate_type"))
        py, js = self._both(entries)
        want = {"mismatch": "vct_mismatch", "unknown": "mandate_type must be one of", "not-a-string": "mandate_type must be one of",
                "null": "mandate_type must be one of", "chain": "vct_mismatch", "removed": None}
        for n, why in want.items():
            for r in (py[n], js[n]):
                with self.subTest(case=n):
                    if why is None:
                        self.assertTrue(r["valid"], r)
                        continue
                    self.assertFalse(r["valid"])
                    self.assertEqual(r["admission"], "admitted")
                    errs = [a.get("error", "") for a in r["artifacts"]]
                    self.assertTrue(any(why in x for x in errs), errs)

    def test_generative_against_the_rule(self):
        """Declared strings and content vcts drawn from the four types, their near misses (case, suffix, spaces, escapes
        that decode to another string, NUL, homoglyphs) and non-strings; content vct absent; both hops declared or not.
        Each pack is sealed with the declaration edited after build (a producer's lie or an error), the verdict compared
        with the rule of SPEC §2.2 as written in `expected_ok`, in both verifiers."""
        rnd = random.Random(1120)
        near = list(TYPES) + ["mandate.payment", "mandate.payment.1 ", " mandate.payment.1", "MANDATE.PAYMENT.1",
                              "mandate.payment.1\u0000", "mandate.payment.١", "mandate.payment.open.1.1", "mandate.checkout.open",
                              "mandate.pаyment.1", "", "mandate.payment.01", "mandate.payment.2", "mandate․payment⑲1"]
        values = near + [None, 1, 1.0, True, [], {}, ["mandate.payment.1"], {"vct": "mandate.payment.1"}]
        entries, expect = [], {}
        for i in range(160):
            open_vct = rnd.choice(near + [_ABSENT])
            closed_vct = rnd.choice(near + [_ABSENT, 7, None])
            oc = dict(OPEN_PAY); cc = dict(CLOSED_PAY)
            def pick(content_vct):   # absent, the content's own vct (in or out of the four), or anything
                x = rnd.random()
                return _ABSENT if x < 0.3 else content_vct if x < 0.75 and type(content_vct) is str else rnd.choice(values)
            open_vct = rnd.choice(TYPES) if rnd.random() < 0.5 else open_vct
            closed_vct = rnd.choice(TYPES) if rnd.random() < 0.5 else closed_vct
            for c, v in ((oc, open_vct), (cc, closed_vct)):
                if v is _ABSENT:
                    c.pop("vct", None)
                else:
                    c["vct"] = v
            root, _, chain = self.m.chain([oc, cc])
            out = os.path.join(self.d, f"g{i}.json")
            ap2.build_evidence([{"name": "pay", "sd_jwt": chain}], out, keys={"pay": _pub(root)})
            with open(out, encoding="utf-8") as f:
                e = json.load(f)
            d0, d1 = pick(open_vct), pick(closed_vct)
            for a, dv in zip(e["artifacts"], (d0, d1)):
                if dv is not _ABSENT:
                    a["mandate_type"] = dv
            with open(out, "w", encoding="utf-8") as f:
                json.dump(_rehash(e), f)
            ok0 = d0 is _ABSENT or expected_ok(d0, open_vct)
            prev = d0 if (d0 is not _ABSENT and type(d0) is str and d0 in TYPES) else None
            ok1 = d1 is _ABSENT or expected_ok(d1, closed_vct, prev if ok0 else None)
            # a root that fails is not in chain_seen: the hop after it then fails on chain_from (SPEC §2.1)
            expect[f"g{i}"] = ok0 and ok1
            entries.append((f"g{i}", out))
        py, js = self._both(entries)
        seen = {True: 0, False: 0}
        for n, want in expect.items():
            seen[want] += 1
            self.assertEqual(py[n]["valid"], want, (n, [a.get("error") for a in py[n]["artifacts"]]))
            self.assertEqual(js[n]["valid"], want, (n, [a.get("error") for a in js[n]["artifacts"]]))
            self.assertEqual([a.get("mandate_type") for a in py[n]["artifacts"]], [a.get("mandate_type") for a in js[n]["artifacts"]], n)
        self.assertGreater(seen[True], 10, seen)   # both outcomes are exercised
        self.assertGreater(seen[False], 10, seen)

    def test_duplicate_member_and_escaped_spelling(self):
        _, out = self._build({"pay.1": "mandate.payment.1"})
        with open(out, encoding="utf-8") as f:
            text = f.read()
        dup = text.replace('"mandate_type": "mandate.payment.1"', '"mandate_type": "mandate.payment.1", "mandate_type": "mandate.payment.1"', 1)
        esc = text.replace('"mandate_type": "mandate.payment.1"', '"mandate_type": "\\u006dandate.payment.1"', 1)
        self.assertNotEqual(dup, text); self.assertNotEqual(esc, text)
        entries = []
        for n, t in (("dup", dup), ("esc", esc)):
            p = os.path.join(self.d, n + ".json")
            with open(p, "w", encoding="utf-8") as f:
                f.write(t)
            entries.append((n, p))
        py, js = self._both(entries)
        for r in (py["dup"], js["dup"]):
            self.assertEqual(r["admission"], "refused")   # SPEC §3.1: duplicate keys
        for r in (py["esc"], js["esc"]):
            self.assertTrue(r["valid"])   # the same string after JSON unescaping (§9.1), the same digest


if __name__ == "__main__":
    unittest.main()
