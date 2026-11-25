#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Roberto Locatelli
"""1.12.0 — SPEC §2.3: a mandate that names a Token Status List entry (`status.status_list`, draft-ietf-oauth-status-list-21,
in the RFC Editor queue on 2026-11-25) gets the Status List Token sealed in the pack at build — supplied by the caller or
fetched then — and both verifiers read it OFFLINE: valid, invalid (revoked), suspended at the token's `iat`, or
`not_captured`. Nothing is fetched at verify.

Up to 1.11.0 a `status` claim was an ordinary claim: nothing said whether the mandate had been revoked (AP2 has no
revocation; AP2#386 asks for the Status List pattern). Positive control: the tests that state the new behaviour fail on
v1.11.0 (no status_tokens, no `status` member, `status_snapshots` an unknown top-level key)."""
import base64
import copy
import json
import os
import pathlib
import random
import shutil
import socket
import subprocess
import sys
import tempfile
import unittest
import zlib

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _HERE)
import ap2_evidence as ap2  # noqa: E402
from test_ap2_evidence import _b64u, _make_signer, _sign_jwt  # noqa: E402
from test_ap2_chains import _js_many, _rehash  # noqa: E402
from test_ap2_mandate_type import Mandates  # noqa: E402

URI = "https://status.example/lists/1"
IDX = 3
_VEC = os.path.join(_HERE, "spec", "vectors", "status_list", "draft21_appendix_c.json")


def encode(vals, bits, size=None, level=9):
    """draft-21 §4.1, written here: entries packed from the least significant bit, ZLIB-compressed, base64url."""
    n = size if size is not None else max([IDX + 1] + [i + 1 for i in vals])
    b = bytearray((n * bits + 7) // 8)
    for i, v in vals.items():
        b[(i * bits) // 8] |= v << ((i * bits) % 8)
    return _b64u(zlib.compress(bytes(b), level))


class StatusMaker:
    def __init__(self, d, seed=0):
        self.d, self.m = d, Mandates(seed)
        self.sk, self.jwk = _make_signer()
        self.ssk, self.sjwk = _make_signer()   # a Status Issuer other than the mandate's issuer
        self.other_jwk = _make_signer()[1]
        self.vals, self.bits, self.signer = {IDX: 1}, 1, self.sk

    def token(self, typ="statuslist+jwt", alg="ES256", crit=False, sub=URI, iat=1764000000, exp=4102444800, ttl=None, bits=None,
              lst=None, trailing=False, truncated=False, size=None, extra=False):
        bits = self.bits if bits is None else bits
        if lst is None:
            lst = encode(self.vals, bits if bits in (1, 2, 4, 8) else 1, size=size)
            raw = base64.urlsafe_b64decode(lst + "=" * (-len(lst) % 4))
            if trailing:
                lst = _b64u(raw + b"\x00")
            if truncated:
                lst = _b64u(raw[:-2])
        h = {"alg": alg, "typ": typ}
        if crit:
            h["crit"] = ["x"]; h["x"] = 1
        p = {"sub": sub, "exp": exp, "status_list": {"bits": bits, "lst": lst}}
        if iat is not None:
            p["iat"] = iat
        if ttl is not None:
            p["ttl"] = ttl
        if extra:
            p["status_list"]["aggregation_uri"] = "https://status.example/agg"; p["iss"] = "https://status.example"
        return _sign_jwt(self.signer, h, p)

    def pack(self, name, vals=None, bits=1, no_token=False, status=None, key="artifact"):
        self.vals, self.bits = (vals if vals is not None else {IDX: 1}), bits
        self.signer = self.ssk if key == "supplied" else self.sk
        st = {"status_list": {"idx": IDX, "uri": URI}} if status is None else status
        tok = self.m.token(self.sk, "ap2-mandate+sd-jwt", {"vct": "mandate.payment.open.1", "constraints": []},
                           top={"iss": "user", "iat": 1700000000, "status": st})
        out = os.path.join(self.d, name + ".json")
        kw = {}
        if not no_token and status is None:
            kw["status_tokens"] = {"o": self.token()}
            if key == "supplied":
                kw["status_keys"] = {"o": self.sjwk}
        ap2.build_evidence([{"name": "o", "sd_jwt": tok}], out, keys={"o": {k: self.jwk[k] for k in ("kty", "crv", "x", "y")}}, **kw)
        return out


class StatusList(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="ap2-status-"); self.addCleanup(shutil.rmtree, self.d, ignore_errors=True)
        self.sm = StatusMaker(self.d, 1)

    def _both(self, entries):
        js = _js_many(self, [(n, p, []) for n, p in entries])
        return {n: (ap2.verify_evidence(p), js[n]) for n, p in entries}

    def test_the_four_states_and_not_captured_in_both(self):
        want = {"valid": ({IDX: 0}, 1), "invalid": ({IDX: 1}, 1), "suspended": ({IDX: 2}, 2), "application_specific": ({IDX: 3}, 2),
                "reserved": ({IDX: 4}, 4), "app_c": ({IDX: 0x0C}, 4)}
        entries = [(n, self.sm.pack(n, vals=v, bits=b)) for n, (v, b) in want.items()]
        entries.append(("nc", self.sm.pack("nc", no_token=True)))
        entries.append(("sup", self.sm.pack("sup", vals={IDX: 1}, key="supplied")))
        for n, (py, js) in self._both(entries).items():
            for r in (py, js):
                self.assertTrue(r["valid"], (n, r["artifacts"][0]))
                st = r["artifacts"][0]["status"]
                if n == "nc":
                    self.assertEqual(st, {"state": "not_captured", "uri": URI, "idx": IDX})
                    continue
                self.assertEqual(st["state"], {"app_c": "application_specific", "sup": "invalid"}.get(n, n))
                self.assertEqual((st["at"], st["iat"], st["captured"], st["uri"], st["idx"]), ("2025-11-24T16:00:00Z", 1764000000, "supplied", URI, IDX))
                self.assertEqual(st["key_source"], "supplied" if n == "sup" else "artifact_issuer")
            self.assertEqual(py["artifacts"][0]["status"], js["artifacts"][0]["status"], n)

    def test_appendix_c_vectors(self):
        """draft-21 Appendix C (1, 2, 4 and 8 bits, 2^20 entries each): every listed entry, and every other entry 0, in both."""
        with open(_VEC, encoding="utf-8") as f:
            vecs = json.load(f)["vectors"]
        self.assertEqual([v["bits"] for v in vecs], [1, 2, 4, 8])
        rnd = random.Random(21)
        script = ["import { statusListValue } from " + json.dumps(pathlib.Path(_HERE, "verifiers", "js", "ap2-verify.mjs").as_uri()) + ";",
                  "const v = " + json.dumps(vecs) + "; const out = [];"]
        checks = []
        for i, v in enumerate(vecs):
            idxs = [int(k) for k in v["set"]] + [rnd.randrange(v["entries"]) for _ in range(50)] + [v["entries"] - 1]
            for x in idxs:
                want = v["set"].get(str(x), 0)
                self.assertEqual(ap2.status_list_value(v["lst"], v["bits"], x), want, (v["section"], x))
                checks.append((i, x, want))
            with self.assertRaisesRegex(ap2.Ap2EvidenceError, "status_index_out_of_bounds"):
                ap2.status_list_value(v["lst"], v["bits"], v["entries"])
        if shutil.which("node"):
            script.append("for (const [i, x] of " + json.dumps([[i, x] for i, x, _ in checks]) + ") out.push(statusListValue(v[i].lst, v[i].bits, x));")
            script.append("process.stdout.write(JSON.stringify(out));")
            p = os.path.join(self.d, "c.mjs")
            with open(p, "w", encoding="utf-8") as f:
                f.write("\n".join(script))
            out = subprocess.run(["node", p], capture_output=True, text=True, timeout=120, encoding="utf-8")
            self.assertEqual(out.returncode, 0, out.stderr[-400:])
            self.assertEqual(json.loads(out.stdout), [w for _, _, w in checks])

    def test_the_section_4_1_examples(self):
        self.assertEqual([ap2.status_list_value("eNrbuRgAAhcBXQ", 1, i) for i in range(16)], [1, 0, 0, 1, 1, 1, 0, 1, 1, 1, 0, 0, 0, 1, 0, 1])
        self.assertEqual([ap2.status_list_value("eNo76fITAAPfAgc", 2, i) for i in range(12)], [1, 2, 0, 3, 0, 1, 0, 1, 1, 2, 3, 3])

    def test_build_refuses_what_verify_would_refuse(self):
        tok = StatusMaker(self.d, 2)
        for kw, why in (({"exp": 1000}, "status_token_expired_at_capture"), ({"sub": "https://x"}, "status_token_sub_mismatch"),
                        ({"typ": "jwt"}, "status_token_header"), ({"lst": _b64u(zlib.compress(b""))}, "status_index_out_of_bounds"),
                        ({"trailing": True}, "status_list_malformed"), ({"bits": 3}, "status_token_claims")):
            t = tok.token(**kw)
            root = tok.m.token(tok.sk, "ap2-mandate+sd-jwt", {"vct": "mandate.payment.open.1", "constraints": []},
                               top={"iss": "u", "iat": 1, "status": {"status_list": {"idx": IDX, "uri": URI}}})
            out = os.path.join(self.d, "r_%s.json" % why)
            with self.subTest(why=why):
                with self.assertRaisesRegex(ap2.Ap2EvidenceError, why):
                    ap2.build_evidence([{"name": "o", "sd_jwt": root}], out, keys={"o": tok.jwk}, status_tokens={"o": t})
                self.assertFalse(os.path.exists(out))
        root = tok.m.token(tok.sk, "ap2-mandate+sd-jwt", {"vct": "mandate.payment.open.1"}, top={"iss": "u", "iat": 1})
        with self.assertRaisesRegex(ap2.Ap2EvidenceError, "names no status_list"):
            ap2.build_evidence([{"name": "o", "sd_jwt": root}], os.path.join(self.d, "r.json"), keys={"o": tok.jwk}, status_tokens={"o": "a.b.c"})
        for kw, why in (({"status_tokens": {"nope": "a.b.c"}}, "no artifact named"), ({"status_keys": {"o": tok.jwk}}, "has no status token"),
                        ({"status_fetch": ["o", "o"]}, "named twice"), ({"status_tokens": {"o": 1}}, "compact JWTs")):
            with self.assertRaisesRegex(ap2.Ap2EvidenceError, why):
                ap2.build_evidence([{"name": "o", "sd_jwt": root}], os.path.join(self.d, "r.json"), keys={"o": tok.jwk}, **kw)

    def test_fetch_is_https_only_and_never_at_verify(self):
        root = self.sm.m.token(self.sm.sk, "ap2-mandate+sd-jwt", {"vct": "mandate.payment.open.1"},
                               top={"iss": "u", "iat": 1, "status": {"status_list": {"idx": IDX, "uri": "http://status.example/1"}}})
        with self.assertRaisesRegex(ap2.Ap2EvidenceError, "not https"):
            ap2.build_evidence([{"name": "o", "sd_jwt": root}], os.path.join(self.d, "f.json"), keys={"o": self.sm.jwk}, status_fetch=["o"])
        out = self.sm.pack("off", vals={IDX: 2}, bits=2)
        real = socket.socket.connect

        def no_network(*a, **k):
            raise AssertionError("verify opened a connection")
        socket.socket.connect = no_network
        try:
            r = ap2.verify_evidence(out)
        finally:
            socket.socket.connect = real
        self.assertEqual(r["artifacts"][0]["status"]["state"], "suspended")

    def test_mutants_closed_and_both_verifiers_agree(self):
        """Every member of a snapshot altered (types, unknown keys, duplicates, another key, a re-signed token outside the
        draft's rules) after build, the digest recomputed: never `valid` with a status; the same artifact error or refusal
        in both verifiers."""
        base_path = self.sm.pack("b", vals={IDX: 1})
        with open(base_path, encoding="utf-8") as f:
            base = json.load(f)
        entries = []

        def put(n, f):
            e = copy.deepcopy(base); f(e)
            p = os.path.join(self.d, n + ".json")
            with open(p, "w", encoding="utf-8") as fh:
                json.dump(_rehash(e), fh)
            entries.append((n, p))
        sn = lambda e: e["status_snapshots"][0]  # noqa: E731
        put("idx", lambda e: sn(e).__setitem__("idx", 4))
        put("token-other-key", lambda e: sn(e).__setitem__("token", StatusMaker(self.d, 9).token()))
        put("bits-true", lambda e: sn(e).__setitem__("token", self.sm.token(bits=True)))
        put("unknown", lambda e: sn(e).__setitem__("zz", 1))
        put("unknown-key", lambda e: sn(e)["key"].__setitem__("zz", 1))
        put("dup", lambda e: e["status_snapshots"].append(copy.deepcopy(sn(e))))
        put("no-artifact", lambda e: sn(e).__setitem__("artifact", "x"))
        put("removed", lambda e: e.pop("status_snapshots"))
        res = self._both(entries)
        for n, (py, js) in res.items():
            with self.subTest(n=n):
                self.assertEqual(py["admission"], js["admission"])
                self.assertEqual(py["valid"], js["valid"])
                if n == "removed":
                    self.assertTrue(py["valid"]); self.assertEqual(py["artifacts"][0]["status"]["state"], "not_captured")
                else:
                    self.assertFalse(py["valid"])
        self.assertEqual(res["unknown"][0]["refusal_class"], "unknown_member")
        self.assertIn("status_reference_mismatch", res["idx"][0]["artifacts"][0]["error"])
        self.assertIn("status_token_signature_invalid", res["token-other-key"][1]["artifacts"][0]["error"])

    def test_other_mechanism_and_malformed_claim_are_reported_not_refused(self):
        entries = [("other", self.sm.pack("other", status={"other_mechanism": {}})), ("bad", self.sm.pack("bad", status="x")),
                   ("badidx", self.sm.pack("badidx", status={"status_list": {"idx": -1, "uri": URI}}))]
        for n, (py, js) in self._both(entries).items():
            for r in (py, js):
                self.assertTrue(r["valid"])
                self.assertEqual(r["artifacts"][0]["status"], {"state": "mechanism_not_supported" if n == "other" else "claim_malformed"})


if __name__ == "__main__":
    unittest.main()
