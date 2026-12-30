#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Roberto Locatelli
"""1.12.0 — SPEC §2.3: a mandate that names a Token Status List entry (`status.status_list`, draft-ietf-oauth-status-list-21,
in the RFC Editor queue on 2026-11-25) gets the Status List Token sealed in the pack at build — supplied by the caller or
fetched then — and both verifiers read it OFFLINE: valid, invalid (revoked), suspended at the token's `iat`, or
`not_captured`. Nothing is fetched at verify.

Up to 1.11.1 a `status` claim was an ordinary claim: nothing said whether the mandate had been revoked (AP2 has no
revocation; AP2#386 asks for the Status List pattern). Positive control: the tests that state the new behaviour fail on
v1.11.1 (no status_tokens, no `status` member, `status_snapshots` an unknown top-level key)."""
import base64
import contextlib
import copy
import io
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
from unittest import mock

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

    def test_the_fetched_token_and_its_bounds(self):
        root = self.sm.m.token(self.sm.sk, "ap2-mandate+sd-jwt", {"vct": "mandate.payment.open.1", "constraints": []},
                               top={"iss": "u", "iat": 1, "status": {"status_list": {"idx": IDX, "uri": URI}}})
        seen = []

        class Reply:
            def __init__(self, body, url):
                self.body, self.url = body, url

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def read(self, n):
                return self.body[:n]

            def geturl(self):
                return self.url

        def run(body, url=URI):
            def fake(req, timeout=None):
                seen.append((req.full_url, req.get_header("Accept"), timeout))
                return Reply(body, url)
            out = os.path.join(self.d, f"f{len(seen)}.json")
            with mock.patch.object(ap2.urllib.request, "urlopen", fake):
                ap2.build_evidence([{"name": "o", "sd_jwt": root}], out, keys={"o": {k: self.sm.jwk[k] for k in ("kty", "crv", "x", "y")}}, status_fetch=["o"])
            return out
        tok = self.sm.token().encode()
        out = run(tok + b"\n")
        for r in self._both([("f", out)])["f"]:
            self.assertTrue(r["valid"], r["artifacts"])
            st = r["artifacts"][0]["status"]
            self.assertEqual((st["captured"], st["state"], st["uri"]), ("fetched", "invalid", URI))
            self.assertRegex(st["fetched_utc"], r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")
        self.assertEqual(seen, [(URI, "application/statuslist+jwt", 20)])
        for exc in (OSError("no route"), ValueError("x"), socket.timeout("slow")):
            with mock.patch.object(ap2.urllib.request, "urlopen", mock.Mock(side_effect=exc)):
                with self.assertRaisesRegex(ap2.Ap2EvidenceError, "status fetch failed: " + type(exc).__name__):
                    ap2._fetch_status_token(URI)
        for body, url, why in ((tok, "http://status.example/lists/1", "not https"), (b"a" * (1 << 20) + b"a", URI, "exceeds 1 MiB"),
                               (b"\xff", URI, "not ASCII"), (b"a" * (1 << 20), URI, "status_token_malformed")):
            with self.assertRaisesRegex(ap2.Ap2EvidenceError, why):
                run(body, url)

    def test_a_private_key_is_never_sealed(self):
        """A --status-key or a --key is sealed as given: on v1.11.1 a private --key JWK went into the pack (measured 2026-11-25)."""
        root = self.sm.m.token(self.sm.sk, "ap2-mandate+sd-jwt", {"vct": "mandate.payment.open.1", "constraints": []},
                               top={"iss": "u", "iat": 1, "status": {"status_list": {"idx": IDX, "uri": URI}}})
        self.sm.signer = self.sm.ssk
        pub, spub = {k: self.sm.jwk[k] for k in ("kty", "crv", "x", "y")}, {k: self.sm.sjwk[k] for k in ("kty", "crv", "x", "y")}
        out = os.path.join(self.d, "k.json")
        for m in ("d", "p", "q", "dp", "dq", "qi", "oth", "k", "priv"):
            for keys, skeys in (({"o": dict(pub, **{m: "AA"})}, {"o": spub}), ({"o": pub}, {"o": dict(spub, **{m: "AA"})})):
                with self.assertRaisesRegex(ap2.Ap2EvidenceError, "issuer_key_private"):
                    ap2.build_evidence([{"name": "o", "sd_jwt": root}], out, keys=keys, status_tokens={"o": self.sm.token()}, status_keys=skeys)
                self.assertFalse(os.path.exists(out))
        ap2.build_evidence([{"name": "o", "sd_jwt": root}], out, keys={"o": pub}, status_tokens={"o": self.sm.token()}, status_keys={"o": spub})
        with open(out, encoding="utf-8") as f:
            base = json.load(f)
        entries = [("ok", out)]
        for n, m in (("d", {"d": "AA"}), ("kty", {"kty": "AKP"}), ("x", {"x": "AA"})):
            e = copy.deepcopy(base); e["status_snapshots"][0]["key"]["jwk"].update(m)
            p = os.path.join(self.d, "k_" + n + ".json")
            with open(p, "w", encoding="utf-8") as f:
                json.dump(_rehash(e), f)
            entries.append((n, p))
        res = self._both(entries)
        for r in res["ok"]:
            self.assertTrue(r["valid"])
        for n, why in (("d", "issuer_key_private"), ("kty", "status_key_malformed"), ("x", "status_key_malformed")):
            for r in res[n]:
                self.assertIn(why, r["artifacts"][0]["error"])

    def test_the_reason_of_every_step_in_both(self):
        """One token per step of draft-21 §8.3 and of §5.1's MUSTs, each with the reason SPEC §2.3 gives it, in both."""
        base_path = self.sm.pack("rs")
        with open(base_path, encoding="utf-8") as f:
            base = json.load(f)
        sk = self.sm.sk
        h, p = {"alg": "ES256", "typ": "statuslist+jwt"}, {"sub": URI, "iat": 1764000000, "exp": 4102444800, "status_list": {"bits": 1, "lst": encode({IDX: 1}, 1)}}

        def tok(hh=None, pp=None, **kw):
            pl = dict(p, **kw)
            return _sign_jwt(sk, hh or h, pp if pp is not None else {k: v for k, v in pl.items() if v != "absent"})
        good = tok()
        a, b, c = good.split(".")
        far = [("status_token_malformed", x) for x in ("", "a.b", good + ".x", good.replace(".", "", 1), "!." + b + "." + c, a + ".!." + c, a + "." + b + ".!",
                                                       "W10." + b + "." + c, a + ".W10." + c, good + "\u00e9")]
        claims = [("status_token_claims", tok(**kw)) for kw in (
            {"iat": "absent"}, {"iat": "1"}, {"iat": True}, {"exp": "1"}, {"exp": None}, {"ttl": 0}, {"ttl": -1}, {"ttl": "1"}, {"status_list": "absent"}, {"status_list": []},
            {"status_list": {"bits": 1}}, {"status_list": {"lst": "eNo"}}, {"status_list": {"bits": 3, "lst": "x"}}, {"status_list": {"bits": True, "lst": "x"}},
            {"status_list": {"bits": "1", "lst": "x"}}, {"status_list": {"bits": 1, "lst": 1}})]
        others = [("status_token_crit", tok(dict(h, crit=["exp"]))), ("status_token_header", tok(dict(h, typ="jwt"))), ("status_token_header", tok({"alg": "ES256"})),
                  ("status_token_header", tok({"typ": "statuslist+jwt"})), ("status_token_signature_invalid", a + "." + b + "." + c[:-4] + ("AAAA" if c[-4:] != "AAAA" else "BBBB")),
                  ("status_token_sub_mismatch", tok(sub="absent")), ("status_token_sub_mismatch", tok(sub=[URI])), ("status_token_expired_at_capture", tok(exp=1)),
                  ("status_list_malformed", tok(status_list={"bits": 1, "lst": ""})), ("status_list_malformed", tok(status_list={"bits": 1, "lst": "AAAA"})), ("status_list_malformed", tok(status_list={"bits": 1, "lst": "eJw="})),
                  ("status_index_out_of_bounds", tok(status_list={"bits": 8, "lst": _b64u(zlib.compress(b"\0\0\0"))}))]
        passes = [(None, tok(ttl=1)), (None, tok(exp="absent")), (None, tok(iat=0)), (None, tok(dict(h, typ="application/statuslist+jwt"))),
                  (None, tok(status_list={"bits": 8, "lst": _b64u(zlib.compress(b"\0\0\0\x0f"))}))]
        entries, want = [], {}
        for i, (why, t) in enumerate(far + claims + others + passes):
            e = copy.deepcopy(base); e["status_snapshots"][0]["token"] = t
            path = os.path.join(self.d, f"rs{i}.json")
            with open(path, "w", encoding="utf-8") as f:
                json.dump(_rehash(e), f)
            entries.append((str(i), path)); want[str(i)] = (why, t)
        for n, pair in self._both(entries).items():
            for who, r in zip(("py", "js"), pair):
                with self.subTest(n=n, who=who, t=want[n][1][:60]):
                    art = r["artifacts"][0]
                    if want[n][0] is None:
                        self.assertTrue(r["valid"], art)
                    else:
                        self.assertRegex(art.get("error", ""), r"^(Ap2EvidenceError: )?" + want[n][0] + ":")
        for bits, values in ((4, {3: "application_specific", 4: "reserved", 11: "reserved", 12: "application_specific", 15: "application_specific"}),
                             (8, {3: "application_specific", 16: "reserved", 255: "reserved", 13: "application_specific"})):
            for v, state in values.items():
                for r in self._both([("v", self.sm.pack(f"v{bits}_{v}", vals={IDX: v}, bits=bits))])["v"]:
                    self.assertEqual((r["artifacts"][0]["status"]["state"], r["artifacts"][0]["status"]["value"]), (state, v))
        for n, e2 in (("exp_eq", 0), ("exp_gt", 1)):   # exp equal to the capture time has passed
            t0 = ap2._epoch_utc(base["created_utc"])
            e = copy.deepcopy(base); e["status_snapshots"][0]["token"] = tok(exp=t0 + e2)
            path = os.path.join(self.d, n + ".json")
            with open(path, "w", encoding="utf-8") as f:
                json.dump(_rehash(e), f)
            for r in self._both([(n, path)])[n]:
                self.assertEqual(r["valid"], bool(e2))

    def test_a_capture_time_that_is_no_calendar_time(self):
        with open(self.sm.pack("cc"), encoding="utf-8") as f:
            base = json.load(f)
        entries = []
        for n, created in (("ok", base["created_utc"]), ("feb30", "2026-02-30T00:00:00Z"), ("y0", "0000-01-01T00:00:00Z"), ("h24", "2026-01-01T24:00:00Z")):
            for exp in (4102444800, None):
                e = copy.deepcopy(base); e["created_utc"] = created
                p = {"sub": URI, "iat": 1764000000, "status_list": {"bits": 1, "lst": encode({IDX: 1}, 1)}}
                e["status_snapshots"][0]["token"] = _sign_jwt(self.sm.sk, {"alg": "ES256", "typ": "statuslist+jwt"}, p if exp is None else dict(p, exp=exp))
                path = os.path.join(self.d, f"cc_{n}_{exp}.json")
                with open(path, "w", encoding="utf-8") as f:
                    json.dump(_rehash(e), f)
                entries.append((f"{n}_{exp}", path))
        for n, pair in self._both(entries).items():
            for r in pair:
                if n.startswith("ok"):
                    self.assertTrue(r["valid"], n)
                else:
                    self.assertIn("status_capture_time_invalid", r["artifacts"][0].get("error", ""), n)

    def test_the_whole_range_of_iat(self):
        """On Windows datetime.fromtimestamp refuses a time after the year 3000: the two verifiers would have disagreed."""
        for iat, at in ((253402300799, "9999-12-31T23:59:59Z"), (253402300800, None), (0, "1970-01-01T00:00:00Z"), (-1, None),
                        (32536850400, "3001-01-19T22:00:00Z")):
            root = self.sm.m.token(self.sm.sk, "ap2-mandate+sd-jwt", {"vct": "mandate.payment.open.1", "constraints": []},
                                   top={"iss": "u", "iat": 1, "status": {"status_list": {"idx": IDX, "uri": URI}}})
            out = os.path.join(self.d, f"i{iat}.json")
            ap2.build_evidence([{"name": "o", "sd_jwt": root}], out, keys={"o": self.sm.jwk}, status_tokens={"o": self.sm.token(iat=iat)})
            for r in self._both([("i", out)])["i"]:
                self.assertEqual(r["artifacts"][0]["status"]["at"], at)

    def test_the_bound_of_the_decompressed_list(self):
        n = ap2.MAX_STATUS_LIST_BYTES
        entries = []
        root = self.sm.m.token(self.sm.sk, "ap2-mandate+sd-jwt", {"vct": "mandate.payment.open.1", "constraints": []},
                               top={"iss": "u", "iat": 1, "status": {"status_list": {"idx": 8 * n - 1, "uri": URI}}})
        with self.assertRaisesRegex(ap2.Ap2EvidenceError, "status_list_too_large"):
            ap2.build_evidence([{"name": "o", "sd_jwt": root}], os.path.join(self.d, "z.json"), keys={"o": self.sm.jwk},
                               status_tokens={"o": self.sm.token(lst=_b64u(zlib.compress(bytes(n + 1))))})
        out = os.path.join(self.d, "z.json")
        ap2.build_evidence([{"name": "o", "sd_jwt": root}], out, keys={"o": self.sm.jwk}, status_tokens={"o": self.sm.token(lst=_b64u(zlib.compress(bytes(n))))})
        entries.append(("max", out))
        with open(out, encoding="utf-8") as f:
            e = json.load(f)
        e["status_snapshots"][0]["token"] = self.sm.token(lst=_b64u(zlib.compress(bytes(n + 1))))
        p = os.path.join(self.d, "z2.json")
        with open(p, "w", encoding="utf-8") as f:
            json.dump(_rehash(e), f)
        entries.append(("over", p))
        res = self._both(entries)
        for r in res["max"]:
            self.assertEqual(r["artifacts"][0]["status"]["state"], "valid")
        for r in res["over"]:
            self.assertIn("status_list_too_large", r["artifacts"][0]["error"])

    def test_files_given_to_build_are_read_bounded(self):
        big = os.path.join(self.d, "big.jwt")
        with open(big, "wb") as f:
            f.write(b"a" * 1001)
        ok = os.path.join(self.d, "ok.jwt")
        with open(ok, "wb") as f:
            f.write(b"a" * 1000)
        for path, why in ((big, "exceeds 1000 characters"), (ok, "")):
            err = io.StringIO()
            with mock.patch.object(ap2, "MAX_EVIDENCE_BYTES", 1000), contextlib.redirect_stderr(err):
                try:
                    code = ap2._main(["build", os.path.join(self.d, "n.json"), "o=" + path])
                except SystemExit as e:
                    code = e.code
            self.assertEqual(code, 2 if why else 1, err.getvalue())
            self.assertIn(why, err.getvalue())

        class Spy:
            def __init__(self, f):
                self.f, self.asked = f, []

            def fileno(self):
                return self.f.fileno()

            def read(self, n):
                self.asked.append(n)
                return self.f.read(n)
        with open(ok, "rb") as f:
            spy = Spy(f)
            self.assertEqual(ap2._read_bounded(spy, 64 << 20), b"a" * 1000)
        self.assertEqual(spy.asked[0], 1001)   # its size, not the bound: f.read(limit + 1) reserves 64 MiB
        with open(big, "rb") as f:
            self.assertEqual(len(ap2._read_bounded(f, 1000)), 1001)

        class OneByte(Spy):   # a file that gives less than was asked is read on until one byte past the bound
            def read(self, n):
                return self.f.read(min(n, 1))
        with open(big, "rb") as f:
            self.assertEqual(len(ap2._read_bounded(OneByte(f), 10)), 11)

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
        for k in ("artifact", "uri", "idx", "token", "key", "captured"):
            put("without-" + k, lambda e, k=k: sn(e).pop(k))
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

    def test_a_stream_that_is_not_whole_and_an_empty_uri_in_both(self):
        """SPEC §2.3: `lst` is ONE whole ZLIB stream — cut short or followed by other bytes it is `status_list_malformed`
        in both verifiers; a token that is not ASCII has one reason and one text in both; a claim whose `uri` is the empty
        string is `claim_malformed` in both."""
        base_path = self.sm.pack("ws")
        with open(base_path, encoding="utf-8") as f:
            base = json.load(f)
        raw = zlib.compress(bytes([1 << IDX]) + bytes(63), 9)
        h, p = {"alg": "ES256", "typ": "statuslist+jwt"}, {"sub": URI, "iat": 1764000000, "exp": 4102444800}
        lists = {"whole": raw, "cut1": raw[:-1], "cut2": raw[:-2], "cut4": raw[:-4], "cut5": raw[:-5], "tail1": raw + b"\0",
                 "tail-stream": raw + raw}
        toks = {n: _sign_jwt(self.sm.sk, h, dict(p, status_list={"bits": 1, "lst": _b64u(r)})) for n, r in lists.items()}
        toks["not-ascii"] = toks["whole"] + "\u00e9"
        entries = []
        for n, t in toks.items():
            e = copy.deepcopy(base); e["status_snapshots"][0]["token"] = t
            path = os.path.join(self.d, "ws-" + n + ".json")
            with open(path, "w", encoding="utf-8") as f:
                json.dump(_rehash(e), f)
            entries.append((n, path))
        for n, (py, js) in self._both(entries).items():
            for who, r in (("py", py), ("js", js)):
                with self.subTest(n=n, who=who):
                    art = r["artifacts"][0]
                    if n == "whole":
                        self.assertTrue(r["valid"], art); self.assertEqual(art["status"]["state"], "invalid")
                    else:
                        self.assertFalse(r["valid"])
                        self.assertRegex(art.get("error", ""), r"^(Ap2EvidenceError: )?" + ("status_token_malformed" if n == "not-ascii" else "status_list_malformed") + ":")
            if n == "not-ascii":
                strip = lambda r: r["artifacts"][0]["error"].replace("Ap2EvidenceError: ", "")  # noqa: E731
                self.assertEqual(strip(py), strip(js))
        for py_js in self._both([("nouri", self.sm.pack("nouri", status={"status_list": {"idx": IDX, "uri": ""}}))]).values():
            for r in py_js:
                self.assertTrue(r["valid"]); self.assertEqual(r["artifacts"][0]["status"], {"state": "claim_malformed"})

    def test_other_mechanism_and_malformed_claim_are_reported_not_refused(self):
        entries = [("other", self.sm.pack("other", status={"other_mechanism": {}})), ("bad", self.sm.pack("bad", status="x")),
                   ("badidx", self.sm.pack("badidx", status={"status_list": {"idx": -1, "uri": URI}}))]
        for py_js in self._both([("idx0", self.sm.pack("idx0", status={"status_list": {"idx": 0, "uri": URI}}))]).values():   # 0 is an index
            for r in py_js:
                self.assertEqual(r["artifacts"][0]["status"], {"state": "not_captured", "uri": URI, "idx": 0})
        for n, (py, js) in self._both(entries).items():
            for r in (py, js):
                self.assertTrue(r["valid"])
                self.assertEqual(r["artifacts"][0]["status"], {"state": "mechanism_not_supported" if n == "other" else "claim_malformed"})


if __name__ == "__main__":
    unittest.main()
