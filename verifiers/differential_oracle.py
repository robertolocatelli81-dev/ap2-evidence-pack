#!/usr/bin/env python3
"""Differential oracle over the ap2-evidence-pack verifiers: the Python reference (`ap2_evidence.py verify`) and the
independent Node verifier (`verifiers/js/ap2-verify.mjs`) must give the same (valid, digest_ok, bindings_ok, producer_ok,
pq_protected, rfc3161_verified, policy_ok) on every case: the shipped conformance vectors under their declared policy,
hostile files that a lenient verifier would accept (every one carries a digest recomputed the way that verifier would),
and a CLI-grammar table (usage exit 2, no verdict, in both). Exit 1 on any disagreement. 1.1.0 (2026-09-22): the cases
were measured red on the 1.0.2 reference first (see README)."""
import base64, copy, glob, hashlib, json, os, shutil, subprocess, sys, tempfile

if __name__ == "__main__" and not os.environ.get("PYTHONIOENCODING"):   # 1.11.0: UTF-8 output on every system, as the receipts (Windows
    for _s in (sys.stdout, sys.stderr):       # gives a pipe the ANSI code page: "§" was 0xA7, undecodable by the caller)
        if hasattr(_s, "reconfigure"):
            _s.reconfigure(encoding="utf-8")

try:
    import resource
except ImportError:   # non-POSIX: the file-object cases then run without a per-child memory bound
    resource = None
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from ap2_nucleo.programs import which_absolute  # noqa: E402

NODE = which_absolute("node")   # never the current folder (Windows: shutil.which looks there first); None: main() stops

HERE = os.path.dirname(os.path.abspath(__file__)); ROOT = os.path.dirname(HERE)
# positive control: point either verifier at an OLDER checkout (git worktree) — the cases must turn red there
PY = [sys.executable, "-B", os.path.join(os.environ.get("AP2_ORACLE_PY_ROOT", ROOT), "ap2_evidence.py"), "verify"]
JS = [NODE, os.environ.get("AP2_ORACLE_JS", os.path.join(HERE, "js", "ap2-verify.mjs"))]
# r5: the ELEVEN normative fields of SPEC §6, not the seven of 1.1.0 r1 — `producer_present`, `producer_trusted`,
# `rfc3161_claimed` and `self_asserted_only` were never compared on the hostile files, and one of them (the sorted
# `provenance_classes` behind self_asserted_only) really did diverge (code point vs UTF-16 code unit).
# r10: `granted`/`imprint_ok` and the x5c leaf identity are compared too — the reference asserted `granted: false` on a
# truncated token whose status it had read as granted, and the two verifiers rendered the same DN in different encodings
# (RFC 4514 vs OpenSSL multi-line) with the JS one missing the validity a §6.7 MUST requires: none of it was visible here.
KEYS = ("valid", "digest_ok", "bindings_ok", "producer_present", "producer_ok", "producer_trusted", "pq_protected",
        "rfc3161_claimed", "rfc3161_verified", "rfc3161_granted", "rfc3161_imprint_ok", "rfc3161_gen_time",
        "policy_ok", "self_asserted_only", "chain_verified", "provenance_classes",
        "anchors_verified", "refused", "anchors", "x5c_leaves")   # 1.5.0: anchors_verified (normative), the refusal text, each anchor's facts


def _load(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def _write(path, data):
    with open(path, "wb") as fh:
        fh.write(data)


def canon(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def rehash(ev, canon_fn=canon):
    e2 = {k: v for k, v in ev.items() if k not in ("evidence_digest_sha256", "rfc3161_timestamp", "producer_signatures")}
    ev = dict(ev); ev["evidence_digest_sha256"] = hashlib.sha256(canon_fn(e2)).hexdigest(); ev.pop("producer_signatures", None); return ev


def _der(tag, body):
    n = len(body); lb = bytes([n]) if n < 128 else bytes([0x82, n >> 8, n & 0xFF]); return bytes([tag]) + lb + body


def _forged_tsr(digest, extra_tst=b""):
    tst = _der(0x30, _der(0x02, b"\x01") + _der(0x06, bytes.fromhex("2a03")) + _der(0x30, _der(0x30, _der(0x06, bytes.fromhex("608648016503040201"))) + _der(0x04, digest)) + _der(0x02, b"\x01") + _der(0x18, b"20260922100000Z") + extra_tst)
    eci = _der(0x30, _der(0x06, bytes.fromhex("2a864886f70d010904")) + _der(0xA0, _der(0x04, tst)))
    sd = _der(0x30, _der(0x02, b"\x03") + _der(0x31, b"") + eci + _der(0x31, b""))
    return _der(0x30, _der(0x30, _der(0x02, b"\x00")) + _der(0x30, _der(0x06, bytes.fromhex("2a864886f70d010702")) + _der(0xA0, sd)))


# Declared divergence: TSA signature/chain verification needs openssl (Python only); the JS verifier reports tsa_verified null
# and under --require-anchor --tsa-cert does NOT pass (policy_ok false) — the same verdict, one different field.
# NB: the gen_time below is the probe TSA token's own genTime — regenerating the anchor vectors changes it and this
# declaration must be updated with them (the run then reports the mismatch instead of silently passing).
# the cases that must PASS: they prove the bench can tell green from red (never hostile files)
POSITIVE_CONTROLS = frozenset({"non-ascii-subject-rehashed", "kb-no-cnf-sd-hash-right", "fresh-pack-control-valid", "must-created_utc-ok", "file-exactly-at-the-bound",
                               "nb-valid",   # 1.8.0: the not_before pack built by the reference
                               "chain-valid", "chain-require-binding-met", "chain-3hop-valid", "chain-built-by-1.8.0", "chain-over-binding-not-recorded"})   # 1.9.0: AP2 chains built by the reference
MAX_EVIDENCE_BYTES = 64 << 20
# 25/09/2026 — what a verifier must refuse BEFORE reading it, with a DECLARED reason that both must give: agreement alone is
# not enough (a FIFO blocked both verifiers and a symlink to /dev/zero exhausted memory in both: they "agreed").
# Each row runs with a timeout and, where the OS allows, a per-child RLIMIT_DATA, so a regression is a red row, never a
# hung oracle or a host out of memory.
REFUSALS = {"file-fifo": "not a regular file", "file-devzero-symlink": "not a regular file", "file-directory": "not a regular file",
            "file-one-byte-over-the-bound": "exceeds"}
HAZARD_TIMEOUT, HAZARD_MEM = 20, 1500 << 20

_LEAF_CA = _LEAF_SELF = _LEAF_MIX = None   # the x5c leaves are freshly generated each run: the declaration ignores that one field

DECLARED = {
    # The four declared divergences all have ONE cause: chain and TSA validation run `openssl` and are therefore the
    # reference's alone — the JS verifier reports `chain_verified: null` / `tsa_verified: null` and never clears a flag or
    # passes a policy on their strength. NB the gen_time below is the probe TSA token's own genTime: regenerating the
    # anchor vectors changes it and this declaration must be updated with them (the run then reports the mismatch).
    # 1.5.0: the same cause on `anchors` — two TSA-verified anchors in the reference, none counted in JS under --tsa-cert
    "vector-anchors_two_valid-tsa-cert-bundle": {
        "py": (True, True, True, True, True, None, True, True, True, True, True, "20260922175855Z", True, True, None, ("jwk_header",), 2, None,
               (("rfc3161", True, True, True, "20261011172954Z"),), ()),
        "js": (False, True, True, True, True, None, True, True, True, True, True, "20260922175855Z", False, True, None, ("jwk_header",), 0, None,
               (("rfc3161", True, True, True, "20261011172954Z"),), ())},
    "vector-anchors_two_valid-tsa-cert-one": {
        "py": (False, True, True, True, True, None, True, True, True, True, True, "20260922175855Z", False, True, None, ("jwk_header",), 1, None,
               (("rfc3161", True, True, True, "20261011172954Z"),), ()),
        "js": (False, True, True, True, True, None, True, True, True, True, True, "20260922175855Z", False, True, None, ("jwk_header",), 0, None,
               (("rfc3161", True, True, True, "20261011172954Z"),), ())},
    "vector-anchor_valid-tsa-cert": {
        "py": (True, True, True, True, True, None, True, True, True, True, True, "20260922175855Z", True, True, None, ("jwk_header",), 1, None, (), ()),
        "js": (False, True, True, True, True, None, True, True, True, True, True, "20260922175855Z", False, True, None, ("jwk_header",), 0, None, (), ())},
    "x5c-ca-issued-with-trust-anchor": {
        "py": (True, True, True, False, None, None, False, False, None, None, None, None, True, False, True, ("x5c_header",), 0, None, (), _LEAF_CA),
        "js": (True, True, True, False, None, None, False, False, None, None, None, None, True, True, None, ("x5c_header",), 0, None, (), _LEAF_CA)},
    "mixed-self-asserted-mandate-plus-chained-artifact": {
        "py": (True, True, True, False, None, None, False, False, None, None, None, None, True, True, True, ("jwk_header", "x5c_header"), 0, None, (), _LEAF_MIX),
        "js": (True, True, True, False, None, None, False, False, None, None, None, None, True, True, None, ("jwk_header", "x5c_header"), 0, None, (), _LEAF_MIX)},
    "x5c-self-signed-with-trust-anchor": {
        "py": (True, True, True, False, None, None, False, False, None, None, None, None, True, True, False, ("x5c_header",), 0, None, (), _LEAF_SELF),
        "js": (True, True, True, False, None, None, False, False, None, None, None, None, True, True, None, ("x5c_header",), 0, None, (), _LEAF_SELF)}}


# 1.6.0 — SPEC §6.9: the same one cause in the new fields. Under --tsa-cert the JS verifier states time_anchor
# not_evaluated/instrument_failure (it cannot check a TSA signature) where the reference states verified or tsa_invalid, and
# so names the policy it then fails; under --trust-anchor the JS verifier is a usage error (exit 2, no receipt: a flag that
# would do nothing is refused), so only the reference's verdict is declared. Measured 2026-10-18 and frozen here.
_SC, _HB = ("sealed_content", "verified", ()), ("holder_binding", "not_evaluated", ("not_present",))
_P2, _I2 = ("producer_signature", "not_evaluated", ("self_asserted", "self_asserted")), ("issuer_identity", "not_evaluated", ("self_asserted", "self_asserted"))
_NP = lambda s: (s, "not_evaluated", ("not_present",))  # noqa: E731
_ADM = ("admitted", None)
DECLARED_160 = {
    "vector-anchors_two_valid-tsa-cert-bundle": {
        "py_new": _ADM + ((_SC, _HB, ("time_anchor", "verified", ()), _P2, _I2), (True, ()), True),
        "js_new": _ADM + ((_SC, _HB, ("time_anchor", "not_evaluated", ("instrument_failure", "instrument_failure")), _P2, _I2), (False, ("min_anchors",)), True)},
    "vector-anchors_two_valid-tsa-cert-one": {
        "py_new": _ADM + ((_SC, _HB, ("time_anchor", "not_evaluated", ("tsa_invalid",)), _P2, _I2), (False, ("min_anchors",)), True),
        "js_new": _ADM + ((_SC, _HB, ("time_anchor", "not_evaluated", ("instrument_failure", "instrument_failure")), _P2, _I2), (False, ("min_anchors",)), True)},
    "vector-anchor_valid-tsa-cert": {
        "py_new": _ADM + ((_SC, _HB, ("time_anchor", "verified", ()), _P2, _I2), (True, ()), True),
        "js_new": _ADM + ((_SC, _HB, ("time_anchor", "not_evaluated", ("instrument_failure",)), _P2, _I2), (False, ("require_anchor",)), True)},
    "x5c-ca-issued-with-trust-anchor": {"js": "USAGE",
        "py_new": _ADM + ((_SC, _HB, _NP("time_anchor"), _NP("producer_signature"), ("issuer_identity", "verified", ("ca_certified",))), (True, ()), True)},
    "mixed-self-asserted-mandate-plus-chained-artifact": {"js": "USAGE",
        "py_new": _ADM + ((_SC, _HB, _NP("time_anchor"), _NP("producer_signature"), ("issuer_identity", "not_evaluated", ("self_asserted",))), (True, ()), True)},
    "x5c-self-signed-with-trust-anchor": {"js": "USAGE",
        "py_new": _ADM + ((_SC, _HB, _NP("time_anchor"), _NP("producer_signature"), ("issuer_identity", "not_evaluated", ("chain_unresolved",))), (True, ()), True)}}
for _k, _v in DECLARED_160.items():
    DECLARED[_k].update(_v)
_FORGED = (False, True, True, True, True, None, True, True, True, True, True, "20260922100000Z", False, True, None, ("jwk_header",), 0, None, (), ())
DECLARED["tsr-self-forged-tsa-cert"] = {   # 1.6.0: agreed on every 1.5.x field; the reference names the TSA failure, JS its incapacity
    "py": _FORGED, "js": _FORGED,
    "py_new": _ADM + ((_SC, _HB, ("time_anchor", "not_evaluated", ("tsa_invalid",)), _P2, _I2), (False, ("require_anchor",)), True),
    "js_new": _ADM + ((_SC, _HB, ("time_anchor", "not_evaluated", ("instrument_failure",)), _P2, _I2), (False, ("require_anchor",)), True)}


def _matches_declared(name, py, js):
    """A declared divergence matches when every compared field agrees with the declaration, except the freshly generated
    x5c leaf identity (new keys each run) — which must still be IDENTICAL between the two verifiers."""
    d = DECLARED[name]
    n = 20 + len(d["py_new"])   # 1.7.2: the fields after the declared ones (the option and the literals read) are not part of
    # a declaration: they must agree between the two verifiers, and without the option they are (None, (None, ...)).
    if d["js"] == "USAGE":   # 1.6.0: JS refuses --trust-anchor (usage, exit 2): only the reference's verdict is declared
        return js == ("USAGE",) and py[:19] == d["py"][:19] and py[20:n] == d["py_new"] and py[n] is None and all(x is None for x in py[n + 1])
    if py[19] != js[19] or py[n:] != js[n:]:
        return False
    return py[:19] == d["py"][:19] and js[:19] == d["js"][:19] and py[20:n] == d["py_new"] and js[20:n] == d["js_new"]


_POLICY_KNOWN = {"trusted_producer_keys", "require_producer", "require_pq", "require_anchor", "min_anchors",
                 "trust_set_complete", "tsa_cert", "trust_anchor", "accept_integral_floats"}   # SPEC §7: the closed list


def flags_for(policy, vdir=None):
    unknown = set(policy) - _POLICY_KNOWN   # 1.7.2: a policy key this oracle does not pass on is an error, not silence
    if unknown:
        raise ValueError(f"policy keys the oracle does not know: {sorted(unknown)}")
    fl = []
    for alg, keys in (policy.get("trusted_producer_keys") or {}).items():
        for k in ([keys] if isinstance(keys, str) else keys):
            fl += ["--trusted-producer-key", f"{alg}={k}"]
    for name in ("require_producer", "require_pq", "require_anchor"):
        if policy.get(name):
            fl.append("--" + name.replace("_", "-"))
    if "min_anchors" in policy:   # 1.5.0 — SPEC §3.3
        fl += ["--min-anchors", str(policy["min_anchors"])]
    if policy.get("trust_set_complete"):   # 1.6.0 — SPEC §6.9
        fl.append("--trust-set-complete")
    if policy.get("accept_integral_floats"):   # 1.7.2 — SPEC §3.1
        fl.append("--accept-integral-floats")
    for k in ("tsa_cert", "trust_anchor"):   # 1.6.0: files of the vector set
        if k in policy:
            fl += ["--" + k.replace("_", "-"), os.path.join(vdir, policy[k])]
    return fl


def openssl_vector_divergence(policy, py, js):
    """1.6.0: the declared divergence of a VECTOR whose policy needs openssl (the reference's alone), stated as a rule, not a
    frozen tuple — under trust_anchor the JS verifier is a usage error; under tsa_cert it states time_anchor
    not_evaluated/instrument_failure (one reason per token) and so may count fewer anchors and miss the anchor policy:
    every other compared field must be equal. (The reference's own verdict on these vectors is checked by the conformance
    runner against the expected file.)"""
    if "trust_anchor" in policy:
        return js == ("USAGE",) and isinstance(py[0], bool)
    if "tsa_cert" not in policy or len(js) != len(py) or js[20] != py[20] or js[21] != py[21]:
        return False
    sj, sp = dict((k, (a, b)) for k, a, b in js[22]), dict((k, (a, b)) for k, a, b in py[22])
    if any(sj[k] != sp[k] for k in sp if k != "time_anchor"):
        return False
    st, reasons = sj["time_anchor"]
    if st != "not_evaluated" or not reasons or set(reasons) != {"instrument_failure"}:
        return False
    loose = {0, 12, 16}   # valid, policy_ok, anchors_verified: what the uncounted anchors change
    return all(py[i] == js[i] for i in range(20) if i not in loose) and py[24] == js[24]


def _refused_key(text):
    """The refusal text is compared EXACTLY where the SPEC fixes it — the closed-schema refusals of §9.1 and the anchors
    refusals of §3.3 (`<object>: unknown key "x" (SPEC §9.1)` …); elsewhere (profile parse errors: UTF-8, floats, depth)
    the SPEC fixes only that the file is refused, and the two verifiers word it differently (measured 2026-10-11, 9 files,
    same verdict), so only the presence of a refusal is compared."""
    if text is None:
        return None
    return text if ("(SPEC §9.1)" in text or "(SPEC §3.3)" in text) else "<refused>"


def _sdjwt_error(text):
    """1.8.1: the name an SD-JWT grammar refusal carries first (SPEC §6 step 2), the same in both verifiers; "error" otherwise"""
    import re
    m = re.match(r"(?:Ap2EvidenceError: )?(sd_jwt_[a-z_]+|sd_hash_mismatch):", str(text))
    return m.group(1) if m else "error"


def _chain_error(text):
    """1.9.0 — SPEC §2.1: the name of a chain error (the token before the first ':'), or "other"."""
    head = text.split(":", 1)[0] if isinstance(text, str) else ""
    return head if head.startswith("chain_") else ("chain_from" if isinstance(text, str) and "chain_from" in text else
                                                    "chain_cnf_key" if isinstance(text, str) and "provenance_class chain_cnf" in text else "other")


def _reason_head(text):
    """1.12.0: the reason a 1.12.0 artifact error names first (SPEC §2.2, ...), the same in both verifiers; "other" otherwise"""
    import re
    m = re.match(r"(?:Ap2EvidenceError: )?([a-z][a-z0-9_]*):", str(text))
    return m.group(1) if m and m.group(1) in V112_REASONS else ("mandate_type_member" if "mandate_type must be" in str(text) else "other")


V112_REASONS = ("vct_form_unsupported", "vct_missing", "vct_mismatch", "mandate_type_chain", "status_reference_mismatch",
                "status_token_malformed", "status_token_crit", "status_token_header", "status_token_signature_invalid",
                "status_token_sub_mismatch", "status_token_claims", "status_token_expired_at_capture", "status_list_malformed",
                "status_list_too_large", "status_index_out_of_bounds", "status_snapshot_without_status_list", "status_capture_time_invalid",
                "status_key_malformed", "issuer_key_alg_mismatch", "issuer_key_private", "issuer_key_malformed", "issuer_mldsa_key_source",
                "issuer_mldsa_backend_absent", "issuer_alg_not_es256")
V112_PREFIXES = ("mt-", "rr-", "chain-", "st-", "ml-")


def run(cmd, path, flags):
    out = None
    try:
        out = subprocess.run(list(cmd) + [path] + flags, capture_output=True, text=True, timeout=120, encoding="utf-8")
        r = json.loads(out.stdout); prod = r.get("producer_signatures") or {}; ts = r.get("rfc3161") or {}
        leaves = tuple(tuple((a.get("x5c_leaf") or {}).get(f) for f in ("subject", "issuer", "serial", "not_valid_before", "not_valid_after", "sha256"))
                       + (json.dumps((a.get("x5c_leaf") or {}).get("key_purpose"), sort_keys=True),)   # 1.10.0 — SPEC §6 step 7
                       for a in (r.get("artifacts") or []) if a.get("x5c_leaf"))   # identity only: chain_verified is the declared divergence, compared at top level
        st = r.get("states")   # 1.6.0 — SPEC §6.9: admission, refusal_class, every subject's state and reasons (not `detail`, free text), policy
        new = (r.get("admission"), r.get("refusal_class"),
               None if st is None else tuple((k, v.get("state"), tuple(v.get("reasons") or ())) for k, v in st.items()),
               None if r.get("policy") is None else (r["policy"].get("met"), tuple(r["policy"].get("unmet") or ())), "ok" in prod,
               r.get("accept_integral_floats"),   # 1.7.2 — SPEC §3.1: the option, and the literals each artifact had read that way
               tuple(tuple(a["integral_literals_read"]) if "integral_literals_read" in a else None for a in (r.get("artifacts") or [])),
               # 1.7.3 — SPEC §9.2: each artifact's ignored names (key_material included), or that it is an error
               tuple("error" if "error" in a else json.dumps(a.get("ignored"), sort_keys=True) for a in (r.get("artifacts") or [])),
               # 1.8.0 — SPEC §12.3: the whole not_before receipt (checks, window, covers, payee, state), or None
               json.dumps(r.get("not_before"), sort_keys=True),
               # 1.8.1 — SPEC §6 step 2, §9.2: each artifact's KB-JWT receipt (sd_hash_ok without cnf.jwk included), or the
               # name of its SD-JWT grammar error (RFC 9901 §4), or that it is another error
               tuple(_sdjwt_error(a["error"]) if "error" in a else json.dumps(a.get("kb_jwt"), sort_keys=True)
                     for a in (r.get("artifacts") or [])),
               # 1.9.0 — SPEC §2.1, §6.9: each artifact's chain_hop (binding, terminal, from) or the name of its chain error,
               # and the pairs a require_binding policy did not find
               tuple(_chain_error(a["error"]) if "error" in a else json.dumps(a.get("chain_hop"), sort_keys=True)
                     for a in (r.get("artifacts") or [])),
               json.dumps((r.get("policy") or {}).get("require_binding_missing")),
               json.dumps(r.get("bindings_not_recorded"), sort_keys=True),   # 1.9.0 — SPEC §4: found over the issuer JWT, not recorded
               # 1.12.0 — SPEC §2.2: each artifact's checked mandate_type, or the reason of its error
               tuple(_reason_head(a["error"]) if "error" in a else a.get("mandate_type") for a in (r.get("artifacts") or [])),
               json.dumps(r.get("ucp_binding"), sort_keys=True),   # 1.15.0 — SPEC §16
               json.dumps(r.get("receipt_references"), sort_keys=True),   # 1.12.0 — SPEC §4.1: both definitions of `reference`
               # 1.12.0 — SPEC §2.3: each artifact's status at the snapshot's time (or not captured), or the reason of its error
               tuple(_reason_head(a["error"]) if "error" in a else json.dumps(a.get("status"), sort_keys=True) for a in (r.get("artifacts") or [])))
        return (r.get("valid"), r.get("digest_ok"), r.get("bindings_ok"), prod.get("present"), prod.get("ok"), prod.get("trusted"),
                r.get("pq_protected"), ts.get("claimed"), ts.get("verified"), ts.get("granted"), ts.get("imprint_ok"), ts.get("gen_time"),
                r.get("policy_ok"), r.get("self_asserted_only"), r.get("chain_verified"), tuple(r.get("provenance_classes") or ()),
                r.get("anchors_verified"), _refused_key(r.get("refused")),
                tuple((a.get("mechanism"), a.get("verified"), a.get("granted"), a.get("imprint_ok"), a.get("gen_time")) for a in (r.get("anchors") or [])),
                leaves) + new
    except Exception:  # noqa: BLE001
        if out is not None and out.returncode == 2 and out.stdout == "":   # 1.6.0: a usage error (JS --trust-anchor), named as such
            return ("USAGE",)
        return ("NONJSON/CRASH:" + os.path.basename(cmd[-1] if cmd[-1] != "verify" else cmd[-2]),) * len(KEYS)   # distinct per verifier: two crashes never agree


def _limit_memory():
    resource.setrlimit(resource.RLIMIT_DATA, (HAZARD_MEM, HAZARD_MEM))


def refusal_of(cmd, path):
    """The `refused` reason of one verifier on a file-object case: BLOCKED on timeout, CRASH:<exit> without a JSON receipt."""
    try:
        # Linux: RLIMIT_DATA; macOS refuses to set it (1.11.0, CI run of 2026-11-24): the children's peak resident size is
        # checked after the run instead; Windows has no resource module
        linux = resource is not None and sys.platform.startswith("linux")
        out = subprocess.run(list(cmd) + [path], capture_output=True, text=True, timeout=HAZARD_TIMEOUT,
                             preexec_fn=_limit_memory if linux else None, encoding="utf-8")
    except subprocess.TimeoutExpired:
        return "BLOCKED"
    if resource is not None and sys.platform == "darwin" and resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss >= HAZARD_MEM:
        return "MEMORY"
    try:
        r = json.loads(out.stdout)
    except ValueError:
        return f"CRASH:{out.returncode}"
    return "valid" if r.get("valid") else str(r.get("refused"))


OPENSSL_VECTORS = {}   # 1.6.0: vector cases whose policy needs openssl, filled by build_cases



class _Keep:
    """Holds what _ap2_platform.fifo asks to clean up (the named pipe's listening handles on Windows) until this process
    ends, which closes them: the pipe must stay listening for both verifiers."""
    held = []

    def addCleanup(self, fn, *args):
        _Keep.held.append((fn, args))

def build_cases(d):
    cases = {}
    vdir = os.path.join(ROOT, "spec", "vectors", "ap2")
    for exp_path in sorted(glob.glob(os.path.join(vdir, "*.expected.json"))):
        exp = _load(exp_path); name = exp["vector"]
        cases["vector-" + name] = (os.path.join(vdir, name + ".json"), flags_for(exp.get("policy", {}), vdir))
        if "tsa_cert" in exp.get("policy", {}) or "trust_anchor" in exp.get("policy", {}):
            OPENSSL_VECTORS["vector-" + name] = exp["policy"]
    with open(os.path.join(vdir, "valid_signed.json"), encoding="utf-8") as fh:
        base_text = fh.read()
    base = json.loads(base_text)
    def w(name, data):
        p = os.path.join(d, name + ".json"); _write(p, data if isinstance(data, bytes) else data.encode("utf-8")); return p
    # 1.1.0 profile cases: each hostile file carries the digest a lenient verifier would recompute, so the profile rule decides
    # r2: `__proto__` as an ORDINARY key, digest recomputed with it — a verifier whose parser drops or pollutes it recomputes a
    # different digest (the 1.1.0 r1 case kept the old digest, so every verifier answered digest_ok False and the case could not fail)
    e = {"__proto__": {"evil": 1}}; e.update(base); cases["proto-key-rehashed"] = (w("proto", json.dumps(rehash(e))), [])
    ev = rehash(dict(base, subject="x�")); cases["raw-byte-hashed-as-fffd"] = (w("fffd", json.dumps(ev, ensure_ascii=False).encode("utf-8").replace("�".encode("utf-8"), b"\xff", 1)), [])
    cases["non-ascii-subject-rehashed"] = (w("nonascii", json.dumps(rehash(dict(base, subject="café ≥ 1 😀")), ensure_ascii=False)), [])   # in profile: PASS both
    cases["float-1.0-rehashed"] = (w("float", json.dumps(rehash(dict(base, extra=1.0)))), [])
    cases["int-2^53+1-rehashed"] = (w("bigint", json.dumps(rehash(dict(base, extra=9007199254740993)))), [])
    cases["deep-100000"] = (w("deep", "[" * 100000), [])
    cases["nan-constant"] = (w("nan", base_text.replace('"created_utc"', '"x": NaN, "created_utc"', 1)), [])
    lone = dict(base, subject="\ud800"); e2 = {k: v for k, v in lone.items() if k not in ("evidence_digest_sha256", "rfc3161_timestamp", "producer_signatures")}
    lone["evidence_digest_sha256"] = hashlib.sha256(json.dumps(e2, sort_keys=True, separators=(",", ":")).encode("utf-8", "surrogatepass")).hexdigest(); lone.pop("producer_signatures", None)
    cases["lone-surrogate-rehashed"] = (w("lone", json.dumps(lone)), [])
    dup = rehash(base); txt = json.dumps(dup); cases["dup-key-same-value"] = (w("dup", txt[:-1] + ',"subject":' + json.dumps(dup["subject"]) + "}"), [])
    cases["digest-uppercase"] = (w("upper", json.dumps(dict(base, evidence_digest_sha256=base["evidence_digest_sha256"].upper()))), [])
    cases["artifacts-empty"] = (w("empty", json.dumps(rehash(dict(base, artifacts=[], bindings=[])))), [])
    cases["bom-prefixed"] = (w("bom", "﻿" + base_text), [])
    cases["not-an-object"] = (w("list", "[1]"), [])
    # SD-JWT segment shapes on the BINDER artifact (`cart`, index 1 — mutating the bound `intent` would flip bindings_ok for
    # every verifier and hide the base64url rule, review r1); digest recomputed so only the artifact layer decides
    binder = next(i for i, a in enumerate(base["artifacts"]) if a["name"] == "cart")
    c = base["artifacts"][binder]["sd_jwt_compact"]; parts = c.split("~"); h, p_, s_ = parts[0].split(".")
    for nm, sig in (("sig-b64url-space", s_[:10] + " " + s_[10:]), ("sig-b64url-padded", s_ + "=="), ("sig-b64url-plus", s_.replace("-", "+", 1) if "-" in s_ else s_[:-1] + "+")):
        e = copy.deepcopy(base); pp = parts[:]; pp[0] = ".".join([h, p_, sig]); e["artifacts"][binder]["sd_jwt_compact"] = "~".join(pp); cases[nm] = (w(nm, json.dumps(rehash(e))), [])
    # 1.8.1 — SPEC §6 step 2 (RFC 9901 §4): the grammar of the binder's compact serialization, digest recomputed
    for nm, cc in (("sdjwt-no-trailing-tilde", c[:-1] if c.endswith("~") else c), ("sdjwt-no-separator", parts[0]),
                   ("sdjwt-empty-component", parts[0] + "~~" + "~".join(parts[1:])),
                   ("sdjwt-final-two-segments", c + "a.b"), ("sdjwt-final-four-segments", c + "a.b.c.d")):
        e = copy.deepcopy(base); e["artifacts"][binder]["sd_jwt_compact"] = cc; cases[nm] = (w(nm, json.dumps(rehash(e))), [])
    # 1.8.1 — SPEC §9.2: a KB-JWT without cnf.jwk whose sd_hash commits to another presentation (its signature is not
    # checked without the key, so the payload is changed in place); both verifiers: that artifact's error, sd_hash_mismatch
    hk = _load(os.path.join(vdir, "holder_key_unknown.json")); hc = hk["artifacts"][0]["sd_jwt_compact"]
    pres, kbj = hc.rsplit("~", 1); kh, kp, ks = kbj.split(".")
    kpay = json.loads(base64.urlsafe_b64decode(kp + "=" * (-len(kp) % 4)))
    for nm, sh in (("kb-no-cnf-sd-hash-right", kpay["sd_hash"]),
                   ("kb-no-cnf-sd-hash-wrong", base64.urlsafe_b64encode(hashlib.sha256(b"another~").digest()).decode().rstrip("="))):
        np_ = base64.urlsafe_b64encode(json.dumps(dict(kpay, sd_hash=sh), separators=(",", ":")).encode()).decode().rstrip("=")
        e = copy.deepcopy(hk); e["artifacts"][0]["sd_jwt_compact"] = pres + "~" + ".".join([kh, np_, ks])
        cases[nm] = (w(nm, json.dumps(rehash(e))), [])
    # review r1: top-level field SHAPES (Python raised TypeError/AttributeError; JS answered), empty producer block, lenient
    # tsr_b64 / JWK coordinates, deep JWT header, non-object payload, trailing NBSP on the compact serialization
    for nm, mut in (("artifacts-null", lambda e: e.__setitem__("artifacts", None)), ("artifacts-string", lambda e: e.__setitem__("artifacts", "x")),
                    ("artifacts-list-of-null", lambda e: e.__setitem__("artifacts", [None])), ("key-null", lambda e: e["artifacts"][0].__setitem__("key", None)),
                    ("jwk-list", lambda e: e["artifacts"][0]["key"].__setitem__("jwk", [1])), ("rfc3161-null", lambda e: e.__setitem__("rfc3161_timestamp", None)),
                    ("rfc3161-string", lambda e: e.__setitem__("rfc3161_timestamp", "x")), ("producer-string", lambda e: e.__setitem__("producer_signatures", "x")),
                    ("producer-empty-object", lambda e: e.__setitem__("producer_signatures", {})), ("producer-list", lambda e: e.__setitem__("producer_signatures", [])),
                    ("producer-signatures-list-of-null", lambda e: e.__setitem__("producer_signatures", {"signatures": [None]}))):
        e = copy.deepcopy(base); mut(e); cases[nm] = (w(nm, json.dumps(e)), [])
    e = copy.deepcopy(base); e["bindings"] = None; cases["bindings-null-rehashed"] = (w("bnull", json.dumps(rehash(e))), [])
    # r6: these two used to swap a segment WITHOUT re-signing, so both verifiers failed on the signature and the shape rule
    # they are named after was never reached (that is how the JS shape check survived round 5 commented out). Now signed.
    sk6, n6 = _fresh_key()
    e = _fresh_pack(base, sk6, n6, '{"alg":"ES256","typ":"ap2-mandate+sd-jwt"}', '["not","an","object"]', ["not", "an", "object"])
    for a in e["artifacts"]: a["key"].pop("provenance_class", None)
    cases["payload-array-signed-rehashed"] = (w("parr", json.dumps(rehash(e))), [])
    e = _fresh_pack(base, sk6, n6, '{"alg":"ES256","typ":"ap2-mandate+sd-jwt"}', '"a string payload"', "a string payload")
    for a in e["artifacts"]: a["key"].pop("provenance_class", None)
    cases["payload-string-signed-rehashed"] = (w("pstr2", json.dumps(rehash(e))), [])
    deep_hdr = "[" * 100000
    e = _fresh_pack(base, sk6, n6, deep_hdr.encode(), '{"iss":"x"}', {"iss": "x"})
    for a in e["artifacts"]: a["key"].pop("provenance_class", None)
    cases["header-deep-signed-rehashed"] = (w("hdeep", json.dumps(rehash(e))), [])
    # 1.7.2 (SPEC §3.1, the SD-JWT layer): by default any literal with a fraction or an exponent inside the token is that
    # artifact's error in both verifiers; under --accept-integral-floats one with a zero fractional part is read as its
    # integer (valid, claims_match on the integer recorded, integral_literals_read) and a fraction, or an integer value past
    # 2^53-1, stays that artifact's error. Each case below runs both ways. In the FILE a float stays a refusal
    # (`float-1.0-rehashed` above), with or without the option. Signed as written.
    H172 = '{"alg":"ES256","typ":"ap2-mandate+sd-jwt"}'
    e = _fresh_pack(base, sk6, n6, H172, '{"iss":"x","exp":1700003600.0,"budget":{"max":10.0,"n":1e2,"z":-0.0}}', {"iss": "x", "exp": 1700003600, "budget": {"max": 10, "n": 100, "z": 0}})
    cases["token-number-integral-signed-rehashed"] = (w("tnum", json.dumps(rehash(e))), [])
    e = _fresh_pack(base, sk6, n6, H172, '{"iss":"x","max":0.29}', {"iss": "x"})
    cases["token-number-fraction-signed-rehashed"] = (w("tfrac", json.dumps(rehash(e))), [])
    e = _fresh_pack(base, sk6, n6, H172, '{"iss":"x","max":9007199254740992.0}', {"iss": "x"})
    cases["token-number-past-range-signed-rehashed"] = (w("trange", json.dumps(rehash(e))), [])
    e = _fresh_pack(base, sk6, n6, H172, '{"iss":"x","max":10.000000000000000001}', {"iss": "x", "max": 10})
    cases["token-number-binary64-would-round-signed-rehashed"] = (w("tround", json.dumps(rehash(e))), [])   # error in both: not an integer on the digits
    for nm in ("token-number-integral-signed-rehashed", "token-number-fraction-signed-rehashed",
               "token-number-past-range-signed-rehashed", "token-number-binary64-would-round-signed-rehashed", "float-1.0-rehashed"):
        cases[nm + "+accept-integral-floats"] = (cases[nm][0], cases[nm][1] + ["--accept-integral-floats"])
    # 1.7.3 (SPEC §2 (d), §6 step 2, §9.2): header key sources that are not where the snapshotted key came from — a jwk naming
    # another key, an unusable x5c or jwk beside a supplied key: that artifact's error; jku/x5u/a matching jwk: named in
    # ignored.key_material. The key is labelled `supplied` after signing; _fresh_pack adds the signer's own jwk to a header
    # that names none, so the x5c cases carry a matching jwk beside the x5c that decides.
    sk7, n7 = _fresh_key(); _, n7o = _fresh_key()
    b64u7 = lambda b: base64.urlsafe_b64encode(b).decode().rstrip("=")  # noqa: E731
    other7 = json.dumps({"kty": "EC", "crv": "P-256", "x": b64u7(n7o.x.to_bytes(32, "big")), "y": b64u7(n7o.y.to_bytes(32, "big"))}, separators=(",", ":"))
    for nm, hdr in (("jwk-other", '{"alg":"ES256","jwk":%s}' % other7), ("jwk-null", '{"alg":"ES256","jwk":null}'),
                    ("x5c-not-base64", '{"alg":"ES256","x5c":["not base64!"]}'), ("x5c-empty", '{"alg":"ES256","x5c":[]}'),
                    ("jku-x5u-same-jwk", '{"alg":"ES256","jku":"https://a.invalid/j","x5u":"https://a.invalid/c"}')):
        e = _fresh_pack(base, sk7, n7, hdr, '{"iss":"x"}', {"iss": "x"})
        for a_ in e["artifacts"]: a_["key"]["provenance_class"] = "supplied"
        cases["key-source-supplied-" + nm] = (w("ks" + nm, json.dumps(rehash(e))), [])
    # r6: the x5c_header branch had NO coverage at all (no vector carries an x5c) — a real self-signed leaf, canonical and
    # non-canonically spelled, plus a leaf whose key differs from the snapshotted jwk
    x5c_built = _x5c_cases(base)
    for nm, ev6 in x5c_built:
        cases["x5c-" + nm] = (w("x5c" + nm, json.dumps(rehash(ev6))), [])
    anchor = os.path.join(d, "probe_ca.pem"); _write(anchor, _x5c_cases.ca_pem)
    # r10: a MIXED pack — the mandate is a self-asserted jwk_header, a second artifact chains to the anchor. With `all()`
    # the reference cleared self_asserted_only, i.e. "no self-asserted key here", while the mandate key was never reconciled.
    mixed = _mixed_pack(base, dict(x5c_built)["ca-issued-leaf"])
    cases["mixed-self-asserted-mandate-plus-chained-artifact"] = (w("mixed", json.dumps(rehash(mixed))), ["--trust-anchor", anchor])
    ca_ev = dict(x5c_built)["ca-issued-leaf"]
    cases["x5c-ca-issued-with-trust-anchor"] = (w("x5canch", json.dumps(rehash(ca_ev))), ["--trust-anchor", anchor])
    cases["x5c-self-signed-with-trust-anchor"] = (w("x5cselfanch", json.dumps(rehash(dict(x5c_built)["canonical"]))), ["--trust-anchor", anchor])
    for nm, v in (("created_utc-arabic-indic-digits", "٢٠٢٦-٠٩-٢٢T٠٠:٠٠:٠٠Z"),   # r9: Python \d matches Unicode Nd, JS \d is [0-9]
                  ("created_utc-fullwidth-digits", "２０２６-０９-２２T００:００:００Z"),
                  ("created_utc-not-iso", "22/09/2026"), ("created_utc-no-Z", "2026-09-22T00:00:00"), ("created_utc-ok", "2026-09-22T00:00:00Z")):
        e = copy.deepcopy(base); e["created_utc"] = v; cases["must-" + nm] = (w("cu" + nm, json.dumps(rehash(e))), [])
    e = copy.deepcopy(base); e["artifacts"][binder]["sd_jwt_compact"] = c + "\u00a0"; cases["compact-trailing-nbsp-rehashed"] = (w("nbsp", json.dumps(rehash(e))), [])
    e = copy.deepcopy(base); e["artifacts"][binder]["key"]["jwk"]["x"] = e["artifacts"][binder]["key"]["jwk"]["x"] + "="; cases["jwk-x-padded-rehashed"] = (w("jwkpad", json.dumps(rehash(e))), [])
    av = _load(os.path.join(vdir, "anchor_valid.json")); e = copy.deepcopy(av); t = e["rfc3161_timestamp"]["tsr_b64"]; e["rfc3161_timestamp"]["tsr_b64"] = t[:10] + " " + t[10:]; cases["tsr-b64-space"] = (w("tsrsp", json.dumps(e)), [])
    # a self-forged TimeStampResp (status 0, imprint = digest, no signer): binding holds, TSA does not — declared divergence under --tsa-cert
    forged = _forged_tsr(bytes.fromhex(base["evidence_digest_sha256"]))
    e = dict(base); e["rfc3161_timestamp"] = {"anchored": True, "tsa_url": "forged", "tsr_b64": base64.b64encode(forged).decode()}
    cases["tsr-self-forged-binding-only"] = (w("forged", json.dumps(e)), ["--require-anchor"])
    cases["tsr-self-forged-tsa-cert"] = (w("forged2", json.dumps(e)), ["--require-anchor", "--tsa-cert", os.path.join(vdir, "anchor_probe_tsa.crt")])
    cases["vector-anchor_valid-tsa-cert"] = (os.path.join(vdir, "anchor_valid.json"), ["--require-anchor", "--tsa-cert", os.path.join(vdir, "anchor_probe_tsa.crt")])
    with open(os.path.join(vdir, "anchor_probe_tsa.crt"), "rb") as f1, open(os.path.join(vdir, "anchor_probe_tsa2.crt"), "rb") as f2:   # 1.5.0: a PEM bundle of both TSAs
        bundle = w("tsa_bundle", f1.read() + f2.read())
    cases["vector-anchors_two_valid-tsa-cert-bundle"] = (os.path.join(vdir, "anchors_two_valid.json"), ["--min-anchors", "2", "--tsa-cert", bundle])
    # only the FIRST TSA's certificate: the second anchor binds but is not TSA-verified, so it does not count (SPEC §3.3)
    cases["vector-anchors_two_valid-tsa-cert-one"] = (os.path.join(vdir, "anchors_two_valid.json"), ["--min-anchors", "2", "--tsa-cert", os.path.join(vdir, "anchor_probe_tsa.crt")])
    e = copy.deepcopy(base); e["artifacts"][0]["resolved_claims"]["extra"] = "x"; cases["claims-mismatch-rehashed"] = (w("claims", json.dumps(rehash(e))), [])
    e = copy.deepcopy(base); e["bindings"] = []; cases["bindings-dropped-rehashed"] = (w("bind", json.dumps(rehash(e))), [])
    # producer block shapes
    e = copy.deepcopy(base); e["producer_signatures"]["signatures"][0]["signature_b64"] = e["producer_signatures"]["signatures"][0]["signature_b64"][:8] + " " + e["producer_signatures"]["signatures"][0]["signature_b64"][8:]; cases["producer-sig-b64-space"] = (w("psp", json.dumps(e)), [])
    e = copy.deepcopy(base); e["producer_signatures"]["signatures"].append({"sig_alg": "rsa-pss", "public_key_b64": "AA==", "signature_b64": "AA==", "post_quantum": False}); cases["producer-unknown-alg"] = (w("punk", json.dumps(e)), [])
    e = copy.deepcopy(base); e["producer_signatures"]["signatures"] = e["producer_signatures"]["signatures"][:1]; cases["producer-pq-stripped-required"] = (w("pstr", json.dumps(e)), ["--require-pq", "--trusted-producer-key", "ed25519=" + e["producer_signatures"]["signatures"][0]["public_key_b64"]])
    # ── review r2 (2026-09-22): shapes INSIDE the signed JWT (present-with-null, non-string digests/names, cnf), JWK coordinate
    # length, sig_alg prototype keys under pins, empty EXPLICIT [0] in the token, provenance_class type, `anchored` type.
    # Each signed case is a fresh single-artifact pack signed by a key generated here: the reference's `dict.get(k, default)`
    # and the JS `??` disagreed on present-with-null, and the reference's `json.loads` on the JWT payload took a duplicate key
    # (last wins) and a BOM that the JS parser refused.
    pin = ["--trusted-producer-key", "ed25519=" + base["producer_signatures"]["signatures"][0]["public_key_b64"]]
    for nm, alg in (("constructor", "constructor"), ("__proto__", "__proto__"), ("list", ["ed25519"]), ("dict", {})):
        e = copy.deepcopy(base); e["producer_signatures"]["signatures"].append({"sig_alg": alg, "public_key_b64": "AA==", "signature_b64": "AA==", "post_quantum": False}); cases[f"producer-sig_alg-{nm}-pinned"] = (w("psa" + nm, json.dumps(e)), pin)
    t1 = _der(0x30, _der(0x30, _der(0x02, b"\x00")) + _der(0x30, _der(0x06, bytes.fromhex("2a864886f70d010702")) + _der(0xA0, b"")))
    sd_e = _der(0x30, _der(0x02, b"\x03") + _der(0x31, b"") + _der(0x30, _der(0x06, bytes.fromhex("2a864886f70d010904")) + _der(0xA0, b"")) + _der(0x31, b""))
    t2 = _der(0x30, _der(0x30, _der(0x02, b"\x00")) + _der(0x30, _der(0x06, bytes.fromhex("2a864886f70d010702")) + _der(0xA0, sd_e)))
    for nm, t in (("empty-signeddata", t1), ("empty-econtent", t2)):
        e = dict(base); e["rfc3161_timestamp"] = {"anchored": True, "tsa_url": "forged", "tsr_b64": base64.b64encode(t).decode()}; cases["tsr-" + nm] = (w("tsr" + nm, json.dumps(e)), [])
    for nm, v in (("list", ["x"]), ("int", 5)):
        e = copy.deepcopy(base); e["artifacts"][0]["key"]["provenance_class"] = v; cases[f"provenance-class-{nm}-rehashed"] = (w("prov" + nm, json.dumps(rehash(e))), [])
    for nm, v in (("list", []), ("dict", {}), ("int-0", 0), ("string", "false")):
        e = dict(base); e["rfc3161_timestamp"] = {"anchored": v}; cases[f"anchored-{nm}"] = (w("anch" + nm, json.dumps(e)), [])
    sk, n = _fresh_key(); H = '{"alg":"ES256","typ":"ap2-mandate+sd-jwt"}'
    def P(name, payload_txt, resolved, **kw):
        cases[name] = (w(name, json.dumps(_fresh_pack(base, sk, n, H, payload_txt, resolved, **kw))), [])
    P("jwt-payload-dup-key-rehashed", '{"iss":"x","amount":"1","amount":"999"}', {"iss": "x", "amount": "999"})
    P("jwt-payload-bom-rehashed", b'\xef\xbb\xbf{"iss":"x"}', {"iss": "x"})
    P("sd-null-rehashed", '{"iss":"x","_sd":null}', {"iss": "x"})
    P("sd-object-rehashed", '{"iss":"x","_sd":{}}', {"iss": "x"})
    P("sd-list-of-int-rehashed", '{"iss":"x","_sd":[1]}', {"iss": "x"})
    P("sd_alg-null-rehashed", '{"iss":"x","_sd_alg":null}', {"iss": "x"})
    P("array-dots-list-rehashed", '{"iss":"x","a":[{"...":[1]}]}', {"iss": "x", "a": []})
    disc = base64.urlsafe_b64encode(b'["salt",[1],"v"]').decode().rstrip("="); dig = base64.urlsafe_b64encode(hashlib.sha256(disc.encode()).digest()).decode().rstrip("=")
    P("disclosure-name-list-rehashed", '{"iss":"x","_sd":["%s"]}' % dig, {"iss": "x"}, disclosures=[disc])
    kb = ".".join(base64.urlsafe_b64encode(x).decode().rstrip("=") for x in (b'{"alg":"ES256","typ":"kb+jwt"}', b'{"aud":"a","nonce":"n","iat":1,"sd_hash":"x"}', b"\x00" * 64))
    P("kb-cnf-null-rehashed", '{"iss":"x","cnf":null}', {"iss": "x", "cnf": None}, kb=kb)
    P("kb-cnf-string-rehashed", '{"iss":"x","cnf":"k"}', {"iss": "x", "cnf": "k"}, kb=kb)
    P("kb-cnf-jwk-empty-rehashed", '{"iss":"x","cnf":{"jwk":{}}}', {"iss": "x", "cnf": {"jwk": {}}}, kb=kb)
    P("fresh-pack-control-valid", '{"iss":"x","_sd":[],"_sd_alg":"sha-256"}', {"iss": "x"})   # positive control of the fresh-key builder: both must say valid
    # coverage probe before the release, part 2: the seven `resolve_disclosures` branches were the largest uncovered
    # region of the verify path. Probed and found concordant — these cases keep them that way.
    dg = lambda s: base64.urlsafe_b64encode(hashlib.sha256(s.encode()).digest()).decode().rstrip("=")  # noqa: E731
    _d1 = base64.urlsafe_b64encode(b'["salt","k","v"]').decode().rstrip("=")
    _d2 = base64.urlsafe_b64encode(b'["s2","k","v2"]').decode().rstrip("=")
    for nm, discs, pay, res in (
            ("disclosure-not-base64url", ["!!!"], '{"iss":"x","_sd":["%s"]}' % dg("!!!"), {"iss": "x"}),
            ("disclosure-not-json", [base64.urlsafe_b64encode(b"nope").decode().rstrip("=")], '{"iss":"x","_sd":["%s"]}' % dg(base64.urlsafe_b64encode(b"nope").decode().rstrip("=")), {"iss": "x"}),
            ("disclosure-is-object", [base64.urlsafe_b64encode(b'{"a":1}').decode().rstrip("=")], '{"iss":"x","_sd":["%s"]}' % dg(base64.urlsafe_b64encode(b'{"a":1}').decode().rstrip("=")), {"iss": "x"}),
            ("disclosure-four-elements", [base64.urlsafe_b64encode(b'["s","k","v","x"]').decode().rstrip("=")], '{"iss":"x","_sd":["%s"]}' % dg(base64.urlsafe_b64encode(b'["s","k","v","x"]').decode().rstrip("=")), {"iss": "x"}),
            ("disclosure-duplicate-digest", [_d1, _d1], '{"iss":"x","_sd":["%s"]}' % dg(_d1), {"iss": "x", "k": "v"}),
            ("disclosure-unused", [_d1], '{"iss":"x"}', {"iss": "x"}),
            ("disclosure-name-collides", [_d1, _d2], '{"iss":"x","_sd":["%s","%s"]}' % (dg(_d1), dg(_d2)), {"iss": "x", "k": "v"})):
        cases[nm] = (w(nm, json.dumps(_fresh_pack(base, sk, n, '{"alg":"ES256","typ":"ap2-mandate+sd-jwt"}', pay, res, disclosures=discs))), [])
    # coverage probe before the release: the six KB-JWT branches were never exercised by tests or oracle, and one of them
    # accepted a non-canonical base64url signature segment (the branch returns before the signature is decoded)
    kh = base64.urlsafe_b64encode(b'{"alg":"ES256","typ":"kb+jwt"}').decode().rstrip("=")
    kp = base64.urlsafe_b64encode(b'{"sd_hash":"x"}').decode().rstrip("=")
    ksig = base64.urlsafe_b64encode(b"\x00" * 64).decode().rstrip("=")
    for nm, kbv, pay, res in (("kb-two-segments", kh + "." + kp, '{"iss":"x"}', {"iss": "x"}),
                              ("kb-header-not-json", base64.urlsafe_b64encode(b"not json").decode().rstrip("=") + "." + kp + "." + ksig, '{"iss":"x"}', {"iss": "x"}),
                              ("kb-payload-array", kh + "." + base64.urlsafe_b64encode(b"[1,2]").decode().rstrip("=") + "." + ksig, '{"iss":"x"}', {"iss": "x"}),
                              ("kb-alg-rs256", base64.urlsafe_b64encode(b'{"alg":"RS256"}').decode().rstrip("=") + "." + kp + "." + ksig, '{"iss":"x"}', {"iss": "x"}),
                              ("kb-cnf-jwk-string", kh + "." + kp + "." + ksig, '{"iss":"x","cnf":{"jwk":"k"}}', {"iss": "x", "cnf": {"jwk": "k"}}),
                              ("kb-sig-padded", kh + "." + kp + "." + ksig + "=", '{"iss":"x"}', {"iss": "x"}),
                              ("kb-sig-space", kh + "." + kp + "." + ksig[:10] + " " + ksig[10:], '{"iss":"x"}', {"iss": "x"})):
        cases[nm] = (w(nm, json.dumps(_fresh_pack(base, sk, n, '{"alg":"ES256","typ":"ap2-mandate+sd-jwt"}', pay, res, kb=kbv))), [])
    sk0, n0 = _fresh_key(top_zero=True)
    cases["jwk-x-31-bytes-rehashed"] = (w("jwk31", json.dumps(_fresh_pack(base, sk0, n0, H, '{"iss":"x"}', {"iss": "x"}, jwk_x_bytes=n0.x.to_bytes(31, "big")))), [])
    # ── review r3 (2026-09-22): artifact `name` shapes (the JS binding table was a prototype-bearing object: an absent name was a
    # TypeError crash, an int name was stringified, "__proto__" vanished from it), a 4-byte DER length with the top bit set (JS `<<`
    # is int32: the length went negative, the overrun check passed and a token the reference refuses verified), the bare invocation
    binder = next(i for i, a in enumerate(base["artifacts"]) if a["name"] == "cart"); intent = next(i for i, a in enumerate(base["artifacts"]) if a["name"] == "intent")
    e = copy.deepcopy(base); del e["artifacts"][binder]["name"]; cases["name-absent-rehashed"] = (w("nabs", json.dumps(rehash(e))), [])
    for nm, v in (("int", 1), ("proto", "__proto__"), ("empty", "")):
        e = copy.deepcopy(base); e["artifacts"][intent]["name"] = v
        for b in e["bindings"]:
            for k in ("in", "commits_to"):
                if b[k] == "intent": b[k] = v
        cases[f"name-{nm}-rehashed"] = (w("n" + nm, json.dumps(rehash(e))), [])
    e = copy.deepcopy(base); e["artifacts"][intent]["name"] = "cart"; cases["name-duplicate-rehashed"] = (w("ndup", json.dumps(rehash(e))), [])
    e = dict(base); e["rfc3161_timestamp"] = {"anchored": True, "tsa_url": "forged", "tsr_b64": base64.b64encode(_forged_tsr(bytes.fromhex(base["evidence_digest_sha256"]), extra_tst=bytes([0x04, 0x84, 0x80, 0, 0, 0]))).decode()}
    cases["tsr-der-len-4byte-negative"] = (w("tsrneg", json.dumps(e)), ["--require-anchor"])
    # ── review r4 (2026-09-22): the binding SET — JS Object.keys enumerates array-index keys first, so a cart whose payload holds
    # two commitments under "intent_hash" and "0" was scanned in another order and an ORDERED comparison failed in JS on a pack the
    # reference built; the recorded list reversed must verify in both; a duplicated entry must fail in both (multiset)
    import ap2_evidence as _ap2
    def two(name_a, name_b, cart_payload):
        intent = _sign_compact(sk, n, '{"iss":"x"}'); H = hashlib.sha256(intent.encode()).hexdigest()
        out = os.path.join(d, f"two_{name_a}_{len(cases)}.json"); _ap2.build_evidence([{"name": name_a, "sd_jwt": intent}, {"name": name_b, "sd_jwt": _sign_compact(sk, n, cart_payload % (H, H))}], out); return out
    cases["bindings-index-key-after-plain"] = (two("intent", "cart", '{"iss":"x","intent_hash":"%s","0":"%s"}'), [])
    cases["bindings-index-keys-reversed"] = (two("intent", "cart", '{"iss":"x","2":"%s","1":"%s"}'), [])
    cases["bindings-artifact-named-0"] = (two("0", "cart", '{"iss":"x","h":"%s","g":"%s"}'), [])
    p = two("intent", "cart", '{"iss":"x","a":"%s","b":"%s"}'); ev2 = _load(p); ev2["bindings"] = list(reversed(ev2["bindings"])); cases["bindings-recorded-reversed-rehashed"] = (w("brev", json.dumps(rehash(ev2))), [])
    ev2 = _load(p); ev2["bindings"] = ev2["bindings"] + ev2["bindings"][:1]; cases["bindings-entry-duplicated-rehashed"] = (w("bdup", json.dumps(rehash(ev2))), [])
    # ── review r5 (2026-09-22): the provenance class is reconciled with the signed header (relabelling jwk_header as x5c_header
    # flipped self_asserted_only with no x5c anywhere), the enum is closed, `evidence_format` and the §1 MUSTs are checked
    for nm, v in (("x5c_header-without-x5c", "x5c_header"), ("out-of-enum", "qualified_eidas_certificate"), ("supplied-unverifiable", "supplied"), ("list", ["jwk_header"])):
        e = copy.deepcopy(base)
        for a in e["artifacts"]: a["key"]["provenance_class"] = v
        cases["provenance-" + nm] = (w("pcl" + nm, json.dumps(rehash(e))), [])
    e = copy.deepcopy(base)
    for a in e["artifacts"]: a["key"].pop("provenance_class", None)
    cases["provenance-absent-rehashed"] = (w("pcnone", json.dumps(rehash(e))), [])
    for nm, mut in (("format-2.0", lambda e: e.__setitem__("evidence_format", "ap2-evidence-pack/2.0")), ("format-absent", lambda e: e.pop("evidence_format", None)),
                    ("subject-absent", lambda e: e.pop("subject", None)), ("subject-int", lambda e: e.__setitem__("subject", 1)),
                    ("created_utc-absent", lambda e: e.pop("created_utc", None)), ("honest_scope-absent", lambda e: e.pop("honest_scope", None))):
        e = copy.deepcopy(base); mut(e); cases["must-" + nm] = (w("must" + nm, json.dumps(rehash(e))), [])
    cases["jwk-x-33-bytes-rehashed"] = (w("jwk33", json.dumps(_fresh_pack(base, sk, n, H, '{"iss":"x"}', {"iss": "x"}, jwk_x_bytes=n.x.to_bytes(33, "big")))), [])
    # ── 25/09/2026: file objects a verifier must not read (REFUSALS) and the bound itself — trailing spaces change no digest
    # 1.11.0: Windows has no FIFO in a directory and no link to a device: a named pipe and NUL, its equivalents
    if ROOT not in sys.path:
        sys.path.insert(0, ROOT)
    from _ap2_platform import device_link, fifo as _fifo
    fifo = _fifo(_Keep(), os.path.join(d, "fifo.json")); cases["file-fifo"] = (fifo, [])
    z = device_link(os.path.join(d, "zero.json")); cases["file-devzero-symlink"] = (z, [])
    dd = os.path.join(d, "dir.json"); os.makedirs(dd); cases["file-directory"] = (dd, [])
    for nm, size in (("file-one-byte-over-the-bound", MAX_EVIDENCE_BYTES + 1), ("file-exactly-at-the-bound", MAX_EVIDENCE_BYTES)):
        raw = base_text.encode("utf-8"); cases[nm] = (w(nm, raw + b" " * (size - len(raw))), [])
    cases.update(_nb_cases(d, w))   # 1.8.0 — SPEC §12
    cases.update(_chain_cases(d, w))   # 1.9.0 — SPEC §2.1, §4, §6.9
    cases.update(_v112_cases(d, w))   # 1.12.0
    return cases


def payments_parity(d):
    """1.12.0 — SPEC §14: the payment evaluation of both verifiers on generated packs (test_ap2_payments.Packs), receipt
    against receipt: yields (name, python receipt, JS receipt)."""
    import random
    import ap2_evidence as ap2
    from test_ap2_payments import Packs, closed_pay, ts
    rnd, pk, entries = random.Random(14), Packs(d, 14), []
    shapes = [{"type": "payment.amount_range", "currency": "EUR", "max": 5000, "min": 10}, {"type": "payment.budget", "currency": "EUR", "max": 60},
              {"type": "payment.agent_recurrence", "frequency": "MONTHLY", "max_occurrences": 2}, {"type": "payment.allowed_payees", "allowed": [{"id": "m1"}]},
              {"type": "payment.allowed_payment_instruments", "allowed": [{"id": "pi-1", "type": "card"}]},
              {"type": "payment.execution_date", "not_before": "2026-01-01"}, {"type": "com.example.x"}, {"type": "checkout.line_items"},
              {"type": "payment.budget", "currency": "JPY", "max": 9}, {"type": "payment.amount_range", "currency": "EUR", "max": 5000, "z": 1},
              {"type": "payment.budget", "currency": "EUR", "max": 2 ** 53 - 3}, {"type": "payment.allowed_pisps", "allowed": [{}]}]
    for i in range(60):
        o = {"vct": "mandate.payment.open.1", "constraints": rnd.sample(shapes, rnd.randint(0, 4))}
        if i >= 40:   # the limits: times, negative and null amounts, a member of the wrong type
            o["exp"] = rnd.choice([ts("2026-02-01T00:00:00Z"), 2 ** 53 - 1, -1, "x"])
        pays = [(closed_pay(rnd.choice([5, 2000, 4000, 6000, -4000 if i >= 40 else 5]), **dict({"execution_date": "2026-02-01"} if rnd.random() < 0.5 else {},
                           **(rnd.choice([{"payment_amount": None}, {"pisp": {}}, {"execution_date": None}, {}]) if i >= 40 else {}))),
                 rnd.choice([0, 253402300799, 253402300800, 2 ** 53 - 1]) if i >= 40 and rnd.random() < 0.4 else
                 ts("2026-01-31T00:00:00Z") + rnd.choice([0, 28, 29, 60]) * 86400) for _ in range(rnd.randint(1, 3))]
        entries.append(("pay-%d" % i, pk.build(o, pays, name="pay%d" % i)))
    vdir = os.path.join(ROOT, "spec", "vectors", "ap2")
    entries += [(n[:-5], os.path.join(vdir, n)) for n in sorted(os.listdir(vdir)) if n.startswith("payments_") and not n.endswith(".expected.json") and n.endswith(".json")]
    man = os.path.join(d, "pay_manifest.json")
    with open(man, "w", encoding="utf-8") as fh:
        json.dump([{"name": n, "path": p, "flags": []} for n, p in entries], fh)
    out = subprocess.run([NODE, os.path.join(HERE, "js", "payments_many.mjs"), JS[1], man], capture_output=True, text=True, timeout=600, encoding="utf-8")
    js = json.loads(out.stdout) if out.returncode == 0 else {}
    for n, p in entries:
        yield n, ap2.evaluate_payments(p), js.get(n, {"crash": out.stderr[-200:]})


def _v112_cases(d, w):
    """1.12.0: packs built from AP2-shaped chains (test_ap2_mandate_type.Mandates) and their hand mutants, per rule."""
    import ap2_evidence as ap2
    from test_ap2_mandate_type import Mandates, OPEN_PAY, CLOSED_PAY, OPEN_CO, CLOSED_CO
    m, cases = Mandates(1120), {}

    def built(name, contents, mt):
        root, _, chain = m.chain(contents)
        p = os.path.join(d, name + ".json")
        ap2.build_evidence([{"name": "pay", "sd_jwt": chain}], p, keys={"pay": {k: root[k] for k in ("kty", "crv", "x", "y")}})
        e = _load(p)
        for a, t in zip(e["artifacts"], mt):
            if t is not None:
                a["mandate_type"] = t
        return e

    # SPEC §2.2: every pair of declared types over every pair of contents (the four types and two near misses)
    vcts = list(ap2.AP2_MANDATE_TYPES) + ["mandate.payment.2", None]
    for i, (v0, v1) in enumerate([(a, b) for a in vcts for b in vcts]):
        c0 = dict(OPEN_PAY, vct=v0) if v0 else {k: x for k, x in OPEN_PAY.items() if k != "vct"}
        c1 = dict(CLOSED_PAY, vct=v1) if v1 else {k: x for k, x in CLOSED_PAY.items() if k != "vct"}
        for j, mt in enumerate(((v0, v1), (None, v1), (v0, None), ("mandate.payment.open.1", "mandate.payment.1"))):
            e = built("mt_%d_%d" % (i, j), [c0, c1], mt)
            cases["mt-%d-%d" % (i, j)] = (w("mt_%d_%d" % (i, j), json.dumps(rehash(e))), [])
    for n, val in enumerate((1, True, [], {}, "", "Mandate.Payment.1", ["mandate.payment.1"])):
        e = built("mtv_%d" % n, [OPEN_PAY, CLOSED_PAY], (None, val))
        cases["mt-value-%d" % n] = (w("mtv_%d" % n, json.dumps(rehash(e))), [])
    e = built("mtform", [OPEN_CO, CLOSED_CO], ("mandate.checkout.open.1", "mandate.checkout.1"))
    e["artifacts"][1]["resolved_claims"]["delegate_payload"].append({})   # resolved claims no longer the recomputation
    cases["mt-claims-edited"] = (w("mtform", json.dumps(rehash(e))), [])
    # SPEC §4.1: a receipt's `reference` under both definitions (the issuer JWT, the sd_hash input), and near misses
    from test_ap2_evidence import _make_signer, _sign_jwt
    rsk, rjwk = _make_signer()
    root, hops, chain = m.chain([OPEN_PAY, CLOSED_PAY])
    closed = hops[-1]
    for n, ref in enumerate((ap2.issuer_jwt_hash(closed), ap2._sha256_b64url(closed.encode("ascii")), ap2.issuer_jwt_hash(hops[0]),
                             ap2.issuer_jwt_hash(closed) + "=", "", 5, None)):
        rec = _sign_jwt(rsk, {"alg": "ES256"}, {"status": "Success", "iss": "mpp", "iat": 1, "reference": ref}) + "~"
        p = os.path.join(d, "rr_%d.json" % n)
        ap2.build_evidence([{"name": "pay", "sd_jwt": chain}, {"name": "receipt", "sd_jwt": rec}], p,
                           keys={"pay": {k: root[k] for k in ("kty", "crv", "x", "y")}, "receipt": rjwk})
        cases["rr-%d" % n] = (p, [])
    cases.update(_status_cases(d, w))
    cases.update(_mldsa_cases(d, w))
    return cases


def _mldsa_cases(d, w):
    """1.12.0 — SPEC §2.4: ML-DSA-65 issuer signatures (RFC 9964), built and mutated; none without the backend here: {}
    when cryptography has no mldsa module, or has it without the algorithm (cryptography 47.0.0: UnsupportedAlgorithm)."""
    try:
        from cryptography.hazmat.primitives.asymmetric import mldsa
    except ImportError:
        return {}
    from cryptography.exceptions import UnsupportedAlgorithm
    import ap2_evidence as ap2
    from test_ap2_evidence import _b64u
    try:
        sk = mldsa.MLDSA65PrivateKey.generate()
    except UnsupportedAlgorithm:
        return {}
    jwk = {"kty": "AKP", "alg": "ML-DSA-65", "pub": _b64u(sk.public_key().public_bytes_raw())}

    def tok(header, payload):
        si = _b64u(json.dumps(header).encode()) + "." + _b64u(json.dumps(payload).encode())
        return si + "." + _b64u(sk.sign(si.encode())) + "~"
    cases = {}
    p1, p2 = os.path.join(d, "ml_sup.json"), os.path.join(d, "ml_hdr.json")
    ap2.build_evidence([{"name": "a", "sd_jwt": tok({"alg": "ML-DSA-65"}, {"iss": "u"})}], p1, keys={"a": jwk})
    ap2.build_evidence([{"name": "a", "sd_jwt": tok({"alg": "ML-DSA-65", "jwk": jwk}, {"iss": "u"})}], p2)
    cases["ml-supplied"], cases["ml-header"] = (p1, []), (p2, [])
    for tag, path in (("sup", p1), ("hdr", p2)):
        base = _load(path)
        def mut(name, f, base=base):
            e = copy.deepcopy(base); f(e); cases["ml-%s-%s" % (tag, name)] = (w("ml_%s_%s" % (tag, name), json.dumps(rehash(e))), [])
        k = lambda e: e["artifacts"][0]["key"]  # noqa: E731
        other = _b64u(mldsa.MLDSA65PrivateKey.generate().public_key().public_bytes_raw())
        mut("pub-other", lambda e: k(e)["jwk"].__setitem__("pub", other))
        mut("pub-short", lambda e: k(e)["jwk"].__setitem__("pub", jwk["pub"][:-8]))
        mut("pub-padded", lambda e: k(e)["jwk"].__setitem__("pub", jwk["pub"] + "="))
        mut("priv", lambda e: k(e)["jwk"].__setitem__("priv", "AAAA"))
        mut("alg-44", lambda e: k(e)["jwk"].__setitem__("alg", "ML-DSA-44"))
        mut("alg-absent", lambda e: k(e)["jwk"].pop("alg"))
        mut("kty-ec", lambda e: k(e)["jwk"].__setitem__("kty", "EC"))
        mut("class-jwks", lambda e: k(e).__setitem__("provenance_class", "jwks_fetched"))
        mut("class-chain", lambda e: (k(e).__setitem__("provenance_class", "chain_cnf"), k(e).__setitem__("chain_from", "a")))
        mut("unknown-member", lambda e: k(e)["jwk"].__setitem__("zz", 1))
        mut("sig-cut", lambda e: e["artifacts"][0].__setitem__("sd_jwt_compact", e["artifacts"][0]["sd_jwt_compact"][:-40] + "~"))
        mut("header-es256", lambda e: e["artifacts"][0].__setitem__("sd_jwt_compact", tok({"alg": "ES256"}, {"iss": "u"})))
    return cases


def _status_cases(d, w):
    """1.12.0 — SPEC §2.3: packs with a Status List Token snapshot (test_ap2_status_list.StatusMaker) and their mutants."""
    from test_ap2_status_list import StatusMaker
    sm, cases = StatusMaker(d, 21), {}
    for n, kw in enumerate(({"vals": {3: 1}}, {"vals": {3: 2}, "bits": 2}, {"vals": {}}, {"vals": {3: 3}, "bits": 4},
                            {"vals": {3: 0x80}, "bits": 8}, {"no_token": True}, {"status": "nope"}, {"status": {"other": {}}},
                            {"vals": {3: 1}, "key": "supplied"})):
        cases["st-%d" % n] = (sm.pack("st%d" % n, **kw), [])
    base = _load(sm.pack("stbase", vals={3: 1}))
    def mut(name, f):
        e = copy.deepcopy(base); f(e); cases["st-" + name] = (w("st_" + name, json.dumps(rehash(e))), [])
    sn = lambda e: e["status_snapshots"][0]  # noqa: E731
    tok = base["status_snapshots"][0]["token"]
    resign = lambda **k: sm.token(**k)  # noqa: E731
    mut("idx-changed", lambda e: sn(e).__setitem__("idx", 4))
    mut("uri-changed", lambda e: sn(e).__setitem__("uri", "https://x.example"))
    mut("token-tampered", lambda e: sn(e).__setitem__("token", tok[:-3] + ("AAA" if tok[-3:] != "AAA" else "BBB")))
    mut("token-two-parts", lambda e: sn(e).__setitem__("token", tok.rsplit(".", 1)[0]))
    mut("token-not-ascii", lambda e: sn(e).__setitem__("token", tok + "\u00e9"))
    mut("typ-wrong", lambda e: sn(e).__setitem__("token", resign(typ="jwt")))
    mut("typ-case", lambda e: sn(e).__setitem__("token", resign(typ="application/StatusList+JWT")))
    mut("alg-none", lambda e: sn(e).__setitem__("token", resign(alg="none")))
    mut("crit", lambda e: sn(e).__setitem__("token", resign(crit=True)))
    mut("sub-other", lambda e: sn(e).__setitem__("token", resign(sub="https://other.example")))
    mut("no-iat", lambda e: sn(e).__setitem__("token", resign(iat=None)))
    mut("iat-string", lambda e: sn(e).__setitem__("token", resign(iat="1")))
    mut("expired", lambda e: sn(e).__setitem__("token", resign(exp=1000)))
    mut("ttl-zero", lambda e: sn(e).__setitem__("token", resign(ttl=0)))
    mut("bits-3", lambda e: sn(e).__setitem__("token", resign(bits=3)))
    mut("bits-true", lambda e: sn(e).__setitem__("token", resign(bits=True)))
    mut("lst-trailing", lambda e: sn(e).__setitem__("token", resign(trailing=True)))
    mut("lst-truncated", lambda e: sn(e).__setitem__("token", resign(truncated=True)))
    mut("lst-not-zlib", lambda e: sn(e).__setitem__("token", resign(lst="AAAA")))
    mut("idx-out-of-bounds", lambda e: sn(e).__setitem__("token", resign(lst="eJwDAAAAAAE")))   # zlib of b"": an empty list
    mut("extra-claim", lambda e: sn(e).__setitem__("token", resign(extra=True)))
    mut("key-other", lambda e: sn(e)["key"].__setitem__("jwk", sm.other_jwk))
    for m in ("d", "k", "priv"):
        mut("key-private-" + m, lambda e, m=m: sn(e)["key"]["jwk"].__setitem__(m, "AA"))
    for k, v in (("kty", "AKP"), ("crv", "P-384"), ("x", "AA"), ("x", 1), ("y", None)):
        mut("key-%s-%s" % (k, v), lambda e, k=k, v=v: sn(e)["key"]["jwk"].__setitem__(k, v))
    for t in (0, -1, 253402300799, 253402300800, 2 ** 53 - 1):
        mut("iat-%d" % t, lambda e, t=t: sn(e).__setitem__("token", resign(iat=t)))
    mut("captured-fetched-no-time", lambda e: sn(e).__setitem__("captured", "fetched"))
    mut("fetched-time-supplied", lambda e: sn(e).__setitem__("fetched_utc", "2026-01-01T00:00:00Z"))
    mut("unknown-key", lambda e: sn(e).__setitem__("zz", 1))
    mut("unknown-key-in-key", lambda e: sn(e)["key"].__setitem__("zz", 1))
    mut("source-other", lambda e: sn(e)["key"].__setitem__("source", "jwks"))
    mut("artifact-absent", lambda e: sn(e).__setitem__("artifact", "nope"))
    mut("duplicate", lambda e: e["status_snapshots"].append(copy.deepcopy(sn(e))))
    mut("empty-list", lambda e: e.__setitem__("status_snapshots", []))
    mut("created-not-a-date", lambda e: e.__setitem__("created_utc", "2026-02-30T00:00:00Z"))
    mut("created-year-0", lambda e: e.__setitem__("created_utc", "0000-01-01T00:00:00Z"))
    for k, v in (("idx", -1), ("idx", True), ("idx", "3"), ("uri", 1), ("captured", "Supplied"), ("token", None)):
        mut("type-%s-%s" % (k, str(v)), lambda e, k=k, v=v: sn(e).__setitem__(k, v))
    return cases


def _fresh_key(top_zero=False):
    from cryptography.hazmat.primitives.asymmetric import ec
    while True:
        sk = ec.generate_private_key(ec.SECP256R1()); n = sk.public_key().public_numbers()
        if not top_zero or n.x >> 248 == 0:   # a coordinate whose leading byte is zero (about 1 key in 256): the 31-byte spelling
            return sk, n


def _x5c_cases(base):
    """A real self-signed P-256 certificate in the signed header, provenance_class x5c_header: canonical (must verify in both),
    with a space / newline inside the leaf (r6: `base64.b64decode` dropped them in the reference, `b64Strict` refused them in JS),
    and a leaf whose public key is NOT the snapshotted one (the reconciliation must refuse)."""
    import datetime
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
    b64u = lambda b: base64.urlsafe_b64encode(b).decode().rstrip("=")  # noqa: E731
    sk = ec.generate_private_key(ec.SECP256R1()); nums = sk.public_key().public_numbers()
    jwk = {"kty": "EC", "crv": "P-256", "x": b64u(nums.x.to_bytes(32, "big")), "y": b64u(nums.y.to_bytes(32, "big"))}
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "oracle probe issuer")])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(sk.public_key()).serial_number(1)
            .not_valid_before(datetime.datetime(2026, 1, 1)).not_valid_after(datetime.datetime(2046, 1, 1)).sign(sk, hashes.SHA256()))
    leaf = base64.b64encode(cert.public_bytes(serialization.Encoding.DER)).decode()
    other = ec.generate_private_key(ec.SECP256R1()); on = other.public_key().public_numbers()
    # r7: a leaf ISSUED BY SOMEONE ELSE (issuer != subject) is the only shape that clears self_asserted_only — the positive
    # control of that flag, and the only case in the whole suite where it is false
    ca = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "oracle probe CA")])
    issued = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "oracle probe subject")]))
              .issuer_name(ca_name).public_key(sk.public_key()).serial_number(2)
              .not_valid_before(datetime.datetime(2026, 1, 1)).not_valid_after(datetime.datetime(2046, 1, 1)).sign(ca, hashes.SHA256()))
    leaf_issued = base64.b64encode(issued.public_bytes(serialization.Encoding.DER)).decode()
    ca_cert = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name).public_key(ca.public_key()).serial_number(3)
               .not_valid_before(datetime.datetime(2026, 1, 1)).not_valid_after(datetime.datetime(2046, 1, 1))
               .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True).sign(ca, hashes.SHA256()))
    _x5c_cases.ca_pem = ca_cert.public_bytes(serialization.Encoding.PEM)   # r8: the anchor the relying party would pin
    out = []
    for nm, c, key_jwk in (("canonical", leaf, jwk), ("leaf-with-space", leaf[:20] + " " + leaf[20:], jwk), ("leaf-newline", leaf[:20] + "\n" + leaf[20:], jwk),
                           ("ca-issued-leaf", leaf_issued, jwk),
                           ("leaf-key-mismatch", leaf, {"kty": "EC", "crv": "P-256", "x": b64u(on.x.to_bytes(32, "big")), "y": b64u(on.y.to_bytes(32, "big"))})):
        hdr = json.dumps({"alg": "ES256", "typ": "ap2-mandate+sd-jwt", "x5c": [c]}, separators=(",", ":"))
        si = b64u(hdr.encode()) + "." + b64u(b'{"iss":"x"}')
        signer = sk if key_jwk is jwk else other
        r, s_ = decode_dss_signature(signer.sign(si.encode("ascii"), ec.ECDSA(hashes.SHA256())))
        compact = si + "." + b64u(r.to_bytes(32, "big") + s_.to_bytes(32, "big")) + "~"
        out.append((nm, {"evidence_format": base["evidence_format"], "subject": "oracle r6", "created_utc": "2026-09-22T00:00:00Z",
                         "artifacts": [{"name": "intent", "sd_jwt_compact": compact, "header": json.loads(hdr), "key": {"jwk": key_jwk, "provenance_class": "x5c_header"},
                                        "resolved_claims": {"iss": "x"}, "kb_jwt": {"present": False}, "verified_at_build": {"signature_ok": True, "disclosures_ok": True}}],
                         "bindings": [], "honest_scope": base["honest_scope"]}))
    return out


def _mixed_pack(base, x5c_ev):
    """One self-asserted (jwk_header) artifact plus the CA-issued x5c one: the case where `all` and `any` differ."""
    sk, n = _fresh_key()
    solo = _fresh_pack(base, sk, n, '{"alg":"ES256","typ":"ap2-mandate+sd-jwt"}', '{"iss":"x"}', {"iss": "x"})
    ev = json.loads(json.dumps(x5c_ev))
    a0 = json.loads(json.dumps(solo["artifacts"][0])); a0["name"] = "mandate"
    ev["artifacts"] = [a0] + ev["artifacts"]
    return ev


def _sign_compact(sk, n, payload_txt):
    """An SD-JWT (no disclosures) with the JWK in the header, signed by `sk` — what the reference's `build` snapshots as jwk_header."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
    b64u = lambda b: base64.urlsafe_b64encode(b).decode().rstrip("=")  # noqa: E731
    jwk = {"kty": "EC", "crv": "P-256", "x": b64u(n.x.to_bytes(32, "big")), "y": b64u(n.y.to_bytes(32, "big"))}
    si = b64u(json.dumps({"alg": "ES256", "typ": "ap2-mandate+sd-jwt", "jwk": jwk}, separators=(",", ":")).encode()) + "." + b64u(payload_txt.encode())
    r, s_ = decode_dss_signature(sk.sign(si.encode("ascii"), ec.ECDSA(hashes.SHA256())))
    return si + "." + b64u(r.to_bytes(32, "big") + s_.to_bytes(32, "big")) + "~"


def _fresh_pack(base, sk, n, header_txt, payload_txt, resolved, disclosures=(), kb=None, jwk_x_bytes=None):
    """One-artifact pack signed by `sk` over the RAW header/payload text (so duplicate keys, BOM, floats reach the verifiers
    inside a valid ES256 signature), digest recomputed. `resolved` is what a lenient verifier resolves."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
    b64u = lambda b: base64.urlsafe_b64encode(b).decode().rstrip("=")  # noqa: E731
    jwk_pub = {"kty": "EC", "crv": "P-256", "x": b64u(jwk_x_bytes if jwk_x_bytes is not None else n.x.to_bytes(32, "big")), "y": b64u(n.y.to_bytes(32, "big"))}
    if isinstance(header_txt, str) and '"jwk"' not in header_txt:   # r5: the snapshotted key is provenance_class jwk_header, so the signed header must carry the SAME jwk (reconciled at verify)
        header_txt = header_txt.rstrip()[:-1] + ',"jwk":' + json.dumps(jwk_pub, separators=(",", ":")) + "}"
    ht = header_txt.encode() if isinstance(header_txt, str) else header_txt; pt = payload_txt.encode() if isinstance(payload_txt, str) else payload_txt
    si = b64u(ht) + "." + b64u(pt); r, s_ = decode_dss_signature(sk.sign(si.encode("ascii"), ec.ECDSA(hashes.SHA256())))
    compact = si + "." + b64u(r.to_bytes(32, "big") + s_.to_bytes(32, "big")) + "~" + "".join(x + "~" for x in disclosures) + (kb or "")
    jwk = jwk_pub
    ev = {"evidence_format": base["evidence_format"], "subject": "oracle r2", "created_utc": "2026-09-22T00:00:00Z",
          "artifacts": [{"name": "intent", "sd_jwt_compact": compact, "header": json.loads(ht) if isinstance(header_txt, str) else None, "key": {"jwk": jwk, "provenance_class": "jwk_header"},
                         "resolved_claims": resolved, "kb_jwt": {"present": bool(kb)}, "verified_at_build": {"signature_ok": True, "disclosures_ok": True}}],   # 1.4.0: `present` must agree with the compact (SPEC §9.1)
          "bindings": [], "honest_scope": base["honest_scope"]}
    return rehash(ev)


# ── 1.8.0 — SPEC §12, the `not_before` block: a pack built by the reference with real NIST pulses (spec/vectors/beacon),
# the SWIFT registry example IBANs as commitments and test names, then generated variants (unknown keys at every level,
# wrong types, missing keys, malformed values, moved commitments, another pulse or certificate, an impossible time, a
# creation before the beacon). No TSA token: NB3's upper bound (a TSA-VERIFIED genTime) is openssl-only, so the window rule
# with a genTime is compared below by calling both verifiers' functions directly (nb_parity).
NB_VDIR = os.path.join(ROOT, "spec", "vectors", "beacon")
NB_IBANS = ("GB82WEST12345698765432", "DE89370400440532013000")
NB_SALTS = {m: bytes([i]) * 16 for i, m in enumerate(("payer_iban_commitment", "payee_iban_commitment", "payer_name_commitment",
                                                     "payer_details_commitment", "payee_name_commitment"), 1)}


def _nb_pulse(name):
    return _load(os.path.join(NB_VDIR, name))["pulse"]


def _nb_block(ap2, names=True):
    p, prev = _nb_pulse("chain2_2030310.json"), _nb_pulse("chain2_2030309.json")
    extra = {"payer_name": "Oracle Test Payer", "payer_details": "1 Oracle Street, Testville", "payee_name": "Oracle Caf\u00e9 Merchant"} if names else {}
    pay = ap2.make_payment(payment_id="E2E-ORACLE-1", amount="12.50", currency="EUR", payer_iban=NB_IBANS[0], payee_iban=NB_IBANS[1],
                           beacon={"source": "nist-beacon-2.0", "chain_index": 2, "pulse_index": 2030310, "output_value": p["outputValue"]},
                           salts=NB_SALTS, record_salt=b"\x42" * 16, **extra)
    with open(os.path.join(NB_VDIR, "cert_chain2.pem"), encoding="ascii") as fh:
        cert = fh.read()
    return {"profile": "ap2-evidence-pack.not-before/1", "payment": pay, "mandate": {"artifact": "payment", "amount_claim": "payment_amount"},
            "pulses": {"pulse": p, "previous_pulse": prev, "certificate": cert}}


NB_CLAIMS = {"vct": "mandate.payment.1", "transaction_id": "b3JhY2xlLXRyYW5zYWN0aW9u", "payee": {"id": "merchant-oracle-1", "name": "Oracle Test Merchant"},
             "payment_amount": {"amount": 1250, "currency": "EUR"}, "payment_instrument": {"id": "instrument-oracle-1", "type": "card"}}


def _nb_pack(d, names=True, claims=None, tag="", amount_claim="payment_amount", build=True):
    """The base pack, built by the reference of THIS tree (the builder; the verifier under test may be another checkout).
    `build=False`: the mandate signed and sealed by hand (a block the builder would refuse: NB2 not verified)."""
    import ap2_evidence as ap2
    sk, n = _fresh_key()
    claims = NB_CLAIMS if claims is None else claims
    out = os.path.join(d, "nb_base%s%s.json" % ("" if names else "_nonames", tag))
    blk = _nb_block(ap2, names); blk["mandate"]["amount_claim"] = amount_claim
    token = _sign_compact(sk, n, json.dumps(claims, separators=(",", ":")))
    if build:
        ap2.build_evidence([{"name": "payment", "sd_jwt": token}], out, not_before=blk)
        return out, _load(out)
    ap2.build_evidence([{"name": "payment", "sd_jwt": token}], out)
    ev = _load(out); ev["not_before"] = blk; ev = rehash(ev)
    with open(out, "w", encoding="utf-8") as fh:
        json.dump(ev, fh)
    return out, ev


# ── 1.9.0 — SPEC §2.1, §4, §6.9: AP2 chains in their native form, built by the reference of THIS tree from the vectors in
# spec/vectors/ap2_chains (a chain and a receipt emitted with the AP2 SDK; goodmeta/ap2-conformance, Apache-2.0), then the
# policy flag met and unmet and the three new members (`chain_cnf`, `chain_from`, `over`) given wrong values, removed and
# moved, each with the digest recomputed.
CHAIN_VDIR = os.path.join(ROOT, "spec", "vectors", "ap2_chains")


def _chain_cases(d, w):
    import ap2_evidence as ap2
    def rd(name):
        with open(os.path.join(CHAIN_VDIR, name), encoding="utf-8") as fh:
            return fh.read().strip()
    keys = {"chain": json.loads(rd("sdk_issuer_pub.json")), "receipt": json.loads(rd("sdk_mpp_pub.json"))}
    cases = {}
    packs = {}
    for tag, chain in (("a", "sdk_chainA.txt"), ("b", "sdk_chainB.txt")):
        packs[tag] = os.path.join(d, "chain_%s.json" % tag)
        ap2.build_evidence([{"name": "chain", "sd_jwt": rd(chain)}, {"name": "receipt", "sd_jwt": rd("sdk_receiptA.jwt") + "~"}], packs[tag], keys=keys)
    cases["chain-valid"] = (packs["a"], [])
    cases["chain-require-binding-met"] = (packs["a"], ["--require-binding", "receipt->chain.1"])
    cases["chain-require-binding-two-met"] = (packs["a"], ["--require-binding", "receipt->chain.1", "--require-binding", "chain.1->chain.0"])
    cases["chain-require-binding-reversed"] = (packs["a"], ["--require-binding", "chain.1->receipt"])
    cases["chain-require-binding-to-root"] = (packs["a"], ["--require-binding", "receipt->chain.0"])
    cases["chain-require-binding-no-such-artifact"] = (packs["a"], ["--require-binding", "receipt->chain"])
    cases["chain-require-binding-one-of-two-unmet"] = (packs["a"], ["--require-binding", "receipt->chain.1", "--require-binding", "chain.0->chain.1"])
    cases["chain-receipt-of-another-mandate"] = (packs["b"], [])
    cases["chain-receipt-of-another-mandate-required"] = (packs["b"], ["--require-binding", "receipt->chain.1"])
    gm = {v["name"]: v for v in json.loads(rd("goodmeta_chain.json"))}
    for nm, vec in (("chain-3hop-valid", "valid_payment_3hop"), ("chain-3hop-issuer-jwt-hash", "valid_payment_3hop_issuer_jwt_hash"),
                    ("chain-aud-mismatch-declared-valid", "aud_mismatch"), ("chain-expired-declared-valid", "expired")):
        p = os.path.join(d, nm + ".json")
        ap2.build_evidence([{"name": "chain", "sd_jwt": gm[vec]["chain"]}], p, keys={"chain": {k: gm[vec]["rootKey"][k] for k in ("kty", "crv", "x", "y")}})
        cases[nm] = (p, [])
    base = _load(packs["a"])
    bi = next(i for i, b in enumerate(base["bindings"]) if b.get("over") == "issuer_jwt")
    bc = next(i for i, b in enumerate(base["bindings"]) if "over" not in b)
    def mut(name, f, flags=()):
        e = copy.deepcopy(base); f(e); cases["chain-" + name] = (w("chain_" + name, json.dumps(rehash(e))), list(flags))
    key1 = lambda e: e["artifacts"][1]["key"]  # noqa: E731
    for n, wv in enumerate((None, 1, True, [], {}, "", "compact", "issuer_jwt ", "Issuer_JWT", ["issuer_jwt"])):
        mut("over-wrong-%d" % n, lambda e, wv=wv: e["bindings"][bi].__setitem__("over", wv))
        mut("chain-from-wrong-%d" % n, lambda e, wv=wv: key1(e).__setitem__("chain_from", wv))
    mut("over-removed", lambda e: e["bindings"][bi].pop("over"))
    mut("over-removed-required", lambda e: e["bindings"][bi].pop("over"), ["--require-binding", "receipt->chain.1"])
    mut("over-added-to-compact-binding", lambda e: e["bindings"][bc].__setitem__("over", "issuer_jwt"))
    # SPEC §4: a record without the bindings over the issuer JWT (all of them) is a pack as 1.8.x built it — valid, the
    # policy met on the recomputed set; the compact one left out instead is a mismatch
    mut("over-binding-not-recorded", lambda e: e["bindings"].pop(bi))
    mut("over-binding-not-recorded-required", lambda e: e["bindings"].pop(bi), ["--require-binding", "receipt->chain.1"])
    mut("compact-binding-not-recorded", lambda e: e["bindings"].pop(bc))
    mut("no-binding-recorded", lambda e: e.__setitem__("bindings", []))
    cases["chain-built-by-1.8.0"] = (os.path.join(CHAIN_VDIR, "pack_built_by_1.8.0.json"), [])
    cases["chain-built-by-1.8.0-required"] = (os.path.join(CHAIN_VDIR, "pack_built_by_1.8.0.json"), ["--require-binding", "receipt->closed"])
    mut("from-nothing", lambda e: key1(e).__setitem__("chain_from", "nope"))
    mut("from-itself", lambda e: key1(e).__setitem__("chain_from", "chain.1"))
    mut("from-the-receipt", lambda e: key1(e).__setitem__("chain_from", "receipt"))
    mut("from-removed", lambda e: key1(e).pop("chain_from"))
    mut("class-supplied-keeping-from", lambda e: key1(e).__setitem__("provenance_class", "supplied"))
    mut("class-supplied-no-from", lambda e: (key1(e).__setitem__("provenance_class", "supplied"), key1(e).pop("chain_from")))   # a hop under a supplied key: valid, no chain_hop
    mut("root-as-chain-cnf", lambda e: (e["artifacts"][0]["key"].__setitem__("provenance_class", "chain_cnf"), e["artifacts"][0]["key"].__setitem__("chain_from", "chain.1")))
    mut("key-not-the-cnf", lambda e: key1(e).__setitem__("jwk", e["artifacts"][0]["key"]["jwk"]))
    mut("hops-swapped", lambda e: e["artifacts"].insert(0, e["artifacts"].pop(1)))
    mut("root-tampered", lambda e: e["artifacts"][0].__setitem__("sd_jwt_compact", e["artifacts"][0]["sd_jwt_compact"].replace(".", ".e", 1)))   # the hop after it names an artifact that did not verify
    for where, get in (("binding", lambda e: e["bindings"][bi]), ("key", key1), ("artifact", lambda e: e["artifacts"][1]), ("top", lambda e: e)):
        for k in ("over", "chain_from", "chain_hop"):
            if (where, k) not in (("binding", "over"), ("key", "chain_from")):
                mut("unknown-%s-in-%s" % (k, where), lambda e, get=get, k=k: get(e).__setitem__(k, "issuer_jwt"))
    return cases


def _nb_cases(d, w):
    cases = {}
    base_path, base = _nb_pack(d)
    cases["nb-valid"] = (base_path, [])
    def mut(name, f):
        e = copy.deepcopy(base); f(e); cases["nb-" + name] = (w("nb_" + name, json.dumps(rehash(e))), [])
    nbk = lambda e: e["not_before"]  # noqa: E731
    mut("created-before-beacon", lambda e: e.__setitem__("created_utc", "2026-11-16T13:10:59Z"))
    mut("created-at-beacon", lambda e: e.__setitem__("created_utc", "2026-11-16T13:11:00Z"))
    mut("created-impossible-date", lambda e: e.__setitem__("created_utc", "2026-02-30T00:00:00Z"))
    mut("amount-not-the-mandate", lambda e: nbk(e)["payment"].__setitem__("amount", "12.51"))
    mut("amount-trailing-zeros", lambda e: nbk(e)["payment"].__setitem__("amount", "12.5000"))
    mut("amount-sub-cent", lambda e: nbk(e)["payment"].__setitem__("amount", "12.505"))
    mut("currency-not-the-mandate", lambda e: nbk(e)["payment"].__setitem__("currency", "USD"))
    mut("currency-no-minor-table", lambda e: nbk(e)["payment"].__setitem__("currency", "SEK"))
    mut("mandate-not-in-pack", lambda e: nbk(e)["mandate"].__setitem__("artifact", "other"))
    mut("amount-claim-not-found", lambda e: nbk(e)["mandate"].__setitem__("amount_claim", "payment_amount.amount.x"))
    mut("amount-claim-not-amount", lambda e: nbk(e)["mandate"].__setitem__("amount_claim", "payee"))
    mut("amount-claim-path-index", lambda e: nbk(e)["mandate"].__setitem__("amount_claim", "payment_instrument[0]"))
    mut("amount-claim-path-dots", lambda e: nbk(e)["mandate"].__setitem__("amount_claim", "payment_amount..amount"))
    def swap(e):
        p = nbk(e)["payment"]; p["payer_iban_commitment"], p["payee_iban_commitment"] = p["payee_iban_commitment"], p["payer_iban_commitment"]
    mut("moved-commitments-swapped", swap)
    mut("moved-commitment-iban-to-name", lambda e: nbk(e)["payment"].__setitem__("payee_name_commitment", nbk(e)["payment"]["payer_iban_commitment"]))
    mut("names-absent", lambda e: [nbk(e)["payment"].pop(k) for k in ("payer_name_commitment", "payer_details_commitment", "payee_name_commitment")])
    mut("beacon-value-of-predecessor", lambda e: nbk(e)["payment"]["beacon"].__setitem__("output_value", nbk(e)["pulses"]["previous_pulse"]["outputValue"]))
    mut("beacon-value-lower-case", lambda e: nbk(e)["payment"]["beacon"].__setitem__("output_value", nbk(e)["payment"]["beacon"]["output_value"].lower()))
    mut("beacon-index-other", lambda e: nbk(e)["payment"]["beacon"].__setitem__("pulse_index", 2030309))
    mut("beacon-chain-other", lambda e: nbk(e)["payment"]["beacon"].__setitem__("chain_index", 1))
    mut("pulse-of-chain-1", lambda e: nbk(e)["pulses"].__setitem__("pulse", _nb_pulse("chain1_1000.json")))
    with open(os.path.join(NB_VDIR, "cert_chain1.pem"), encoding="ascii") as fh:
        cert1 = fh.read()
    mut("certificate-of-chain-1", lambda e: nbk(e)["pulses"].__setitem__("certificate", cert1))
    mut("certificate-twice", lambda e: nbk(e)["pulses"].__setitem__("certificate", nbk(e)["pulses"]["certificate"] * 2))
    def leftover(e):   # 1.16.0: the same bytes in another spelling (the four bits after the last byte not zero): refused by both
        c = nbk(e)["pulses"]["certificate"]; i = c.index("=") - 1
        nbk(e)["pulses"]["certificate"] = c[:i] + chr(ord(c[i]) + 1) + c[i + 1:]
    mut("certificate-base64-leftover-bits", leftover)
    def pswap(e):
        q = nbk(e)["pulses"]; q["pulse"], q["previous_pulse"] = q["previous_pulse"], q["pulse"]
    mut("pulses-swapped", pswap)
    mut("predecessor-is-the-pulse", lambda e: nbk(e)["pulses"].__setitem__("previous_pulse", copy.deepcopy(nbk(e)["pulses"]["pulse"])))
    mut("predecessor-status-1", lambda e: nbk(e)["pulses"]["previous_pulse"].__setitem__("statusCode", 1))
    mut("pulse-impossible-time", lambda e: nbk(e)["pulses"]["pulse"].__setitem__("timeStamp", "2026-02-30T13:11:00.000Z"))
    mut("pulse-time-moved", lambda e: nbk(e)["pulses"]["pulse"].__setitem__("timeStamp", "2026-11-16T13:12:00.000Z"))
    for which in ("pulse", "previous_pulse"):
        for k in ("localRandomValue", "precommitmentValue", "outputValue", "signatureValue"):
            def flip(e, which=which, k=k):
                s = nbk(e)["pulses"][which][k]; nbk(e)["pulses"][which][k] = ("0" if s[7] != "0" else "1").join((s[:7], s[8:]))
            mut(f"bitflip-{which}-{k}", flip)
    # unknown keys at every level
    for path in ((), ("payment",), ("payment", "beacon"), ("mandate",), ("pulses",), ("pulses", "pulse"), ("pulses", "previous_pulse"),
                 ("pulses", "pulse", "external"), ("pulses", "previous_pulse", "listValues", 2)):
        def unk(e, path=path):
            t = nbk(e)
            for k in path:
                t = t[k]
            t["x_unknown"] = "1"
        mut("unknown-key-" + "-".join(map(str, path or ("top",))), unk)
    mut("unknown-key-top-level-z", lambda e: nbk(e).__setitem__("zz", 1))
    # missing keys and wrong types, every member of the four objects of this format
    for path in ((), ("payment",), ("payment", "beacon"), ("mandate",), ("pulses",)):
        obj = nbk(base)
        for k in path:
            obj = obj[k]
        for k in list(obj):
            def miss(e, path=path, k=k):
                t = nbk(e)
                for p in path:
                    t = t[p]
                del t[k]
            mut("missing-" + "-".join(path + (k,)), miss)
            for tn, wv in (("null", None), ("true", True), ("int", 1), ("str", "x"), ("list", []), ("obj", {})):
                if type(wv) is type(obj[k]):
                    continue
                def wrong(e, path=path, k=k, wv=wv):
                    t = nbk(e)
                    for p in path:
                        t = t[p]
                    t[k] = copy.deepcopy(wv)
                mut("type-" + "-".join(path + (k, tn)), wrong)
    for nm, k, v in (("amount-zero", "amount", "0.00"), ("amount-leading-zero", "amount", "012.50"), ("amount-five-decimals", "amount", "12.50000"),
                     ("amount-exponent", "amount", "1e3"), ("amount-space", "amount", " 12.50"), ("currency-lower", "currency", "eur"),
                     ("currency-four", "currency", "EURO"), ("pid-empty", "payment_id", ""), ("pid-36", "payment_id", "x" * 36),
                     ("pid-leading-space", "payment_id", " E2E"), ("pid-trailing-space", "payment_id", "E2E "), ("pid-underscore", "payment_id", "E2E_1"),
                     ("pid-non-ascii", "payment_id", "E2Eé"), ("pid-newline", "payment_id", "E2E\n1"), ("salt-short", "record_salt", "ab" * 15),
                     ("salt-long", "record_salt", "ab" * 65), ("salt-upper", "record_salt", "AB" * 16), ("salt-odd", "record_salt", "a" * 33),
                     ("commitment-upper", "payer_iban_commitment", "AB" * 32), ("commitment-short", "payee_iban_commitment", "ab" * 31),
                     ("commitment-not-hex", "payer_name_commitment", "g" * 64), ("commitment-clear-iban", "payer_iban_commitment", NB_IBANS[0])):
        mut("value-" + nm, lambda e, k=k, v=v: nbk(e)["payment"].__setitem__(k, v))
    for nm, k, v in (("chain-negative", "chain_index", -1), ("pulse-zero", "pulse_index", 0), ("pulse-negative", "pulse_index", -5),
                     ("output-127", "output_value", "A" * 127), ("output-129", "output_value", "A" * 129), ("output-not-hex", "output_value", "G" * 128)):
        mut("beacon-" + nm, lambda e, k=k, v=v: nbk(e)["payment"]["beacon"].__setitem__(k, v))
    mut("mandate-artifact-empty", lambda e: nbk(e)["mandate"].__setitem__("artifact", ""))
    mut("mandate-claim-empty", lambda e: nbk(e)["mandate"].__setitem__("amount_claim", ""))
    def chain1(e):
        for k in ("pulse", "previous_pulse"):
            q = nbk(e)["pulses"][k]; q["chainIndex"] = 1; q["uri"] = q["uri"].replace("/chain/2/", "/chain/1/")
        nbk(e)["payment"]["beacon"]["chain_index"] = 1
    mut("pulses-claim-chain-1-with-the-chain-2-certificate", chain1)
    mut("pulse-uri-http", lambda e: nbk(e)["pulses"]["pulse"].__setitem__("uri", nbk(e)["pulses"]["pulse"]["uri"].replace("https:", "http:")))
    mut("pulse-day-31-of-november", lambda e: nbk(e)["pulses"]["pulse"].__setitem__("timeStamp", "2026-11-31T13:11:00.000Z"))
    mut("mandate-claims-altered", lambda e: e["artifacts"][0]["resolved_claims"]["payment_amount"].__setitem__("amount", 1251))
    # mandates of other shapes (signed here; the builder refuses the ones whose NB2 does not verify, so they are sealed by hand)
    for tag, claims, path in (("-amount-extra-key", dict(NB_CLAIMS, payment_amount={"amount": 1250, "currency": "EUR", "x": 1}), "payment_amount"),
                              ("-amount-boolean", dict(NB_CLAIMS, payment_amount={"amount": True, "currency": "EUR"}), "payment_amount"),
                              ("-path-index-then-key", dict(NB_CLAIMS, wrap=[{"p": {"amount": 1250, "currency": "EUR"}}]), "wrap[0]p"),
                              ("-path-in-list", dict(NB_CLAIMS, wrap=[{"p": {"amount": 1250, "currency": "EUR"}}]), "wrap[0].p"),
                              ("-payee-in-delegate", dict({k: v for k, v in NB_CLAIMS.items() if k != "payee"}, delegate_payload=[{"payee": {"id": "m-d", "name": "Delegate Payee"}}]), "payment_amount")):
        pth, _ = _nb_pack(d, claims=claims, tag=tag, amount_claim=path, build=False)
        cases["nb-mandate" + tag] = (pth, [])
    _, ev1 = _nb_pack(d, claims=dict(NB_CLAIMS, payment_amount={"amount": True, "currency": "EUR"}), tag="-cent", build=False)
    ev1["not_before"]["payment"]["amount"] = "0.01"; cases["nb-mandate-amount-true-vs-0.01"] = (w("nb_cent", json.dumps(rehash(ev1))), [])
    mut("profile-other", lambda e: nbk(e).__setitem__("profile", "ap2-evidence-pack.not-before/2"))
    mut("source-other", lambda e: nbk(e)["payment"]["beacon"].__setitem__("source", "curby"))
    mut("clear-iban-member", lambda e: nbk(e)["payment"].__setitem__("payer_iban", NB_IBANS[0]))
    mut("not-an-object", lambda e: e.__setitem__("not_before", [1]))
    txt = json.dumps(rehash(copy.deepcopy(base)))
    cases["nb-duplicate-key"] = (w("nb_dup", txt.replace('"payment_id": ', '"payment_id": "DUP", "payment_id": ', 1)), [])
    # the block outside the digest: beside the seal, as an anchor entry
    e = copy.deepcopy(base); blk = e.pop("not_before"); e = rehash(e); e["rfc3161_timestamp"] = dict(e.get("rfc3161_timestamp") or {"anchored": False}, not_before=blk)
    cases["nb-beside-the-seal"] = (w("nb_beside", json.dumps(e)), [])
    e = copy.deepcopy(base); blk = e.pop("not_before"); e = rehash(e); e["anchors"] = [dict(blk, mechanism="rfc3161", tsr_b64="AA==")]
    cases["nb-in-anchors"] = (w("nb_anchor", json.dumps(e)), [])
    # changed after sealing, digest NOT recomputed
    e = copy.deepcopy(base); e["not_before"]["payment"]["amount"] = "12.51"; cases["nb-changed-not-resealed"] = (w("nb_nores", json.dumps(e)), [])
    return cases


def nb_function_parity(d):
    """The window rule with an upper bound, and the disclosures, called directly in both verifiers (same pack, same inputs)."""
    import ap2_evidence as ap2
    path, ev = _nb_pack(d)
    path2, _ = _nb_pack(d, names=False)
    window = [None, "20261116131059Z", "20261116131059.999Z", "20261116131100Z", "20261116131100.5Z", "20261116150000Z"]
    good = [("payer_iban_commitment", NB_IBANS[0]), ("payee_iban_commitment", NB_IBANS[1]), ("payer_name_commitment", "Oracle Test Payer"),
            ("payer_details_commitment", "1 Oracle Street, Testville"), ("payee_name_commitment", "Oracle Caf\u00e9 Merchant")]
    disc = []
    for m, v in good:
        disc.append({"member": m, "salt": NB_SALTS[m].hex(), "value": v})                                   # matches
        disc.append({"member": m, "salt": NB_SALTS["payee_name_commitment" if m != "payee_name_commitment" else "payer_name_commitment"].hex(), "value": v})
        disc.append({"member": m, "salt": NB_SALTS[m].hex(), "value": v + "X"})
    s1 = NB_SALTS["payer_iban_commitment"].hex()
    for v in ("gb82 west 1234 5698 7654 32", "GB82WEST12345698765433", "GB82WEßT12345698765432", "GB82WEſT12345698765432",
              "GB00WEST12345698765432", "GB82", "\ud800GB82WEST12345698765432", NB_IBANS[1]):
        disc.append({"member": "payer_iban_commitment", "salt": s1, "value": v})
    s5 = NB_SALTS["payee_name_commitment"].hex()
    for v in ("Oracle Caf\u00e9 Merchant ", "Oracle Cafe\u0301 Merchant", "\ud800", "x" * 1025, "", "x" * 1024, "\U0001f600" * 1024, "\U0001f600" * 1025):
        disc.append({"member": "payee_name_commitment", "salt": s5, "value": v})
    disc.append({"member": "payee_iban_commitment", "salt": s1, "value": NB_IBANS[0]})                       # one member's value on another
    for bad in ({"member": "payer_iban", "salt": s1, "value": "x"}, {"member": "payer_iban_commitment", "salt": s1[:-2], "value": "x"},
                {"member": "payer_iban_commitment", "salt": s1.upper(), "value": "x"}, {"member": "payer_iban_commitment", "salt": s1},
                {"member": "payer_iban_commitment", "salt": s1, "value": 5}, {"member": "payer_iban_commitment", "salt": s1, "value": "x", "z": 1}, ["x"]):
        disc.append(bad)
    jobs = [(path, window, disc), (path2, [None], [{"member": "payer_name_commitment", "salt": s5, "value": "x"},
                                                  {"member": "payer_iban_commitment", "salt": s1, "value": NB_IBANS[0]}])]
    rows = []
    for pth, win, dl in jobs:
        evp = _load(pth)
        arts = [{"signature_ok": True, "claims_match": True} for _ in evp["artifacts"]]
        def pyd(x):
            try:
                return ap2.check_disclosure(pth, x)
            except (ap2.Ap2EvidenceError, ValueError):
                return "refused"
        py = {"window": [ap2.check_not_before(evp["not_before"], evp, arts, g) for g in win], "disclosures": [pyd(x) for x in dl]}
        job = os.path.join(d, "nb_job.json")
        with open(job, "w", encoding="utf-8") as fh:
            json.dump({"pack": pth, "window": win, "disclosures": dl}, fh)
        out = subprocess.run([NODE, os.path.join(os.path.dirname(JS[1]), "nb_parity.mjs"), job], capture_output=True, text=True, timeout=120, encoding="utf-8")
        try:
            js = json.loads(out.stdout)
        except ValueError:
            js = {"window": ["CRASH"] * len(win), "disclosures": ["CRASH"] * len(dl)}
        for i, g in enumerate(win):
            rows.append((f"nb-window-genTime-{g}-{os.path.basename(pth)}", py["window"][i], js["window"][i]))
        for i, x in enumerate(dl):
            rows.append((f"nb-disclosure-{i}-{os.path.basename(pth)}", py["disclosures"][i], js["disclosures"][i]))
    return rows


CLI = {"cli-repeated-min-anchors": ["V", "--min-anchors", "1", "--min-anchors", "1"],   # 1.15.0: the last was taken, the first dropped in silence
       "cli-repeated-min-anchors-eq": ["V", "--min-anchors=1", "--min-anchors", "1"],
       "cli-repeated-tsa-cert": ["V", "--tsa-cert", "TSA", "--tsa-cert", "TSA"],
       "cli-no-path": [], "cli-unknown-flag": ["V", "--no-such"], "cli-two-positionals": ["V", "V"], "cli-empty-path": [""], "cli-help": ["--help"], "cli-h": ["-h"],
       "cli-double-dash": ["--", "V"], "cli-bool-with-value": ["V", "--require-pq=1"], "cli-key-empty": ["V", "--trusted-producer-key", ""], "cli-key-missing-value": ["V", "--trusted-producer-key"],
       "cli-key-flag-as-value": ["V", "--trusted-producer-key", "--require-pq"], "cli-key-no-alg": ["V", "--trusted-producer-key", "abc"], "cli-tsa-cert-empty": ["V", "--tsa-cert", ""], "cli-repeated-key-empty-first": ["V", "--trusted-producer-key", "", "--trusted-producer-key", "ed25519=AA=="],
       "cli-eq-form-verdict": ["V", "--trusted-producer-key=ed25519=AA=="], "cli-bare-no-subcommand": ["BARE"],
       "cli-trust-anchor-empty": ["V", "--trust-anchor", ""], "cli-trust-anchor-eq-empty": ["V", "--trust-anchor="],   # r9: the flag added in r8 was outside the reference's grammar
       "cli-trust-anchor-flag-value": ["V", "--trust-anchor", "--require-pq"],   # r3: no "verify" prefix at all
       # 1.9.0 — SPEC §6.9: --require-binding IN->TO, both names non-empty, one "->"
       "cli-require-binding-no-arrow": ["V", "--require-binding", "a"], "cli-require-binding-no-in": ["V", "--require-binding", "->b"],
       "cli-require-binding-no-to": ["V", "--require-binding", "a->"], "cli-require-binding-two-arrows": ["V", "--require-binding", "a->b->c"],
       "cli-require-binding-empty": ["V", "--require-binding", ""], "cli-require-binding-missing-value": ["V", "--require-binding"],
       "cli-require-binding-flag-as-value": ["V", "--require-binding", "--require-pq"], "cli-require-binding-eq-empty": ["V", "--require-binding="],
       "cli-require-binding-unmet-verdict": ["V", "--require-binding", "a->b"], "cli-require-binding-eq-form-verdict": ["V", "--require-binding=a->b"]}


def main():
    if NODE is None:
        print("node absent: the JS verifier cannot be measured"); return 2
    tmp = tempfile.mkdtemp(); diffs = 0; n = 0
    try:
        cases = build_cases(tmp)
        only_nb = os.environ.get("AP2_ORACLE_ONLY_NB") == "1"   # the not_before cases alone (fast: the hand mutants of SPEC §12)
        if only_nb:
            cases = {k: v for k, v in cases.items() if k.startswith("nb-")}
        only_v112 = os.environ.get("AP2_ORACLE_ONLY_V112") == "1"   # 1.12.0: the cases of the 1.12.0 rules alone (fast)
        if only_v112:
            cases = {k: v for k, v in cases.items() if k.startswith(V112_PREFIXES)}
            only_nb = True   # the not_before function cases and the CLI table are not 1.12.0's
        declared = 0
        for name, (path, flags) in cases.items():
            if name in REFUSALS:   # declared reason, checked in each verifier (not only their agreement)
                py, js = refusal_of(PY, path), refusal_of(JS, path); n += 1
                ok = REFUSALS[name] in py and REFUSALS[name] in js and py != "valid" and js != "valid"; diffs += 0 if ok else 1
                print(f"  [{'OK ' if ok else 'DIFF'}] {name:34} declared refusal {REFUSALS[name]!r}: py={py[:70]!r} js={js[:70]!r}")
                continue
            py, js = run(PY, path, flags), run(JS, path, flags); n += 1
            if name in POSITIVE_CONTROLS and py[0] is not True:   # a positive control that does not verify proves nothing
                diffs += 1; print(f"  [DIFF] {name:34} positive control did not verify: py={py[:3]}"); continue
            if name in OPENSSL_VECTORS and openssl_vector_divergence(OPENSSL_VECTORS[name], py, js):
                declared += 1; print(f"  [DECL] {name:34} py={py[:1]} js={js[:1]}  <- declared (1.6.0 rule): TSA/chain verification is openssl-only"); continue
            if name in DECLARED and _matches_declared(name, py, js):
                declared += 1; print(f"  [DECL] {name:34} py={py} js={js}  <- declared: " + ("TSA verification" if "tsa-cert" in name else "chain validation") + " is openssl-only"); continue
            ok = py == js; diffs += 0 if ok else 1
            print(f"  [{'OK ' if ok else 'DIFF'}] {name:34} py={py} js={js}")
        n_nbf = 0
        n_pay = 0
        for name, py, js in payments_parity(tmp):   # 1.12.0 — SPEC §14: the payment evaluation, receipt against receipt
            ok = py == js; diffs += 0 if ok else 1; n += 1; n_pay += 1
            print(f"  [{'OK ' if ok else 'DIFF'}] {name:34} met py={py.get('met')} js={js.get('met')} states={[e['state'] for e in py.get('evaluations', [])]}")
        for name, py, js in ([] if only_v112 else nb_function_parity(tmp)):   # 1.8.0 — SPEC §12: the window rule and the disclosures, called directly
            ok = py == js; diffs += 0 if ok else 1; n += 1; n_nbf += 1
            print(f"  [{'OK ' if ok else 'DIFF'}] {name:34} py={json.dumps(py, sort_keys=True)[:160]} js={json.dumps(js, sort_keys=True)[:160]}")
        valid = os.path.join(ROOT, "spec", "vectors", "ap2", "valid_signed.json")
        for name, argv in ({} if only_nb else CLI).items():
            bare = argv == ["BARE"]; args = [] if bare else [{"V": valid, "TSA": os.path.join(os.path.dirname(valid), "anchor_probe_tsa.crt")}.get(a, a) for a in argv]; row = {}
            for k, cmd in (("py", PY[:-1]), ("js", JS)):
                full = list(cmd) + (["verify"] if k == "py" and not bare else []) + args
                try:
                    out = subprocess.run(full, capture_output=True, text=True, timeout=60, encoding="utf-8")
                    try: row[k] = "verdict:" + str(json.loads(out.stdout).get("valid"))
                    except Exception: row[k] = "usage" if out.returncode == 2 and out.stdout == "" else f"exit{out.returncode}{'+stdout' if out.stdout else ''}"   # r3: usage = exit 2 AND nothing on stdout
                except Exception: row[k] = "CRASH"
            want = "verdict:False" if name.endswith("-verdict") else "usage"   # the eq-form pins an unknown key: a verdict (not authentic), not usage
            ok = all(v == want for v in row.values()); diffs += 0 if ok else 1; n += 1
            print(f"  [{'OK ' if ok else 'DIFF'}] {name:34} expect {want}: {row}")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    if declared != len(DECLARED) + len(OPENSSL_VECTORS) and not only_nb:   # r2: a declared divergence that stops appearing (e.g. openssl absent) is reported, not silently counted OK
        print(f"  [WARN] declared divergences observed: {declared}/{len(DECLARED) + len(OPENSSL_VECTORS)} — the declaration no longer matches this machine"); diffs += 1
    n_vec = sum(1 for k in cases if k.startswith("vector-")); n_cli = 0 if only_nb else len(CLI)
    n_pos = sum(1 for k in cases if k in POSITIVE_CONTROLS)
    print(f"decomposition: {n_vec} vector runs + {len(cases) - n_vec - n_pos} hostile files + {n_pos} positive controls + {n_nbf} not_before function cases + {n_pay} payment evaluations + {n_cli} CLI cases = {n}")
    print(f"disagreements: {diffs}/{n} (declared: {declared})"); return 1 if diffs else 0


if __name__ == "__main__":
    sys.exit(main())
