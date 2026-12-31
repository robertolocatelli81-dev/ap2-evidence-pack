# ap2-evidence-pack

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.22539659.svg)](https://doi.org/10.5281/zenodo.22539659)

**Self-contained, offline-verifiable dispute evidence for agentic-payment SD-JWT mandates
(AP2 Checkout and Payment Mandates, and the delegation chains between them).**

Measured against the AP2 specification as published in `google-agentic-commerce/AP2` on 2026-09-22, whose mandates are
the **Checkout Mandate** and the **Payment Mandate** (the earlier Intent/Cart naming is gone from the spec; this README
used it until today). One hop of a delegation chain — `delegate_payload` carrying an array disclosure — parses and resolves here unchanged;
since 1.9.0 a whole chain in AP2's native form `<hop0>~~<hop1>...` is read too (below, "AP2 chains and receipts"). Since 1.12.0
the `vct` of a mandate is checked against the AP2 mandate type the builder declares (`--mandate-type payment.1=mandate.payment.1`,
sealed in the pack, checked by both verifiers; SPEC §2.2), as the reference SDK checks it against the type its caller chooses.

The [AP2 spec](https://ap2-protocol.org/ap2/specification/) tells implementers *what* to
keep for dispute resolution — the SD-JWTs with their disclosures, in compact serialization —
and deliberately leaves retrieval/retention mechanics out of scope. But financial
dispute/retention windows run to 5–7 years, and an ES256 mandate is re-verifiable at
dispute time only if the issuer's key material is still resolvable. Years later, JWKS
endpoints are gone and keys have rotated.

This tool turns a set of SD-JWT mandates into **one evidence file** that verifies
**offline, years later**:

- parses SD-JWT compact serialization and resolves selective disclosures **fail-closed**
  (unmatched, duplicate, or malformed disclosures are rejected, never ignored);
- verifies each **ES256** signature at build time and **snapshots the key material used**,
  tagged with an explicit provenance class — `supplied` (caller vouches), `x5c_header`, `jwk_header`,
  `jwks_fetched` (TLS witness at capture) — declared rather than flattened; a key the caller names
  (`--key` or `--jwks-url`) always wins over header material, and the header key sources not used are
  named and must name the same key (1.7.3, below);
- verifies **KB-JWT holder binding** against the issuer payload's `cnf.jwk` (three
  states: verified / invalid → build refused / present-but-unverifiable, never painted green);
- recomputes **cross-mandate hash bindings** from the exact compact serializations
  (hex and base64url SHA-256);
- seals everything under a canonical SHA-256 digest with an **optional RFC 3161
  timestamp**, so "this key material existed and verified at time T" is attested by a
  third-party clock — re-checked offline for binding (status + imprint) by both verifiers,
  and for TSA authenticity by the reference when the TSA certificate is supplied (`--tsa-cert`).

## Try it in 30 seconds

On real public data shipped in this repository, offline once installed and cloned: two consecutive pulses of the NIST
Randomness Beacon 2.0 (U.S. government work, `spec/vectors/beacon/README.md`) and the JOSE header of the Open Payment
Mandate token of AP2's documentation (google-agentic-commerce/AP2 at `e1ea56d`, Apache-2.0, copied verbatim in
`test_ap2_restriction.py`):

```bash
pip install ap2-evidence-pack==1.17.0
git clone --depth 1 https://github.com/robertolocatelli81-dev/ap2-evidence-pack && cd ap2-evidence-pack/spec/vectors/beacon
python3 -c "import json, ap2_nist_beacon as B; L=lambda f: json.load(open(f))['pulse']; c=open('cert_chain2.pem').read(); [print(B.verify_pair(L(a), L(b), c, B.PINNED)['reason'] or 'verified', a) for a, b in (('chain2_2030310.json', 'chain2_2030309.json'), ('chain2_2030309.json', 'chain2_2030310.json'))]"
cd ../../.. && python3 -c "import base64, json, ap2_evidence as A, test_ap2_restriction as T; h = json.loads(base64.urlsafe_b64decode(T.AP2_PAY_OPEN.split('.')[0] + '==')); print(h); print(A.check_jose_header(h, 'example+sd-jwt', ['ES256'])); print(A.check_jose_profile(h, 'sd-jwt-vc', ['ES256']))"
```

Output (measured on 2026-12-22 on the 1.14.0 tree, Python 3.11, network off; the same five lines as 1.10.0 gave on 2026-11-22):

```
verified chain2_2030310.json
pulse_mismatch chain2_2030309.json
{'alg': 'ES256', 'typ': 'example+sd-jwt', 'kid': 'agent-provider-key-1'}
{'ok': True, 'why': None, 'typ': 'example+sd-jwt', 'alg': 'ES256'}
{'ok': False, 'why': 'typ_mismatch', 'typ': 'example+sd-jwt', 'alg': 'ES256', 'profile': 'sd-jwt-vc'}
```

The pulse of 13:11 UTC verifies with its predecessor (signature, outputValue, link, period, commitment), the pair in the
wrong order does not. The AP2 header passes the check against the `typ` it declares, and is refused under the SD-JWT VC
profile, whose `typ` is `dc+sd-jwt` (draft-ietf-oauth-sd-jwt-vc-27 §2.2.1).

## Usage

```bash
pip install ap2-evidence-pack   # PyPI since 1.7.3 (or the index of Install, same files); cryptography >= 48 comes with it

python3 examples/make_samples.py     # generates sample checkout.sdjwt + payment.sdjwt
python3 ap2_evidence.py build evidence.json checkout=checkout.sdjwt payment=payment.sdjwt \
        [--key name=jwk.json] [--jwks-url name=https://...] [--tsa http://tsa.example]...   # 1.5.0: --tsa may repeat
python3 ap2_evidence.py stamp evidence.json --tsa http://tsa2.example   # 1.5.0: add one more time anchor to an existing pack

python3 ap2_evidence.py verify evidence.json     # offline, fail-closed; exit 0/1 (74: a check not run here, with the receipt, or the receipt not written)
python3 ap2_evidence.py verify evidence.json --trusted-producer-key ed25519=<b64> --trusted-producer-key ml-dsa-65=<b64> --require-pq --require-anchor   # relying-party policy (1.1.0)
python3 ap2_evidence.py verify evidence.json --min-anchors 2 --tsa-cert tsa-bundle.pem   # 1.5.0: two distinct anchors, each TSA-verified
python3 ap2_evidence.py verify evidence.json --trusted-producer-key ed25519=<b64> --trust-set-complete   # 1.6.0: the pinned set is complete
python3 ap2_evidence.py restriction evidence.json [--tsa-cert PEM]   # 1.7.0: SPEC §11, each restriction record of the pack judged against its original (reference only)
python3 ap2_evidence.py payments evidence.json [--tsa-cert PEM]      # 1.12.0: SPEC §14, each payment judged against its mandate; budget and recurrence summed over the pack
python3 ap2_evidence.py build evidence.json pay=chain.sdjwt --key pay=root.jwk --mandate-type pay.0=mandate.payment.open.1 --mandate-type pay.1=mandate.payment.1   # 1.12.0: SPEC §2.2
python3 ap2_evidence.py build evidence.json open=open.sdjwt --status-token open=statuslist.jwt   # 1.12.0: SPEC §2.3, the Token Status List state sealed; verify reports it offline (or --status-fetch open)
python3 ap2_evidence.py build evidence.json open_payment=mandate.sdjwt --accept-integral-floats   # 1.7.2: see below
python3 ap2_evidence.py verify evidence.json --accept-integral-floats                             # 1.7.2: the same option to verify that pack
node verifiers/js/ap2-verify.mjs evidence.json   # the independent verifier, same flags and exit codes (limits below)
```

**Numbers inside a token (1.7.2, SPEC §3.1).** By default a number written with a fraction or an exponent inside an
SD-JWT — `10.0`, `1e2` — makes that artifact an error (`float '10.0' in the SD-JWT needs accept_integral_floats`): JSON Schema Core 2020-12 §6.3 says an integer "SHOULD NOT" be encoded with a fractional part, and this profile treats the exponent form the same way. The AP2 SDK at
`e1ea56d` writes a budget as a JSON float (`Budget(max=10)` signs `"max": 10.0`; from `1e16` up, an exponent). `--accept-integral-floats` (on `build`,
`verify`, `restriction` and, since 1.12.0, `payments`, and in the JS verifier) is the relying party's decision to read such a literal as its integer
when it is one within ±(2^53−1), decided on the digits, not through binary64; the signature is checked over the bytes as
signed. The receipt then says `accept_integral_floats: true` and lists, per artifact, `integral_literals_read`. A pack built
under the option verifies only under it. `0.29` is an error with or without the option. Measured 2026-11-03 on six open
payment mandates the SDK at `e1ea56d` minted (`max` 10, 10.0, 0.29, 250, 1000 JPY, 100 EUR): 1.7.2 refuses all six by
default; under the option it builds and verifies the five integral ones in both verifiers and refuses `0.29`.

**The key the caller names is the policy (1.7.3, SPEC §2 (a)–(d)).** `--key name=jwk.json` or `--jwks-url
name=https://…` is that artifact's verification key (the issuer's public JWK: since 1.11.2 its `kty`, `crv`, `x`, `y` and `kid`
are sealed in the pack and nothing else of it, and one with a private member is refused; a URL is sealed as given, so it
must not carry a credential — one with `user:password@` is refused — SPEC §2), whatever its protected header carries; the header's `x5c`, then
`jwk`, is used only when the caller names none (draft-ietf-oauth-sd-jwt-vc-27 §2.5: the key comes from a mechanism
"permitted for the given Issuer according to policy", and "The recipient's policy determines which mechanism applies to
an Issuer; the SD-JWT VC does not"). Measured 2026-11-03 on 1.7.2: a `--jwks-url` for a token carrying
`jwk` or `x5c` was never fetched and the header key was snapshotted, exit 0. Both flags for one artifact are a usage error
(exit 2). From a JWKS the key is the one usable ES256 key (EC P-256, no other `use`/`alg`, `key_ops` with `verify`) with
the token's `kid`, or the only usable key when the token has no `kid`; none or more than one is a refusal (up to 1.7.2
the first entry was taken). A header `jku`, `x5u`, `jwk` or `x5c` that is not where the key came from is named — in the
build result (`key_material_not_used`), the key's `note`, and the receipt (`ignored.key_material`) — and a `jwk` or `x5c`
there must name the same key: otherwise the build refuses and both verifiers report that artifact's error (this format's
choice: sd-jwt-vc-27 §2.5 forbids treating such inputs as identifying the Issuer unless policy binds them, and neither
it nor RFC 7515 makes them an error).

**Reading the verdict (1.6.0, SPEC §6.9).** Beside the twelve fields of §6 every receipt states `admission`
(`admitted`, or `refused` with a `refusal_class`: `format_unsupported`, `unknown_member`, `malformed`), and for an admitted
pack `states` — one state per subject (`sealed_content`, `holder_binding`, `time_anchor`, `producer_signature`,
`issuer_identity`), each `verified`, `contradicted` or `not_evaluated` with its `reasons` (vocabulary
`ap2-evidence-pack/states-1`, aligned with draft-krausz-verification-state-03, work in progress) — and `policy`
(`met`, and the requirements `unmet`). `not_evaluated` is never a pass and never tampering: `key_unresolved` (a producer
key outside your pinned set) is not `signature_invalid`, `tsa_not_checked` is a binding a self-issued token satisfies,
`instrument_failure` is this machine, not the pack. A refused pack carries `digest_ok: false` by construction: read
`admission` first. SPEC §10 is the reading for a relying party (with the mapping to ACP SEP #303 §7.4a).

Exit 74 (1.5.2): when the receipt cannot be written whole to stdout (`/dev/full`, a file that cannot grow under
`ulimit -f`, a reader that closed the pipe before the receipt was in it, stdout closed with `>&-`), `build`, `stamp` and
`verify` exit 74 whatever the outcome, with one line `receipt not written: <reason>` on stderr; `build` and `stamp` do the
same when they cannot write the pack itself. The same holds with `-u` or `PYTHONUNBUFFERED=1`. Bytes the pipe has taken
count as written: a reader that closes later (`| head -c 100` on a small receipt) is not seen. A stdout or stderr that is
a non-blocking pipe and full is waited for, as a blocking one would be, never reported as lost; in process, text the
caller left in `sys.stdout`'s buffer goes first and is waited for too. A refusal (1) or a usage message (2) that stderr
does not take (`2>/dev/full`, `2>&-`) is 74 too, and nothing goes to stdout. After a `stamp` that exits 74, the stderr
line says which: a reason ending `not stamped` (the pack could not be written, or, since 1.5.3, openssl could not be
started or did not answer for the query) leaves the pack unchanged, any other reason means the pack
holds the new anchor and only the receipt was lost (verify the pack before stamping again).
`build` writes the pack to a new file with an unpredictable name, created exclusively in the same directory, and renames
it onto the path only when it is whole, so a failed `build` leaves an earlier pack at that path as it was; a path that is
not a regular file (`/dev/stdout`, a FIFO) is written directly, and an existing pack in a directory this process cannot
write is now 74 (1.5.1 rewrote it in place). `pqcrypto.sigsuite.ProducerIdentity.save` writes the key file the same way,
mode 0600; a key file this process may not write (`chmod 400`) is refused with `PermissionError` and left as it was, as
in 1.5.1. A check asked for that cannot be run on this machine is 74, never a verdict: `verify --tsa-cert` and
`--trust-anchor` when the files openssl reads cannot be written (`cannot write a temporary file for openssl`), or when
openssl cannot be started, is killed by a signal (1.6.0) or gives no answer within its time limit (`cannot run openssl
here`). Since 1.6.0 that 74
comes WITH the complete receipt on stdout — the subject of that check `not_evaluated/instrument_failure`, the others
evaluated — and one line `check not run here: <reason>` on stderr (1.5.2–1.5.4: no receipt); the library raises
`Ap2WriteError` carrying that receipt in `.receipt`. A complete JSON on stdout is this case; nothing or a cut JSON is a
receipt not written (SPEC §6.10). openssl absent is not this case and is unchanged: the field is `null` (not measured; since
1.13.0 `tsa_verified` is `false` for a token signed over a digest outside SHA-2 and SHA-3, which is read without openssl;
since 1.14.0 also over SHA-224 from 2029-01-01, and over SHA-512/224 or SHA3-224 on every day),
the subject `not_evaluated/instrument_failure`, and `--require-anchor` / `--min-anchors` do not count that anchor (exit 1
when the policy needs it).
What the JS verifier cannot see: with stdout or stderr closed (`>&-`, `2>&-`) Node reopens the descriptor on `/dev/null`
and the write succeeds, so the exit is the verdict's 0/1 (2 for usage); the Python CLI exits 74 there. In process, after
text the caller wrote to a `utf-8-sig` pipe, the receipt carries a second byte order mark (the command line never does).
Measured on Linux. Since 1.11.0 the CI runs `test_receipt_not_written.py` and
`test_ap2_openssl_not_run_tsa.py` on all three through each system's equivalent (`_ap2_platform.py`): descriptors closed
by Git's bash on Windows, a Job Object for RLIMIT_NPROC, a full volume where there is no per-process file-size limit
(Windows) and for `/dev/full` (macOS, Windows), PIPE_NOWAIT for a non-blocking pipe, `ps` and GetProcessTimes for the CPU
time `/proc` gives on Linux, an access list for a mode, and injected faults (a sitecustomize; for Node, `node --import`)
where there is no LD_PRELOAD. On Windows a full non-blocking pipe is tried again every 5 ms (Python's `select` waits on
sockets only there), as the JS verifier does everywhere. What skips, and why: on Windows the cases where openssl's
temporary files cannot be written (tempfile falls back from an unwritable TEMP to `%SYSTEMROOT%\Temp`, `c:\temp` and the
working directory, and Windows has no per-process file-size limit, so no setting of the child makes them all unwritable)
and the FIFO planted at a name in a directory (Windows has named pipes only under `\\.\pipe\`); on every system
`test_ap2_currency_table.py` without `CV_ISO4217_LIST` (ISO 4217 list one is not shipped).

Or as a library: `build_evidence(...)` / `verify_evidence(...)`.

## AP2 chains and receipts (1.9.0, SPEC §2.1, §4, §6.9)

From a clone, on a chain and a receipt the AP2 SDK emitted (`spec/vectors/ap2_chains/`, sources and sha256 in its
README; with the package installed the command is `ap2-evidence`, same arguments, and `ap2-evidence --help` lists them):

```bash
V=spec/vectors/ap2_chains
printf '%s~' "$(cat $V/sdk_receiptA.jwt)" > receipt.sdjwt          # a receipt is a plain JWS: it enters as <jwt>~
python3 ap2_evidence.py build pack.json chain=$V/sdk_chainA.txt receipt=receipt.sdjwt \
        --key chain=$V/sdk_issuer_pub.json --key receipt=$V/sdk_mpp_pub.json
python3 ap2_evidence.py verify pack.json --require-binding 'receipt->chain.1'    # exit 0
```

Measured on 2026-11-18 (Python 3.11): `build` answers `"artifacts": 3, "ap2_chains": {"chain": ["chain.0", "chain.1"]},
"bindings": 2`; `verify` exits 0 with `valid: true`, `holder_binding: verified`, `chain.1` of class `chain_cnf` with
`chain_hop: {"binding": "sd_hash", "terminal": true, "from": "chain.0"}`. The same receipt beside another mandate's
chain (`chain=$V/sdk_chainB.txt`) builds, and `verify --require-binding 'receipt->chain.1'` exits 1 with
`policy.unmet: ["require_binding"]`; the open mandate of one chain followed by the closed mandate of the other
(`sdk_chain_mixed.txt`) is refused at `build`: `chain_binding_mismatch: sd_hash is not the hash of the previous hop`.

The chain file is an AP2 presentation `<open>~~<closed>~` as the AP2 SDK writes it; `build` splits it into `chain.0`,
`chain.1`, … and lists them (`ap2_chains`). The root takes the key you name; every later hop is verified with the previous
hop's `cnf.jwk` (provenance class `chain_cnf`, reconciled again offline by both verifiers) and must be bound to it by
`sd_hash` or `issuer_jwt_hash`, with the hop `typ` and `cnf` rules of the AP2 SDK; such a hop counts in `holder_binding`.
An AP2 receipt is a plain JWS: give it as `<jwt>~`. Its `reference` binds the closed mandate whether it hashes the
mandate's compact form or, as the AP2 SDK does, its issuer JWT alone (`"over": "issuer_jwt"`). `--require-binding IN->TO`
makes a missing binding a policy failure (exit 1). A pack built by 1.8.x, which records no binding over the issuer JWT,
stays valid: the receipt lists those found in `bindings_not_recorded` and the policy reads them (SPEC §4;
`spec/vectors/ap2_chains/pack_built_by_1.8.0.json`). Measured on the 23 chain and 12 receipt vectors of
goodmeta/ap2-conformance and on chains emitted by the AP2 SDK (`spec/vectors/ap2_chains/`, `test_ap2_chains.py`): what
remains valid among the "reject" vectors are checks of transaction context, time and receipt contents this format does
not make (`aud`, `nonce`, `exp`, `payment_id`, `error_code`), listed in SPEC §2.1 and §6.9.

## Mandate type, status, payments (1.12.0, SPEC §2.2, §2.3, §14)

From a clone, on the chain and the receipt of the section above:

```bash
V=spec/vectors/ap2_chains
printf '%s~' "$(cat $V/sdk_receiptA.jwt)" > receipt.sdjwt
python3 ap2_evidence.py build pack.json chain=$V/sdk_chainA.txt receipt=receipt.sdjwt \
        --key chain=$V/sdk_issuer_pub.json --key receipt=$V/sdk_mpp_pub.json \
        --mandate-type chain.0=mandate.payment.open.1 --mandate-type chain.1=mandate.payment.1
python3 ap2_evidence.py payments pack.json    # exit 0
```

Measured on 2026-11-25 (Python 3.13): `build` answers `receipt_references` with `issuer_jwt: ["chain.1"]`, `sd_hash: []` (the
receipt uses the SDK's definition); with `mandate.checkout.open.1` in place of `mandate.payment.open.1` it is refused,
`vct_mismatch`; `payments` answers `met: true` — `mandate_time`, `payment.amount_range`, `payment.allowed_payees` `verified` —
and lists the payment, 2500 USD minor units.

- `--mandate-type` seals the AP2 type an artifact is declared to be; its `vct` must equal it (§2.2).
- `--status-token` / `--status-fetch` seal the Token Status List token of a mandate whose claims name one
  (RFC 10100, written from its draft -21); `verify` reports, with no network, the state at the token's `iat` — `valid`, `invalid`
  (revoked), `suspended` — or `not_captured` (§2.3).
- An AP2 receipt's `reference` has two definitions today; `receipt_references` names what it matches under each (§4.1).
- An issuer signature in ML-DSA-65 (RFC 9964) verifies as an ES256 one does (§2.4).
- `payments` judges each closed mandate of a valid pack against the open mandates it descends from: AP2's ten constraint
  types, the preset properties, the open mandate's `exp` and `iat`, and the budget and recurrence counted over every payment
  of the pack under the same open mandate (§14). The JS verifier has it as a library function, `evaluatePayments`.
- A payment that names its checkout mandate as issued, beside the form presented with fewer disclosures, is
  `not_evaluated` with a reason of its own, `checkout_may_be_undisclosed:<names>` (1.17.0): one of those could be the mandate
  named. `build` says it too, in `payment_references_not_in_pack`: keep the mandate as issued in the pack (§11.3, §14.3).

What it does not say: a payment left out of the pack is not counted, and one pack holds fewer than 1000 payments under one
open mandate (64 MiB, SPEC §14.4); the times are the `iat` the agent signed; the
merchant's signature on a checkout is not verified; a constraint under a digest with no disclosure is `not_evaluated`, and so
are currencies other than EUR, USD, GBP, CHF and JPY in a budget, line-item graphs of more than 256 nodes and a mandate
whose `vct` is not one of AP2's four; `met` does not look at the status of a mandate; a status is
the one of the captured token, not of today; the status key is ES256 and vouched for by the builder.

## Transaction context (SPEC §15, 1.13.0)

`verify` does not know the transaction a pack comes from, so by default it records `aud`, `nonce` and the times and does
not judge them. A relying party that knows them can say so:

```bash
python3 ap2_evidence.py verify pack.json --at 1780000000 --expect-aud chain.1=merchant --expect-nonce chain.1=nonce-1
python3 ap2_evidence.py verify pack.json --transaction-data vp=transaction_data.json   # OpenID4VP 1.0 B.3.3, IT-Wallet
python3 ap2_evidence.py payments pack.json --one-transaction --merchant-key checkout.1=merchant_pub.json
python3 ap2_evidence.py payments pack.json --prior chain.0=2,5002,EUR   # you state: two earlier payments, 50.02 EUR in all
```

- The receipt carries `context` (each check with its state and reason); an expectation not met is `policy.unmet`
  `context` and exit 1.
- `--transaction-data`: the file is the JSON array of strings the verifier sent as `transaction_data`; the KB-JWT, whose
  signature must have verified, must carry their hashes in `transaction_data_hashes`, in the order sent. When the request
  is one of the EU wallet's payment confirmations (1.17.0: a `type` that begins with `urn:eudi:sca:`, TS12 1.0.1), the result also says how the wallet states it authenticated the user
  (`amr`: a code, a key in the device, a fingerprint, a face) and refuses fewer than two different categories (SPEC §15.5).
  It is what the wallet signs, not a proof about the person; only the names of the methods are read, never biometric data.
- `--one-transaction`: each payment's `transaction_id` must be the hash of the `checkout_jwt` of a closed checkout
  mandate of the pack, and each AP2 receipt is read against AP2's receipt schema. `receipts_missing` (1.17.0) names each
  closed mandate that no receipt in the pack names; `met` and the exit code do not change for it (SPEC §15.3 says why, and what
  could change). Who signed a receipt is not judged.
- `--merchant-key`: the merchant's signature on the `checkout_jwt` is verified under the key given.
- `--prior` (1.15.0, SPEC §14.7): the payments made under an open mandate before those of the pack, as you state them; the
  budget and the recurrence count them and the result repeats the statement. It is your word, not evidence in the pack.
  Without it, `prior_not_stated` (1.17.0) names each open mandate whose budget or recurrence was judged on the pack alone.

Measured on 2026-12-25 on 104 vectors of three other projects and of this one, against the outcome each author expects
(`verifiers/third_party_vectors.py`, SPEC §15.4): with nothing told 56 agree, 28 are accepted here and refused by their
author, 16 cannot be judged, 4 are refused here and accepted by their author; with the context, and with the earlier
spend that three of them state, 69, 14, 17 and 4. What is
not here: the JavaScript verifier has none of these options; expected values other than
`aud`, `nonce` and the time; an IT-Wallet trust chain (the issuer's key is the one given with `--key` or an `x5c` chain
under `--trust-anchor`); mdoc presentations.

## UCP nested binding (SPEC §16, 1.15.0)

A closed AP2 checkout mandate made for a UCP checkout must hold the checkout the business signed: `checkout_hash` names the
`checkout_jwt`, and inside it `ap2.merchant_authorization` is the business's detached JWS over the rest of the checkout.
Up to 1.14.0 only the chain around it was checked.

```bash
python3 ap2_evidence.py verify pack.json   # always checked, as far as no key is needed
python3 ap2_evidence.py verify pack.json --ucp-merchant-key checkout.1=merchant_pub.json   # and both signatures of the business
```

- The receipt carries `ucp_binding`, one entry for each closed checkout mandate that verified, with its state and reason.
  No option turns it off.
- Refused without a key, by `build` and by both verifiers: a wrong `checkout_hash`, a missing or malformed authorization, an
  algorithm UCP and AP2 do not name.
- Refused under the business's ES256 public key: a `checkout_jwt` or an authorization that key did not sign, so any term
  changed afterwards. Without the key the entry says `merchant_key_not_given`, and the pack can be `valid`: UCP requires
  the platform and the business to verify that signature, and a `valid` without the key is not that verification. Once
  one key is given, every closed checkout mandate of the pack needs its own: one that is not named makes the pack not
  `valid`, whatever its reason (`merchant_key_not_given`, a hidden `checkout_hash` or `checkout_jwt`, a `checkout_jwt`
  that cannot be read, `not_ucp_checkout`, a `delegate_payload` that is not a list of one object), and so does an artifact
  whose type cannot be read (a hidden `vct`, such a `delegate_payload`): the one who presents the pack decides all of
  these. An artifact is read as the type it shows: what a digest with no disclosure holds in one that shows a `vct` is not
  seen, and the artifact is only named, in the member `undisclosed` of `payments` and, under a key, of `context`
  (SPEC §14.1, §16.3, §16.5).
- `payments`: a UCP checkout gets the check `ucp_binding`, under the key of `--merchant-key`. Without that key it is
  `not_evaluated`, so `met` is false (exit 1) where 1.14.0 could say true (exit 0).

Measured on 2026-12-25 on the six vectors of vishkaty/ucp-conformance: 1.14.0 accepts all six; this tree accepts the three
valid chains, refuses two of the three nested negatives without a key and the third under the key, each with its reason, and
refuses 15 of 15 altered copies of the valid chains, as 1.14.0 did. What is not here: the comparison with the terms of the
business's session; where the key comes from (`/.well-known/ucp` is not read, and the key is not sealed in the pack); ES384,
ES512 and EdDSA (`not_evaluated`); the UCP schema; the JavaScript verifier takes no key.

## Restriction record (1.7.0, SPEC §11)

AP2 at `e1ea56d` has no way to restrict or revoke a mandate once issued. SPEC §11 defines this repository's own profile
`io.github.robertolocatelli81.restriction/1` (not part of AP2, not reviewed by AP2): an SD-JWT in the same pack, signed by
the same key, whose Mandate Content holds one constraint `{"type": "io.github.robertolocatelli81.restricts",
"issuer_jwt_hash": H}` naming an open mandate of the pack, with the same `cnf` and terms no broader than it under closed
rules per constraint type (§11.4). `ap2_evidence.py restriction <pack>` (library `verify_restrictions`,
`evaluate_restriction`) verifies the pack under §6 first, then each record: `verified` only when bound and no broader,
`contradicted` when a rule fails, `not_evaluated` for what the profile cannot judge (hidden digests, names and types
outside its lists, a pack that is not valid). Additive: `verify`, its receipt and every conformance vector do not depend
on §11; the JS verifier does not implement it (declared). Not a revocation: the original stays valid for whoever holds
only it. Measured with the AP2 SDK at `e1ea56d`: where the SDK reads a typed mandate it refuses the record
(`ValidationError` on the unknown constraint type — AP2: "Any unknown Constraints MUST be treated as failing evaluation")
and still accepts the original; where it does not (`verify_chain`, `sd_jwt.verify`) the record passes like any token.
`test_ap2_restriction.py` (88 tests) is built from the two open mandates of AP2's documentation, decoded verbatim.

## What a pack proves, and what it does not

This file proves *what verified against which key material at capture time* — nothing
more. It does **not** prove issuer key authorization beyond what each provenance class
states, does **not** confer qualified-archive legal presumption (in the EU that is a
QTSP service under eIDAS art. 45j), and validates x5c chains only when you supply a trust anchor
(`--trust-anchor`, SPEC §6.7) — nothing about a chain is sealed in the file itself. The issuer's signature is ES256, or since 1.12.0 ML-DSA-65 (RFC 9964, SPEC §2.4); KB-JWTs and Status List Tokens are ES256; other algorithms are rejected, never half-verified.
`valid: true` means every artifact verifies and the file is intact — read `bindings` for
chain linkage and `provenance_classes` / `self_asserted_only` for capture strength.
`self_asserted_only` is fail-closed (SPEC §6.7): offline **nothing** clears it — not a label
(`supplied`, `jwks_fetched`), not a certificate that names a famous CA as its issuer. Only an
`x5c` chain that validates to a trust anchor YOU supply does, and since 1.10.0 only when its leaf is issued for signing
(keyUsage absent or with digitalSignature or contentCommitment, extendedKeyUsage absent or listing id-kp-documentSigning
or the mDL Document Signer purpose `1.0.18013.5.1.2` that AP2's sample signer certificate carries — anyExtendedKeyUsage
alone is not a purpose — RFC 5280 §4.2.1.3, §4.2.1.12, RFC 9336; `artifacts[].x5c_leaf.key_purpose`, with the purpose
that `matched`, SPEC §6 step 7)
(`--trust-anchor <PEM>`, reported in `chain_verified`, validated at the `genTime` of a TSA-verified token when the pack has one, so an
expired signing certificate still counts years later; since 1.14.0 every key of the chain must be admitted on the day of that
time, else `chain_verified: false` and `issuer_identity` names the day and `weak_key`, SPEC §3.2 "The keys of the path"); the Node verifier cannot validate chains and,
since 1.6.0, refuses `--trust-anchor` as a usage error (exit 2) instead of accepting it and reporting `chain_verified: null`. A cleared flag says a CA under your anchor certified that key — not
that the key belongs to the mandate's issuer; read `artifacts[].x5c_leaf` for the subject and issuer
DN of the certificate that was validated. Since 1.10.0 both verifiers read the leaf with the same DER walk and write its
names as RFC 4514 does (SPEC §2 (d)); no library decides what the leaf says, so the two receipts carry the same
`x5c_leaf` for the same certificate.

## Producer signatures (post-quantum hybrid)

`sign_evidence(...)` adds a **hybrid producer signature** over the pack digest — a
classical signature (ed25519 or ecdsa-p256) plus **FIPS 204 ML-DSA-65** — so the pack's
integrity/authenticity survives the quantum transition (NIST IR 8547). Verification is
fail-closed; authenticity requires the relying party to **pin** the producer public keys
out of band (an embedded key proves consistency, never authenticity). Policy flags on
`verify_evidence`: `require_producer`, `require_pq`, `require_anchor`, and since 1.5.0 `min_anchors`; since 1.10.0 a
pinned set implies `require_producer` (a pack without a producer block is not `valid` under it, SPEC §6 step 6); since
1.11.0 a pinned set that holds an `ml-dsa-65` key requires a valid `ml-dsa-65` signature under a pinned key, so a hybrid
block with its `ml-dsa-65` entry removed and `scheme` relabelled `classical-only` is not `valid` under the keys it was
signed with (up to 1.10.0 it was, unless `require_pq` was passed; SPEC §5). Keep one pinned set per producer: a set
that also holds a `classical-only` producer's key refuses that producer's packs (SPEC §5). The ML-DSA-65
path is checked against NIST ACVP sigVer vectors (`pqcrypto/vectors/`): every case of the ML-DSA-65 external/pure
group of usnistgov/ACVP-Server (15), written by `pqcrypto/vectors/make_acvp_mldsa65.py` from NIST's JSON at a pinned
commit — a local check against public test data, not a NIST validation. Running an ACVP subset in both stacks was
navigatorbuilds' idea (elara-mesh); the file here is generated from NIST's data, not copied from theirs.

## More than one time anchor: `anchors` (1.5.0, SPEC §3.3)

One RFC 3161 token depends on one TSA key, which ages. Until 1.4.x a pack could not carry a second one: a new top-level
key changed the digest, and inside `rfc3161_timestamp` it was refused (1.4.0) or, before that, ignored. Since 1.5.0 a pack
may carry `anchors`, a non-empty list OUTSIDE the digest; each entry names its `mechanism` (this revision defines
`rfc3161`: `tsr_b64`, optional `tsa_url`, `note`) and is a closed object. What the verifiers do with it:

- every entry is checked like the `rfc3161_timestamp` token against the recomputed digest; a claimed anchor whose BINDING
  fails rejects the pack (an anchor is never ignored because another one verifies); under `--tsa-cert`, an anchor whose
  TSA signature does not verify is not counted (the same rule as the `rfc3161_timestamp` token): it does not reject the
  pack by itself, only through a `--min-anchors` / `--require-anchor` policy it then fails to meet;
- a `mechanism` this revision does not define, an unknown key, an empty list: a refusal that names it;
- `anchors_verified` (a new normative field) counts the DISTINCT anchors that verify — the token in
  `rfc3161_timestamp` included; two anchors are the same when the TSTInfo the TSA signed is the same, so a copied token
  is one anchor however it is re-wrapped; under `--tsa-cert` (a PEM file may hold several TSAs)
  only TSA-verified anchors count; `--min-anchors N` is the relying party's policy (`--require-anchor` alone is 1);
- distinct tokens of the SAME TSA count as two: they share that TSA's key, so the count does not establish that they
  fail independently — a relying party that needs that reads each entry's TSA and `gen_time` (declared).

`ap2_evidence.py build … --tsa A --tsa B` puts A's token in `rfc3161_timestamp` (so a pack with one TSA is still read by
1.4.x) and the others in `anchors`; `ap2_evidence.py stamp pack.json --tsa C` (one `--tsa` per run) adds one to an existing pack — from a second TSA,
or a later token from any TSA — after checking that the sealed content still matches its digest;
the digest and the producer signatures do not change. Only RFC 3161 is defined here; another mechanism (an OpenTimestamps
proof, a renewal chain in RFC 4998 form) would be a new revision of the SPEC, not something a verifier skips. A pack that
carries `anchors` needs a 1.5.0 verifier: 1.4.x refuses the unknown top-level key, as its own SPEC §9 requires. Each
token commits to the pack's digest, not to the anchors already there, so a token added later proves existence from its
own time only: it is not an RFC 4998 renewal (corrected after the 1.5.0 release, see CHANGELOG).

## Conformance (normative)

The format is defined by `SPEC_AP2_EVIDENCE.md` plus the test vectors in
`spec/vectors/ap2/` — seven ACCEPTs (`valid_signed`, the positive control; `anchor_valid`,
a real RFC 3161 token from a probe TSA whose certificate ships beside it; and, since 1.4.0,
`header_param_ignored`, `kb_jwt_valid`, `key_jwk_member_ignored`; since 1.5.0 `anchors_two_valid` and `anchors_only`)
and twenty-six REJECTs (since 1.7.2 four number vectors and since 1.7.3 three key-source vectors more, named in SPEC §7)
(stripped-signature downgrade, valid-but-unpinned producer key, digest mismatch, time
anchor required-but-missing, time anchor claimed-but-invalid, a real token issued for
another digest; since 1.4.0 an unknown key at the top level / inside the anchor block / inside
an artifact entry / inside a producer-signature entry, a `crit` nobody understands, and a
KB-JWT without `typ: kb+jwt`; since 1.5.0 seven `anchors` cases of SPEC §3.3, the three refusals pinned to their exact
text; since 1.5.4 three producer blocks that do not verify, SPEC §5; since 1.7.0 three SD-JWT processing-rule vectors, and since 1.7.1 one on the depth of the resolved claims, named below); since 1.6.0 thirteen more vectors, seven of them
`valid: true` and six `valid: false`, one for each cell of
the SPEC §6.9 states table the others did not reach (`holder_*`, `sealed_binding_mismatch`, `time_*`, `producer_*`,
`issuer_x5c_*`; five of them under `--tsa-cert` or `--trust-anchor`, which need openssl), and every expected file carries
the `states` block a verifier must reproduce; the three 1.7.0 REJECTs are `sd_digest_repeated`,
`sd_digest_repeated_sd` and `sd_claim_name_reserved` (SPEC §6 step 2, RFC 9901 §7.1 steps 4 and 3.c.ii.2: on 1.6.0 all three
were `valid: true` in both verifiers, measured 2026-10-28 — a repeated array placeholder expanded the mandate twice into
`resolved_claims`, a disclosed claim named `_sd` was inserted as an ordinary claim; a 1.6.0 verifier is not conformant to
1.7.0 on those three); the 1.7.1 REJECT is `sd_disclosures_too_deep`, a chain of 513 object disclosures whose resolved
claims nest one level deeper than the 512 of SPEC §3.1 (SPEC §6 step 2: that artifact's error, `disclosures_too_deep`; a
1.7.0 verifier reports `issuer_identity` `self_asserted` on it, the expected `not_present`, measured 2026-10-29 in both
verifiers). 1.6.0 changes the twelve fields of two vectors (an unknown key inside an
artifact entry or a producer-signature entry is now a refusal, SPEC §9.1): a verifier conformant to 1.5.x is not
conformant to 1.6.0 on those two. An independent verifier
claims conformance by reproducing each vector's `normative` block under its declared
policy, from the spec text alone. Since 1.5.4 the vectors whose verdict needs an ML-DSA-65 backend say so
(`"requires_backend": ["ml-dsa-65"]` in their `.expected.json`, SPEC §7; twelve in 1.5.4, twenty-one in 1.6.0): a verifier
without that backend reports them SKIP, not as disagreements, and does not claim them. Which ones is measured — the reference run with and without its
backend — and the test suite repeats the measurement:

```bash
python3 spec/vectors/ap2/run_ap2_conformance.py   # exit 0 = conformant
```

| Implementation | Runtime / deps | Status |
|---|---|---|
| `ap2_evidence.py` | Python 3 + `cryptography`; `openssl` for `--tsa-cert` / `--trust-anchor` | reference — conformant 96/96 (1.17.0); ACVP ML-DSA-65 sigVer 15/15 |
| `verifiers/js/ap2-verify.mjs` | Node with OpenSSL ≥ 3.5 for ML-DSA-65 (measured: Node 22.23.2 / OpenSSL 3.5.7 locally, Node 24 in CI), `node:crypto` only; on an older build ML-DSA-65 is SKIP = incomplete, never a pass, and the ML-DSA vectors are not measured (the JS conformance test skips, it does not pass); no TSA signature check — `tsa_verified` null, `time_anchor` `instrument_failure`; no x5c chain validation — `--trust-anchor` is a usage error (1.6.0) | independent — conformant on 89/96 (1.17.0) on every normative field, the `report` and the `states` block, through `run_ap2_conformance.run(verify_fn=…, payments_fn=…)` (`test_ap2_conformance.py`); the 7 vectors whose `requires` lists openssl are SKIP (1.6.0: the five under `tsa_cert` / `trust_anchor`, and `anchor_invalid`, which the differential oracle runs in both verifiers; 1.10.0: `issuer_x5c_key_purpose_not_signing`) |

**Closed schema (1.4.0, SPEC §9; 1.4.1).** Measured on 1.3.0 on 2026-10-10: a key nobody had defined, written inside
`rfc3161_timestamp`, `producer_signatures` or a `signatures[i]` entry, was `valid: true` in both verifiers with nothing in
the receipt. Every object this format defines is now an exhaustive key list — unknown key, wrong type or missing MUST is a
refusal / artifact error / FAIL entry that names the key (a signature entry's FAIL names it since 1.4.1; since 1.6.0 an
unknown key is a refusal in every one of these objects, `refusal_class: unknown_member`) — and every object a standard defines (JOSE header, JWK, `cnf`,
KB-JWT) follows that standard's rule for the unknown (ignored) and REPORTS the ignored names in `artifacts[i].ignored`;
`crit` makes the JWS invalid (RFC 7515 §4.1.11). The proof is generative: `verifiers/schema_mutants.py` derives from every
vector and from freshly signed packs 12 818 mutations at every level of every object (unknown keys in eight spellings and
every value type, every known key of every hostile type and deleted, duplicate keys, key order, escaped spellings, `crit`,
KB-JWT claims, out-of-grammar files), computes each one's expected class from the SPEC tables and holds both verifiers to
it and to each other: 12 818/12 818, 0 disagreements on 1.4.0; on the 1.3.0 verifiers the same corpus passed SILENTLY
8 186 times in both, with the two agreeing on every one (CHANGELOG 1.4.0). 1.5.0 adds `anchors` to the tables: 16 503
mutations from 37 sources, each with its class in both verifiers, 0 disagreements on 16 540 files (measured 2026-10-11).
1.6.0 (an unknown key in an artifact entry or a signature entry is a refusal, `refusal_class: unknown_member`): 23 486
mutations from 59 sources, each with its class in both verifiers, 0 disagreements on 23 545 files; with that refusal removed
from a copy of the reference, 2 520 miss their class (measured 2026-10-18). The quick subset (5 660) runs in CI.
`verifiers/states_controls.py` (1.6.0) runs the same corpus through the controls of the states (SPEC §6.9): no
`contradicted` without a check that ran and failed, no `verified` over a check that did not run, the `valid` equation,
pinned sets that never create a contradiction — 22 967 receipts, 0 violations (24 651 receipts, 0 violations on
2026-11-20; 25 357 receipts, 0 violations on 2026-11-21 with the 1.10.0 vectors, the key-purpose one under its trust anchor too); each of six deliberately broken rules of
the derivation turns it red.

**Differential oracle** (`verifiers/differential_oracle.py`, 22/09/2026): the two verifiers must
give the same `(valid, digest_ok, bindings_ok, producer_ok, pq_protected, rfc3161_verified,
policy_ok, producer_present, producer_trusted, rfc3161_claimed/granted/imprint_ok/gen_time, chain_verified,
self_asserted_only, provenance_classes, and the `x5c_leaf` identity of every artifact)`
— the normative fields of SPEC §6 (twelve since 1.5.0: `anchors_verified`) plus `rfc3161.granted`, `rfc3161.imprint_ok`, `rfc3161.gen_time`,
`chain_verified`, `provenance_classes`, the `x5c_leaf` identity and, since 1.5.0, each `anchors` entry and the refusal
text where SPEC §9.1/§3.3 fix it — on the vectors under their declared policy (29 up to 1.5.4, 42 since 1.6.0; plus `anchor_valid` under
`--require-anchor --tsa-cert`, `anchors_two_valid` under `--min-anchors 2` with a bundle of both probe TSAs and with
the first TSA alone, and the CA-issued `x5c` leaf under `--trust-anchor`), 117 hostile files that carry the digest a lenient verifier would
recompute or a wrong JSON shape (`__proto__` key with the digest recomputed over it, non-UTF-8, float `1.0`, 2^53+1, 100000-deep,
`NaN`, lone surrogate, duplicate key, BOM, non-object, `artifacts`/`key`/`jwk`/`rfc3161_timestamp`/
`producer_signatures` of the wrong type, an empty producer block, base64url with a space /
padding / `+` on the binding artifact, a padded JWK coordinate, a deep JWT header, a non-object
payload, a trailing NBSP on the compact serialization, a space inside `tsr_b64`, claims and
bindings mismatch, producer base64 with a space, unknown producer algorithm, PQ signature
stripped under `--require-pq`, a self-forged TimeStampResp with the right imprint, a
TimeStampResp with an empty SignedData / eContent, `sig_alg` `"constructor"` / `"__proto__"` /
a list / an object under a pinned key, `provenance_class` a list or an int, `anchored` a list /
an object / `0` / `"false"`, and — inside a freshly ES256-signed payload, digest recomputed —
a duplicate key, a BOM, `_sd` `null` / `{}` / `[1]`, `_sd_alg: null`, `{"...": [1]}`, a
disclosure whose name is a list, `cnf` `null` / a string, `cnf.jwk` `{}`, JWK `x` of 31 and of 33
bytes; an artifact `name` absent / an int / `"__proto__"` / empty / duplicate; a DER element with a
4-byte length whose top bit is set inside the TSTInfo; and — built by the reference itself — packs whose
bindings sit under array-index claim keys, whose recorded binding list is reversed, or which carry a
duplicated binding entry; `provenance_class` `x5c_header` with no `x5c` in the signed header, out of
enum, a list or absent; `evidence_format` `…/2.0` or absent; `subject`/`created_utc`/`honest_scope`
absent or the wrong type, `created_utc` not ISO-8601; a SIGNED payload that is an array or a string,
a signed 100000-deep header; seven KB-JWT branches (two segments, a header that is not JSON, an array payload, `alg` RS256, `cnf.jwk` a string, and a
signature segment with padding or with a space) and seven `resolve_disclosures` branches (a disclosure that is not
base64url, not JSON, an object, four elements, a duplicate digest, one matching nothing, and a colliding claim name);
a FIFO, a symlink to `/dev/zero`, a directory and a file one byte over 64 MiB in place of the evidence file (each with a
DECLARED refusal reason both verifiers must give, since 25/09/2026 — a FIFO had blocked both and `/dev/zero` had exhausted
memory in both, which a comparison of the two alone records as agreement);
a real self-signed `x5c` leaf — canonical, with a space, with a newline,
one whose key differs from the snapshotted JWK, and one issued by a CA rather than self-signed;
`provenance_class` `supplied`, out of enum, a list or absent; `honest_scope` absent; a pack whose mandate is
self-asserted while a second artifact chains to the anchor) and 19 command-line grammar cases
(18 usage exit 2,
nothing on stdout, in both — the bare invocation without a subcommand included — and one
`--flag=value` form that must produce a verdict, not usage), plus four positive
controls, named here from `POSITIVE_CONTROLS` in the oracle rather than from memory (`non-ascii-subject-rehashed`,
`fresh-pack-control-valid`, `must-created_utc-ok` and, since 25/09/2026, `file-exactly-at-the-bound` — the valid vector
padded with spaces to exactly 64 MiB — each one a pack that must be `valid` in both verifiers, so a suite that answers
REJECT to everything is caught; through 1.2.0 this sentence said more than the oracle did: it only COUNTED the positive
controls, and two verifiers refusing one alike were an agreement — measured by ablation on 25/09/2026, see CHANGELOG). The CA-issued `x5c` leaf under `--trust-anchor`, the only case
where `self_asserted_only` is false, is one of the hostile files, not one of those three — this sentence said
otherwise through 1.1.2:
Re-measured 2026-11-03 on 1.7.3: **210 cases, 0 disagreements, of which 12 are declared divergences** (`56 vector runs +
131 hostile files + 4 positive controls + 19 CLI cases = 210`: the three 1.7.3 vectors and five signed tokens whose
header carries a key source the key did not come from; the oracle also compares each artifact's `ignored` report, which
includes `key_material`). Re-measured 2026-11-03 on 1.7.2: **202 cases, 0 disagreements, of which 12 are declared divergences** (`53 vector runs +
126 hostile files + 4 positive controls + 19 CLI cases = 202`: the four 1.7.2 vectors, each under its own policy; four
signed tokens with number literals, and five runs under `--accept-integral-floats`. The oracle also compares
`accept_integral_floats` and each artifact's `integral_literals_read`, and stops on a policy key it does not know — up to
1.7.1 it ignored one).
Re-measured 2026-10-29 on 1.7.1: **189 cases, 0 disagreements, of which 12 are declared divergences** (`49 vector runs +
117 hostile files + 4 positive controls + 19 CLI cases = 189`: the 1.7.1 vector, an artifact error alike in both verifiers).
Re-measured 2026-10-29 on 1.7.0: **188 cases, 0 disagreements, of which 12 are declared divergences** (`48 vector runs +
117 hostile files + 4 positive controls + 19 CLI cases = 188`: the three 1.7.0 vectors, refused alike by both verifiers).
Re-measured 2026-10-18 on 1.6.0, which also compares `admission`, `refusal_class`, the state and reasons of every subject
and `policy`, and passes the vectors' `tsa_cert` / `trust_anchor` / `trust_set_complete`: **185 cases, 0 disagreements, of
which 12 are declared divergences** (`45 vector runs + 117 hostile files + 4 positive controls + 19 CLI cases = 185`; the
six new declared ones have the one cause of the others — TSA and chain checks are openssl-only: the five 1.6.0 vectors
under `--tsa-cert` / `--trust-anchor`, where JS states `instrument_failure` or gives a usage error, and the self-forged
token under `--tsa-cert`, now `tsa_invalid` in the reference and `instrument_failure` in JS); a copy of the JS verifier with
one reason renamed (`tsa_not_checked`) gives 8 disagreements on the same run.
Re-measured 2026-10-18 on 1.5.4: **172 cases, 0 disagreements, of which 6 are declared divergences**
(`32 vector runs + 117 hostile files + 4 positive controls + 19 CLI cases = 172`: the three 1.5.4 vectors); against the
1.5.3 JS verifier the same run reports 10 disagreements, the three new vectors and seven hostile producer blocks whose
`producer_trusted` or `pq_protected` 1.5.4 changes. Re-measured 2026-10-11 on 1.5.0: **169 cases, 0 disagreements, of which 6 are declared divergences**
(`29 vector runs + 117 hostile files + 4 positive controls + 19 CLI cases = 169`; the two new declared ones are the same
cause — `anchors_two_valid` under `--tsa-cert`, which only the reference can check). On 1.4.0:
**158 cases, 0 disagreements, of which 4 are declared divergences** (measured 2026-10-10 on 1.4.0; the run prints its own
decomposition — `18 vector runs + 117 hostile files + 4 positive controls + 19 CLI cases = 158` — so these numbers are
copied from that line rather than counted by hand, which is how several of them went stale during the
review rounds; this very sentence had gone stale once more, and was caught by the final check) — the real token under `--tsa-cert`, where the
reference proves the TSA with openssl and the JS verifier reports `tsa_verified: null` and does
not pass the policy; and the three packs under `--trust-anchor` — the CA-issued leaf, the self-signed leaf and the mixed
mandate-plus-chained pack — whose chains the reference validates with `openssl verify` (clearing `self_asserted_only` for
the CA-issued one) while the JS verifier cannot: it reported `chain_verified: null` up to 1.5.4 and since 1.6.0 refuses
`--trust-anchor` as a usage error, which is what the oracle now declares. A crash counts as a disagreement, and a declared divergence that stops
appearing is reported. Positive controls (`AP2_ORACLE_PY_ROOT` / `AP2_ORACLE_JS` point the oracle
at another checkout), measured 22/09/2026 with the 124-case oracle: against the 1.0.2 reference it is red on 97
(the CLI had no policy flags; float / 2^53+1 / lone surrogate / a space inside a producer
signature or inside `tsr_b64` accepted; `producer_signatures: {}` and `producer_signatures: []`
treated as absent, `valid: true`; tracebacks on non-UTF-8, 100000-deep, BOM, a missing path and
on wrong-typed `artifacts`/`key`/`jwk`/`rfc3161_timestamp`; `--help` exit 0, `--` a verdict);
against the states after rounds 10 and 11 it is red on **0**, and that is not a clean bill: pointing the oracle at an older
checkout makes BOTH verifiers old, so they agree with each other and the run only reports that the declared divergences no
longer appear. The defects the last two rounds fixed were shared by the two verifiers, which is exactly what a differential
oracle cannot see — they are held by unit tests measured red against those commits instead. Against round 9 the oracle was
red on 10 with that round's 130-case set, against the state after round 7 on 3 — the two `--trust-anchor` cases, which that reference
does not know (it exits 2 on the flag), plus the declared divergence that stops appearing there and is reported as
a disagreement — against the state after round 6 on 0 — the round-7
findings were defects the two verifiers SHARED, held instead by two unit tests measured red against the round-6 code
(`test_provenance_class_is_reconciled_and_format_is_pinned`, `test_build_side_x5c_and_jwks_errors_are_receipts`) —
against the state after round 5 on 3 (a signed array payload verified in the JS
verifier, whose shape check had spent a round inside an unterminated line comment; an `x5c` leaf spelled
with a space or a newline was accepted by the reference's lenient `base64.b64decode` and refused by the
JS verifier), against the state after round 4 on 0: the round-5 findings are defects the two
verifiers SHARED (a differential oracle measures agreement, not correctness), and they are held instead
by two unit tests that go red against the round-4 reference —
`test_provenance_class_is_reconciled_and_format_is_pinned` and `test_build_refuses_what_verify_refuses`
(measured 22/09/2026). Against the state after round 3 the oracle is red on 2 (the binding-set cases above),
against the state after round 2 on 5 (the round-3 cases: an absent artifact `name`
crashed the JS binding table, an int name was stringified by it and `"__proto__"` vanished from it; a
4-byte DER length went negative in the JS `<<` and a token the reference refuses verified there; the bare
invocation printed the reference's help on stdout) and against the state after round 1 on 26 (the round-2 cases: the reference read
the signed payload with `json.loads` — duplicate key last-wins, BOM skipped — while the JS parser
refused; present-with-`null` was "absent" in JS and a `TypeError` in the reference; 31/33-byte JWK
coordinates verified in the reference; `anchored: []` was not anchored in the reference and
anchored-unverified in JS; `sig_alg: "constructor"` under a pin crashed the JS verifier;
an empty EXPLICIT `[0]` in the token was an `IndexError` in the reference). Round 4 added the binding
cases: `bindings` is a SET (SPEC §4) in both, because JavaScript enumerates array-index object keys
first — an ordered comparison split the verdict on a pack the reference itself had built.
Ablation (`verifiers/lax_python_ablation.sh`, measured 22/09/2026): each strict layer of the reference
removed **alone** from a copy — file-level strict JSON, JWT-level strict JSON, strict base64url, the JWK
coordinate length — must turn `test_ap2_conformance.py` red by itself, and each does (1 error + 1
failure for the file-level layer, then 1 failure each). Measured on 22/09 before that split: ablating base64url alone left the
suite green, so that layer was not measured by the unit suite; three unit cases were added for it.

**Why not an ETSI container?** For the long-term preservation of *signed documents* the standard answer is an ASiC
container (ETSI EN 319 162) or PAdES/XAdES LTV, which already embed certificates, revocation data and timestamps, and
which any eIDAS validator can read. If your artifacts are documents and your counterparties run eIDAS tooling, use those:
this format is not a replacement and does not try to be one. It exists for a narrower case those containers do not cover —
SD-JWT mandates with selective disclosure, where what has to survive is the resolution of the disclosures, the
cross-mandate hash bindings and the key material *as captured*, verifiable by a single self-contained file with no
trust-list infrastructure. The cost of that choice is explicit: this is not a standardised container, and a relying party
years from now has to run this verifier (or the format's SPEC, which is written to be re-implementable) rather than an
off-the-shelf eIDAS validator.

**Third verifier, written by other people** (`verifiers/sdk_crosscheck.py`, measured 23/09/2026). The oracle above
compares two verifiers written by one author, so a MISREADING of the specification is invisible to it: the same
misreading lands in Python and in Node, and they agree. This bench asks the same questions of a stack nobody here
wrote — Google's AP2 SDK at commit `e1ea56db72a6`, the head of that repository's `main` when this was measured, over
`sd-jwt` 0.10.4 — measured 23/09/2026 as the latest release on PyPI, whose own summary there reads "The reference
implementation of the IETF SD-JWT specification" and whose author field names Daniel Fett, one of RFC 9901's three
authors. The bench compares two things per artifact: the verdict, and the claims left after disclosure resolution, and
it prints the SDK commit and the `sd-jwt` version it actually loaded rather than repeating them from here.

```bash
AP2_SDK_PATH=/path/to/AP2/code/sdk/python python3 verifiers/sdk_crosscheck.py --hostile
```

Re-measured 2026-10-29 on 1.7.1 (same SDK commit, `sd-jwt` 0.10.4, Python 3.11): 164 packs seen, 42 refused before the
mandate layer, **181 artifacts compared, 122 claim-sets compared, 0 undeclared disagreements**; the new vector
`sd_disclosures_too_deep` is accepted by the third stack (RFC 9901 sets no depth bound) and counted with the refusals
under this repository's §3.1 profile, declared stricter.
Re-measured 2026-10-29 on 1.7.0 (same SDK commit, `sd-jwt` 0.10.4, Python 3.11), vectors plus the hostile corpus: 163 packs
seen, 42 refused before the mandate layer, **180 artifacts compared, 122 claim-sets compared, 0 undeclared disagreements**;
two new declared divergences in the direction "we refuse, the third stack accepts", each with its clause in the bench:
`sd_digest_repeated` (RFC 9901 §7.1 step 4 — `sd-jwt` 0.10.4 checks repeated digests in `_sd` arrays only, not array
placeholders, and returns the mandate twice) and `sd_claim_name_reserved` (§7.1 step 3.c.ii.2 — no such check, `_sd`
inserted as a claim); on `sd_digest_repeated_sd` both stacks refuse. Of the third stack's 23 refusals, 12 carry a message
and 11 are uncaught internal errors.
Re-measured 2026-10-18 on 1.6.0 (same SDK commit, `sd-jwt` 0.10.4, Python 3.11), vectors plus the hostile corpus: 160 packs
seen, 42 refused before the mandate layer, **177 artifacts compared, 122 claim-sets compared, 0 undeclared
disagreements**, and **one declared divergence in the direction "we accept, the third stack refuses"**:
`holder_key_unknown` (below, with its clause). The first CI run of 1.6.0 (run 39135564764) was red on the bench itself:
1.6.0 turned an unknown key in `artifacts[i]` into a refusal of the whole pack, the bench still read it from the
artifact's own `error`, and two of its positive controls (4 and 7) could no longer see it; the bench now maps that
refusal back onto the artifact before comparing (CHANGELOG 1.6.0). Re-measured 2026-10-11 on 1.5.0, vectors plus the hostile corpus: 144 packs seen, 41 refused before the mandate layer,
**154 artifacts compared, 102 claim-sets compared, 0 disagreements** on a rule the RFC puts on the verifier, none in the
direction "we accept, a third implementation refuses" on 1.5.0 (AP2 SDK `e1ea56db72a6`, `sd-jwt` 0.10.4). Earlier the same day on 1.4.0
(same SDK, `sd-jwt` 0.10.4), on the seventeen vectors alone: **26
artifacts compared, 23 claim-sets compared, 0 disagreements** (two packs are refused before the mandate layer and one
artifact at a closed object of SPEC §9.1, which the third stack never sees). Vectors plus the hostile corpus together:
**142 artifacts compared (26 from the vectors, 116 hostile), 90 claim-sets compared, 0 undeclared disagreements**. The three file-object cases of the oracle (a FIFO, a symlink to
`/dev/zero`, a directory) are not handed to this bench, which counts and prints them apart. And, on 1.4.0, **none in the direction
that would matter most — nothing this repository accepts and the third stack refuses** (on 1.6.0 there is one, declared:
`holder_key_unknown`, above). One word needs care in that sentence: "refuses", for the third stack, means "raises". Of
its 19 refusals on 1.4.0 (22 on 1.6.0: 11 and 11), 8 are deliberate and carry a message, and 11 are uncaught internal errors (`JSONDecodeError`,
`'str' object has no attribute 'get'`, a failed tuple unpack). Fail-closed in effect, but not a verdict, and the bench
prints that split rather than hiding it inside a total. The buckets that decide what counts as a disagreement at all
are this repository's own; the one direction never bucketed away by a reason is "we accept, the third stack refuses" —
since 1.6.0 a divergence there can only be declared case by case, with its clause and conditions (control 8).

**The other direction, which comparing opinions cannot reach.** Every pack above is produced here, so a reading shared
by both of this repository's verifiers would also shape the corpus they are tested on. So the third stack also ISSUES:
it mints tokens — with and without decoy digests — and this repository's Python reference verifies them and resolves
the same claims. Both cases pass, and the bench asserts the shape rather than asserting it in prose: each issued token
carries one `{"...": <digest>}` array-element placeholder in its signed payload, a shape no hostile file here
exercises. The Node verifier is not run on them. What is still NOT cross-checked, stated plainly: nested and recursive disclosures, and delegation chains.

**Positive controls, because a bench that cannot go red measures nothing.** A flipped signature must be refused; a
rewritten disclosure's forged value must never be disclosed (the presentation itself is ACCEPTED by the third stack —
that is the declared divergence below); a wrong key must flip the third stack's verdict. That a disagreement is
actually REPORTED and turns the bench red is held by its own ablation: `AP2_XCHECK_SEED_DIVERGENCE=1` corrupts the key
handed to the third stack, and the run must both print the seeded `[DIFF]` and exit non-zero. The workflow carries
the bench and that ablation as their own steps; whether they are green is a fact about a run, and belongs in the
release notes with the run behind it. Since 1.4.0 a refusal at a closed object of SPEC §9.1 is checked underneath before it
is set aside: the bench rebuilds those objects as `build` writes them and compares the verdict that is left, and four
more controls hold that step: closed objects broken around a token we refuse and the third stack accepts (asked for real);
a recorded KB copy around a KB-JWT that fails, and an artifact only the closed layer refuses (the third stack's verdict
supplied by the control, accept and refuse respectively, since no real case of either exists); a malformed key block,
which stays this repository's own. Since 1.6.0 a fifth (control 8) holds the declaration of a divergence in the direction
"we accept, the third stack refuses": the declared case must be printed apart, and five variants of it — another case
with the same reason, the same case with another third-stack reason, our KB-JWT verified, our KB-JWT absent, an issuer
carrying `cnf.jwk` — must each stay a disagreement. A control 9 holds the mapping of the 1.6.0 pack
refusal: with an unknown key in every entry, each entry carries the §9.1 error and verifies underneath once the others'
unknown keys are removed; a refusal that survives the removal (an unknown key in a producer-signature entry) stays a
refusal. The summary line counts the declared case apart from the undeclared ones.

**Every malformed input gets a verdict, never a traceback** (`verifiers/type_fuzz.py`). The count above — 11 of the
third stack's 19 refusals being uncaught internal errors — raises the same question about this repository, and it is
the one question here that is this repository's business to answer. `test_hostile_files_are_refusal_receipts_never_tracebacks`
already held it for ten hand-picked FILE-level shapes (eight malformed files, a missing path, a directory) against the
Python reference called as a library, and the differential oracle already runs BOTH verifiers as subprocesses on the
113 hostile files, turning a non-JSON answer into a crash marker that never agrees. What this adds is the fields one at
a time instead of hand-picked files, and a positive control for the crash detector itself. Measured 23/09/2026: every field of a valid pack
(88 of them) replaced by each of eight hostile types — `null`, a number, `""`, `[]`, `{}`, a boolean, a float where an
integer belongs, a lone surrogate — is **695 hostile mutations, answered with a verdict 1390 out of 1390 times** across
the two verifiers (nine substitutions left the pack byte-identical to the valid one — a `true` replaced by `True` — and
are counted apart rather than inflating the denominator). An answer means stdout parses to an object with a boolean
`valid` AND stderr is empty: a receipt printed before a traceback does not count. The harness ships its own crashing verifier and must catch it
first: it does, on 7 of the 8 mutations of the field that verifier mishandles (the eighth is `{}`, which really does
have the method it calls), and the gate is that exact number, not "at least one" — a detector degraded to seeing a
single crash out of eight would pass a laxer test. Below that, it exits 2 without measuring anything.

**What the numbers do NOT cover,** stated so nobody reads them as more than they are. The third stack has no notion of
the container (digest, bindings, producer signature, RFC 3161, policy, key provenance, and the `resolved_claims` the
file records), so **42 packs** (1.6.0, 2026-10-18) this repository refuses at the file level and **16 artifacts** it refuses at a layer
the third stack has no notion of (key provenance, the `resolved_claims` the file itself records, and since 1.4.0 the
closed objects of SPEC §9.1) have no
third-stack opinion at all; **2 more artifacts** carry a key block that is not a key (`null`, or a `jwk` that is a
list), so there was nothing to hand over and they are counted on their own line rather than vanishing from the
denominator; **7 artifacts** (1.7.1: + `sd_disclosures_too_deep`; 6 up to 1.7.0) are refused under the §3.1 profile this repository
declares stricter than the RFC; on **7 packs** the KB-JWT's `aud`/`nonce` cannot be read, so its binding could not be
compared (where they can be read they are passed through, so the third stack checks the key-binding signature and its
`sd_hash` too — feeding a token its own `aud`/`nonce` validates them against nothing, which is what the sealed scope
already says); and **3 hostile files** this bench cannot even read (a BOM, a 100000-deep nesting, a raw non-UTF-8
byte). Of the six verification steps of SPEC §6, this bench covers the signature and the disclosure resolution inside
step 2 — not the §3.1 profile, not `claims_match`, not the KB-JWT expectations, not the provenance reconciliation.

**Two declared divergences, each with its clause.** On a presentation carrying a disclosure that matches no digest, this
repository refuses and the third stack accepts, returning a payload with the claim dropped. RFC 9901 §7.1 step 5: *"If
any Disclosure was not referenced by digest value in the Issuer-signed JWT (directly or recursively via other
Disclosures), the SD-JWT MUST be rejected."* No forged claim passes either way — the divergence is the verdict, not the
content. The second goes the other way. `holder_key_unknown` carries a KB-JWT while the issuer payload has no `cnf.jwk`:
this repository accepts the pack and states `holder_binding` `not_evaluated`/`holder_key_unknown` (SPEC §6 step 2: the
KB-JWT is recorded as unverifiable and never fails the pack by itself); the third stack, which this bench asks with the
KB-JWT's own `aud`/`nonce` — i.e. as a verifier that requires key binding — raises *"No holder public key in SD-JWT"*.
RFC 9901 §7.3 makes that a verifier-policy question, not a rule: step 1, *"Determine if Key Binding is to be checked
according to the Verifier's policy for the use case at hand"*; step 5 (*"If Key Binding is required: a. Determine the
public key for the Holder from the SD-JWT"*) and the abort that follows a failed step apply only under that policy; and
§9.5, *"Verifiers MUST decide whether Key Binding is required for a particular use case before verifying a credential."*
This format verifies offline, cannot validate `aud`/`nonce`/`iat` (§7.3 steps 5.e/5.f) and does not require key binding;
a relying party whose policy does reads `not_evaluated` as not met. The bench declares it with every condition checked
on the artifact, so any other divergence in that direction still turns it red. Three further cases are not a defect of anyone: they are where the RFC's own verification algorithm ignores what its
structural MUSTs require. `_sd` that is not an array of strings (§4.2.4.1: *"The _sd key MUST refer to an array of
strings"*) and an array placeholder whose value is not a digest string (§4.2.4.2: *"The value MUST be the digest of the
Disclosure"*) are MUSTs addressed to the Issuer — and §7.1 step 3.b collects only well-formed `_sd` arrays and
`{"...": string}` objects, then step 3.e removes every `_sd` key, so ignoring the malformed part is exactly what the
RFC prescribes to a verifier. This repository rejects instead: a stricter choice of this format, not a third-party
defect. Measured, with the third stack's own returned payload printed by the bench: a malformed `_sd` (`{}`, `[1]`)
leaves `{"iss": "x"}`, while `{"...": [1]}` comes back inside the verified payload as `{"a": [{"...": [1]}], "iss":
"x"}` — an ordinary array element, per §7.1 step 3.b.ii, and issuer-signed content, so not an unauthenticated
injection. `_sd: null` is refused by BOTH.

Independent implementations (any language): open a PR to be listed here.

- [`aos-standard/catalog` `docs/runs/ap2-evidence-pack-cold/`](https://github.com/aos-standard/catalog/tree/main/docs/runs/ap2-evidence-pack-cold) — Python, written from `SPEC_AP2_EVIDENCE.md` only (reference and JS verifiers not opened); `cryptography` for ES256/Ed25519/P-256, the `openssl` 3.6 binary for ML-DSA-65. v1 `ap2_cold_verifier.py` sha256 `638bb3b7…a9beb5`, run at catalog `556b982` against vectors `f03abbc` (1.5.3): 26/26 (first scored run 25/26, one check reordered); unchanged against `c08128e` (1.5.4): 29/29. v2 `ap2_cold_verifier_v2.py` sha256 `187b0dd2…cd45` (one fix: a KB-JWT whose `sd_hash` does not match fails the artifact, RFC 9901 §7.3 step 5.g — found by the maintainer on 1.6.0): 38/42 at `a01867e` (1.6.0); the other four: the 1.6.0 change to §9.1 (an unknown key in an artifact or producer-signature entry now refuses the pack; this verifier keeps the 1.5.x outcome, 2 vectors) and the `trust_anchor` / `tsa_cert` policy keys, not implemented (2). `requires_backend` not read (`ADDENDUM-a01867e.md`, catalog `0dd7094`).

## Tests

```bash
python3 test_ap2_evidence.py      # negative controls first — the bench can fail
python3 test_ap2_conformance.py   # conformance vectors + ACVP ML-DSA-65 + signature suite + acceptance profile + CLI grammar + JS agreement
python3 test_ap2_schema_mutants.py     # closed schema (SPEC §9) under generative mutation, both verifiers, quick subset
python3 test_ap2_closed_schema_gaps.py # closed schema: the cases the generative bench does not derive (optional keys, present, KB record, report order)
python3 test_ap2_anchors.py            # 1.5.0: stamp / build --tsa repeated with a real local TSA, anchor identity, the earliest gen_time, --min-anchors in both verifiers
python3 test_ap2_sd_rules.py           # 1.7.0: RFC 9901 §7.1 steps 4 and 3.c.ii.2 proved generatively — random payloads with digests in every position, planted repeats and reserved names, both verifiers (red on 1.6.0)
python3 test_ap2_mandate_type.py       # 1.12.0: SPEC §2.2, the declared AP2 mandate type against the vct, both verifiers
python3 test_ap2_status_list.py        # 1.12.0: SPEC §2.3, the sealed Token Status List token, draft-21 Appendix C, both verifiers
python3 test_ap2_issuer_mldsa.py       # 1.12.0: SPEC §2.4, RFC 9964 Appendix A.1, both verifiers
python3 test_ap2_receipt_reference.py  # 1.12.0: SPEC §4.1, the two definitions of a receipt's reference, both verifiers
python3 test_ap2_payments.py           # 1.12.0: SPEC §14, every receipt of the reference compared with the JS verifier's
python3 test_ap2_context.py            # 1.13.0: SPEC §15, the transaction context, transaction_data, one transaction (red on commit 4daa063, before §15)
python3 test_ap2_ucp_binding.py        # 1.15.0: SPEC §16, the UCP nested binding, third-party vectors and generated checkouts, both verifiers (red on 1.14.0)
python3 test_ap2_type_unread.py        # 1.15.0: SPEC §14.1, §16.1: a mandate whose type cannot be read is named, never passed over, both verifiers (red on 1.14.0)
python3 test_ap2_pem_search.py         # 1.15.0: the search for the certificates of a --tsa-cert / --trust-anchor file, linear in the file, both verifiers (test_time red on 1.14.0)
python3 test_ap2_restriction.py        # 1.7.0: SPEC §11, the restriction record profile (the two open mandates of AP2's documentation, decoded verbatim)
python3 test_ap2_chains.py             # 1.9.0: AP2 chains `~~`, receipts over the issuer JWT, --require-binding — goodmeta vectors, AP2 SDK chains, 400 generated chains, the hop rules in both verifiers, both verifiers (red on 1.8.x)
python3 test_ap2_ed25519_order.py     # 1.13.0: SPEC §5, an Ed25519 key of mixed order or an R of small order is a FAIL in both verifiers
python3 test_ap2_tsa_token_digest.py   # 1.13.0: SPEC §3.2, a TSA token signed over SHA-1, MD5 or any digest outside SHA-2/SHA-3 is tsa_verified false, both forms of sid (red on 1.12.0); 1.14.0: the digests of 224 bits have a day
python3 test_ap2_path_keys.py          # 1.14.0: SPEC §3.2 and §6 step 7, every key of a TSA path and of an x5c chain admitted on its day (rule 6 of omega-nucleo-comune 0.11.1, eddsa_point and rsa_key included; red on 1.13.0)
python3 test_ap2_tsa_ess_ids.py        # 1.9.0: a TSA token whose ESS attribute lists more than one ESSCertID (RFC 2634 §5.4 / RFC 5035), with a local TSA (red on 1.8.x)
python3 test_ap2_tsa_rule10.py         # 1.16.0: genTime out of form or not read, an unknown critical extension, the certificates named, the status of the response, in both forms of sid (local TSA; red on 1.15.1); 1.17.0: a certificate of the token that the check does not need, malformed (refused) or not (red on 1.16.0)
python3 test_ap2_secrets.py            # 1.11.2: a canary in every input that takes a key or a URL, searched in every output of both verifiers and of build
python3 test_ap2_depth.py              # 1.7.1: generated chains of nested disclosures around 512 and 1000 levels, up to 20000 — library, build, both verifiers; the 64 MiB bound at the byte for build, and stamp and sign_evidence on a pack 200 bytes under it (red on 1.7.0)
python3 verifiers/schema_mutants.py --full   # the release measurement (16 503 mutations in 1.5.0); --py-root/--js point it at an older checkout = positive control
python3 verifiers/differential_oracle.py   # Python vs Node on every vector, hostile file and CLI case (needs node)
verifiers/lax_python_ablation.sh           # the strict layers removed from a copy of the reference -> the suite must be red
AP2_SDK_PATH=... python3 verifiers/sdk_crosscheck.py --hostile   # a third stack, written by other people, on the same tokens
```


## Credits

Other people's work this repository uses or learned from, each under its own licence (see also [NOTICE](NOTICE)):

- **Data**: NIST Randomness Beacon 2.0 pulses and certificates (U.S. government work, 17 U.S.C. §105) in
  `spec/vectors/beacon/`; 15 NIST ACVP ML-DSA-65 sigVer cases in `pqcrypto/vectors/` (generated from NIST's JSON); the ISO 4217 minor units
  of five currencies (facts; no currency list is shipped); the 23 chain and 12 receipt vectors of goodmeta/ap2-conformance
  (Apache-2.0, minted from the AP2 SDK; copied verbatim with their NOTICE into `spec/vectors/ap2_chains/`) and chains
  emitted with the AP2 SDK (Apache-2.0) in `spec/vectors/ap2_chains/`; the two sample certificates of
  google-agentic-commerce/AP2 (`code/samples/certs/`, Apache-2.0, copied verbatim) in `spec/vectors/ap2_certs/`; the
  ML-DSA-65 JOSE example of RFC 9964 Appendix A.1 and the Appendix C vectors of draft-ietf-oauth-status-list-21 (IETF,
  unmodified portions, IETF Trust Legal Provisions) in `spec/vectors/rfc9964/` and `spec/vectors/status_list/`.
- **Independent verifiers used as oracles**: the AP2 Python SDK of google-agentic-commerce/AP2 (Apache-2.0), run by
  `verifiers/sdk_crosscheck.py` from a checkout the user provides; OpenSSL (Apache-2.0) for `--tsa-cert` and
  `--trust-anchor`; pyca/cryptography (Apache-2.0 or BSD-3-Clause) for the signatures; for the payment evaluation (SPEC §14.6)
  @ar-agents/ap2 0.3.1 (MIT) and ap2-protocol-js 0.1.0 (Apache-2.0), run by `verifiers/payment_rivals.py` from a
  node_modules the user provides, not copied.
- **Formats learned from others**: the NIST beacon serialization, cross-checked with clcert/beacon-verifier (MIT; no
  code copied); the AP2 mandates of google-agentic-commerce/AP2; SD-JWT (RFC 9901), SD-JWT VC, OpenID4VCI, RFC 3161,
  RFC 7515 and the other standards named with their versions in SPEC_AP2_EVIDENCE.md.
- **People**, from the public discussion of google-agentic-commerce/AP2 issue #338: the conformance vectors with
  declared verdicts and the idea of checking ML-DSA-65 against an ACVP subset answer a proposal of navigatorbuilds (the Elara project, elara-mesh),
  whose independent reader written from SPEC_AP2_EVIDENCE.md alone (comment of 2026-09-06) named the places where the
  text, not the reader, decided the answer (the RFC 3161 trust root among them); the `anchors` list of SPEC §3.3 (1.5.0) answers giskard09's point that a pack could carry one commitment and a
  nested one was silently ignored (comment of 2026-10-11).

Vectors copied for SPEC §16: six AP2/UCP chains of vishkaty/ucp-conformance (MIT) in `spec/vectors/ucp_conformance/`; the rule
is the Universal Commerce Protocol's (Apache-2.0).

Third-party vectors read for SPEC §15.4 (not copied here): lifst-coder/ap2-evidence (Apache-2.0), which re-wraps vectors of
goodmeta/ap2-conformance (Apache-2.0), NagaYu/kya-bench (Apache-2.0) and cuichangquan/ap2-mandate-verifier (MIT).

## Contact and citation

- **Questions, interoperability reports, divergences found by your own verifier**: open a thread in this repository's
  [Discussions](https://github.com/robertolocatelli81-dev/ap2-evidence-pack/discussions) or an issue; e-mail: roberto.locatelli.81@gmail.com.
- **No paid work**: no paid pilot, support contract or commercial licence is offered: this is non-commercial open
  source.
- **Licence**: Apache-2.0: use it freely, also in closed products. If you build on it, a note in Discussions helps the roadmap (and tells the author the work is used).
- **Citation**: DOI [10.5281/zenodo.22539659](https://doi.org/10.5281/zenodo.22539659) (Zenodo, concept DOI: always the latest version).
- Author: Roberto Locatelli, 2026. Public interventions by his AI agent (Noûs) are signed as such.

## License

Apache-2.0 — © 2026 Roberto Locatelli. Built to be contributed to / aligned with the
AP2 ecosystem; feedback and adaptation requests welcome.

## Disclaimer

This is an independent, third-party tool. It is **not affiliated with, endorsed by, or
sponsored by Google** or the AP2 / Agent Payments Protocol project; "AP2" is used solely
to describe the protocol this tool interoperates with. The software is provided **"AS IS"**,
without warranties or conditions of any kind, and with no acceptance of liability, as per
the Apache-2.0 license (§7–8). Nothing in this repository is legal advice, and no
representation is made that any output constitutes admissible or sufficient evidence in
any legal or regulatory proceeding.

## Versioning

Within 1.x these do not change: `build_evidence(artifacts, out_path)`, `verify_evidence(path)` → dict with `valid` and,
when false, `refused`; the CLI `ap2-evidence build|verify` (1.5.0 adds `stamp`, 1.7.0 `restriction`) and its exit codes (0 valid or done, 1 not valid or refused, 2 a usage error). Wheel layout,
dependency floors and new refusals may change in a minor release and the changelog says so. A change to the three above
is 2.0, with one exception, made in 1.5.2 and extended in 1.5.3 to one case: exit 74 when the receipt, the pack, a refusal or a usage
message could not be written whole, or when `--tsa-cert` or `--trust-anchor` could not write the temporary files openssl
reads, could not start openssl or had no answer from it in time (`verify_evidence` then raises `Ap2WriteError`); in 1.5.3,
when `stamp` could not start the openssl that makes its query or had no answer from it in time (`add_anchor` raises
`Ap2WriteError`; 1.5.2 refused it, exit 1). 1.5.1
exited there with 120, with 1 and a traceback (a valid pack included), with 1 as a refusal (`stamp`) or as "not valid"
(`--tsa-cert`, `--trust-anchor`), with 0 and `"tsa_verified": false` or `"chain_verified": false` for a check never
completed (`--tsa-cert` with no anchor policy, `--trust-anchor`; openssl not started or too slow), or with the verdict's
0/1 or the usage 2 while the output was lost or went to stdout.

cryptovalid-opencore >= 0.18.0 depends on this package (its `ap2` extra) and ships no copy of it; the
`downstream-cryptovalid` CI job runs its AP2 suites against the wheel built from every change here (first run green on
2026-10-05, run 37287815388).

## Install (pip)

```bash
pip install ap2-evidence-pack   # PyPI, since 1.7.3 (2026-11-13)
pip install --extra-index-url https://robertolocatelli81-dev.github.io/pypi/ ap2-evidence-pack   # or this index: the same files
```

Installed beside PyPI's `pqcrypto` package? Fine since 1.3.0: this wheel ships its signature suite as `ap2_pqcrypto/`
(the clone keeps `pqcrypto/`). 1.2.2 and earlier overwrote that package's `__init__.py`. Requires `cryptography >= 48`
(ML-DSA-65).

Release artifacts are attached to GitHub Releases; the index links carry `#sha256=` fragments verified by pip. All documented `python3 <file>.py` commands keep working unchanged from a clone.
