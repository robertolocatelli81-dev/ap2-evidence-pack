# Changelog

## 1.17.0 — 2027-01-01

- **A time-stamp token with a malformed certificate is refused (SPEC §3.2).** With `--tsa-cert`, a certificate of the token whose
  key is not admitted, or is not read, was left out before openssl saw the token: a malformed one that the check did not need
  was accepted, `tsa_verified: true`. The token is now read whole, as received, and such a one is `tsa_verified: false` with its
  reason. A well-formed certificate more than needed is still accepted. The same for a malformed status beside the token
  (`PKIStatusInfo`). Both are under no signature; the signature of the TSA was checked before and is now. **A pack whose token
  was altered there goes from `true` to `false`**, and fails under `--require-anchor --tsa-cert`.

- **Security: a private key given on the command line by mistake is not repeated (SPEC §2).** A key typed, or expanded by the
  shell from its file, came out whole on stderr, and so could stay in a log, in the place of the command, of the evidence file
  of `verify`, `restriction` and `payments`, of an artifact of `build`, and of the value of `--tsa-cert`, `--trust-anchor`,
  `--min-anchors`, `--require-binding` and `--at`. Now an argument with the form of a
  private key (a PEM, 43 or more hexadecimal or base64 digits, a list of 31 or more bytes), where the command takes none as
  public, ends it with exit 2 before a file is read or written, and is not repeated. If it happened with a real key, treat that
  key as disclosed and replace it. The JavaScript verifier did not repeat it. **What a caller must know:** `build` refuses a
  new pack named like a key (64 hexadecimal digits); write `./` before it. Such an argument is exit 2 also where it was 1: the file
  of `stamp`, a name of `--mandate-type` or of `--status-fetch`. **A path of yours can have that form**: 43 or more letters,
  digits, `/`, `_` or `-` in a row, of both cases, with no extension right after them, in a folder that is not there (a
  temporary folder of macOS already removed, a disk not mounted). Then `build` is exit 2, where it was 74, and the error does
  not name the path: make the folder, or write `./` before a relative path and `/./` before an absolute one. A path whose folder
  is there is not touched, nor is one that ends with `.json` right after those characters.
  A key given as `--subject`, `--expect-nonce` or another public value is taken as that value. Rule and limits: `ap2_nucleo/`, now omega-nucleo-comune 0.11.2 (commit
  4362d25), with one more file, `ap2_nucleo/arguments.py`.

No state, no `met` and no exit code of `payments` changes. The next three points were asked by lifst-coder in
google-agentic-commerce/AP2 #338.

- **A payment that names its checkout mandate as issued, beside the form presented (SPEC §14.3).** The form presented with
  fewer disclosures, another checkout mandate and none gave one reason, `checkout_not_in_pack`. When an open checkout mandate
  of the pack withholds a disclosure the reason is now `checkout_may_be_undisclosed:<names>`: it could be the one, or not.
  Both verifiers. `build` says it when the pack is made: `payment_references_not_in_pack` in its result. With
  `--one-transaction` a closed checkout mandate that withholds its `checkout_jwt` gives the same reason (§15.3). **A program
  that compares the reason with `checkout_not_in_pack` has one more to read.**
- **A missing receipt is named (SPEC §15.3).** With `--one-transaction`, `receipts_missing` lists each closed mandate that no
  receipt of the pack names, and is `[]` when each has one. Who signed the receipt is not judged. `met` does not change for it: §15.3 has the reasons for and against.
- **A budget judged on the pack alone says so (SPEC §14.7).** Without `--prior`, `prior_not_stated` names each open payment
  mandate with a budget or a recurrence. Both verifiers. The entries of `budgets` do not change.
- Conformance set: 96 vectors (+ 1, `make_vectors_1170.py`). Every earlier vector is unchanged.
- The licence of the package is stated as PEP 639 asks (`License-Expression: Apache-2.0`), with the LICENSE and NOTICE of
  `ap2_nucleo/` among its licence files: setuptools says that from 2027-02-18 it may not build the form used up to 1.16.0. Who
  builds the package from its source needs setuptools 77.0.1 or later; the wheel holds the same modules.
- SPEC §3.2 cites ETSI TS 119 312 V2.2.1 (December 2026), which takes the place of V2.1.1: the keys admitted today, and their
  dates, are the same. The copy of the common core still cites V2.1.1.
- **How the user of an EU wallet was authenticated (SPEC §15.5).** With `--transaction-data`, when an object of the request
  has a `type` that begins with `urn:eudi:sca:`, a check `sca` follows: the verified KB-JWT must carry `jti`,
  `response_mode` and an `amr` with at least two different categories among `knowledge`, `possession` and `inherence`, each
  method among those TS12 1.0.1 §3.6 defines, and no `jti` twice among the presentations compared. The methods are listed in
  the result. A pack read with such a request, whose wallet does not state them, is no longer `valid`: 1.16.0 did not look.
  Tested on invented data: no presentation made by a real wallet has been read yet.
- **A request with a decimal amount is read.** An object of `transaction_data` with a number like `12.50` was taken as one that
  names no hash algorithm: a right answer in `sha-384`, asked for by the request, was refused as `hash_alg_not_requested`.
  An object that is no base64url JSON object is now said, in `objects_unread`.

## 1.16.0 — 2026-12-31

**A time-stamp token whose genTime cannot be read is refused (with `--tsa-cert`).** Its certificates were judged at the
current time, as if the token stated none, and the answer was `tsa_verified: true` with `gen_time: null`. Measured on
2026-12-30 on 1.15.1 with OpenSSL 3.0.22, on the fifteen forms of the time of `test_ap2_tsa_rule10.py`
(`test_each_form_of_the_time`), each stating 1 January 2020 and each in both forms of `sid`: of these 30 tokens, signed by a
trusted test authority whose certificates began on the day of the measure, 22 were taken; with the same time in its right
form the token was refused. Only who holds the key of an authority the relying party trusts could make one: the same
tokens by another authority were refused. SPEC §3.2 said that the current time was used; it now says that the token is
refused.

- `tsa_verified` follows rule 10 of omega-nucleo-comune 0.11.1 for both forms of `sid` (SPEC §3.2). With the signer named
  by its key identifier 1.15.1 took a token that names a certificate that is on no path; with issuer and serial number it
  answered as `openssl ts -verify`, which takes a list without the certificate that issued the signer's, and refuses some
  valid lists by the order of the certificates. A critical extension of the TSTInfo was taken in both forms, and is
  refused; so is, in both, a policy, serialNumber, ordering or nonce that is not DER. With the key identifier a
  certificate listed twice after the signer's is no longer a refusal by itself. Measured on 2026-12-30 on 295 tokens, each
  in both forms, under a `--tsa-cert` file of `CERTIFICATE` blocks: 1.15.1 gave two answers for 41 of them, 1.16.0 for
  one, a token without its signer's certificate when the file holds it (`null` with issuer and serial number, `false`
  with the key identifier, as before). With a file in openssl's `TRUSTED CERTIFICATE` form the core is not asked again
  (it does not read trust settings): a valid token that `openssl ts -verify` refuses by the order of its certificates
  stays `tsa_verified: false` with issuer and serial number, as in 1.15.1 (6 of 38 lists measured).
- On Windows an `openssl` found as a batch file (`.cmd`, `.bat`) is not run for this rule: under a file of `CERTIFICATE`
  blocks a token that `openssl ts -verify` refuses is then not judged, exit 74 with the receipt, where 1.15.1 answered
  `tsa_invalid`.
- A response whose status is not granted or grantedWithMods holds no token (RFC 3161 §2.4.2): the token beside it is
  `tsa_verified: false`. 1.15.1 answered `true` for a valid one; `verified` was and is `false`.
- A file of trust anchors (`--tsa-cert`, `--trust-anchor`) is read only if it is a regular file of at most 64 MiB, and a
  file that is not read is not given to openssl. Over 64 MiB it is a usage error in both verifiers (exit 2; `ValueError`
  from `verify_evidence`, `verify_restrictions` and `evaluate_payments`): 1.15.1 read a file of any size. `verify_evidence`
  and the command line refused a FIFO, a folder and a device already; the checks under them, called with a FIFO, now
  answer that the file is not read, where in 1.15.1 they did not return (stopped after 100 s in the measure). A file that
  grows past the bound after the command line has looked at it is the same usage error (exit 2).
- The certificate of a NIST pulse in base64 with leftover bits that are not zero is refused (`certificate_base64`), by
  both verifiers: the same bytes had more than one spelling. A pack with such a certificate was `valid`, and is now
  refused as malformed (exit 1); `build` refuses to make one.
- A number written with a digit that is not ASCII (`1６`) is not JSON on any Python. Where `_json` in C is missing
  (PyPy, some builds) json's scanner written in Python takes such a digit after the first one, up to Python 3.11.
  Measured on 2026-12-30 on 1.15.1 with that scanner, Python 3.9 and 3.11: `{"a": 1６}` was read as 16, and a pack
  with one such digit in an `iat` was `valid` while the JS verifier refused it (exit 1); with the C scanner, and on 3.13,
  it was refused already (`test_ap2_numbers.py`). The same scanner read the four characters after `\u` with `int(x, 16)`:
  `"\u+041"`, `"\u 041"` and `"\u0_41"` were "A" there in the same measure, and are not JSON now on any Python. The copy
  of the common core, `ap2_nucleo/jsonio.py`, which this verifier does not call, refuses both in its strict reader from 0.11.1.
- `ap2_nucleo/` is omega-nucleo-comune 0.11.1 (commit 0eb237f), with two more files: `ap2_nucleo/rfc3161.py`, which this
  verifier imports (a work that lists the files it takes from here has to add it), and `ap2_nucleo/evidence_record.py`,
  which it does not.

- SPEC §10: the informative mapping follows draft-xg-payment-dispute-profile-04 (§4, §6, §10.2, §10.3, §12; it was -03).
- CI: on macOS Python 3.9 and 3.14, on Arm and on Intel, no longer 3.13 nor macOS 15 on Arm; the author runs 3.9 to 3.14 on a Mac
  before a release. Linux and Windows are unchanged.
- The Token Status List is RFC 10100 since 2026-12-30. It was compared that day with the draft -22: for the JWT form, the one
  read here, no verdict changes (an index beyond the list, where the draft said that the token MUST be rejected, is in the
  RFC among the checks after which it SHOULD be; it is refused here as before). The `status` a verifier reports still names
  the draft the check was written from (`draft`), so that receipts and the conformance vectors do not change.

## 1.15.1 — 2026-12-27

**The time the certificate chains of a pack can take is bounded (security, availability; with `--trust-anchor` or
`--tsa-cert`).** The keys of the certificates of an `x5c`, and of a TSA token whose signer is named by its key
identifier, were judged one by one, each with its own bound on the work, and the check made again after a refusal ran
openssl for each certificate, more than once: the time of one chain grew with the number of its certificates. No pack
was accepted that should not be. Measured on 2026-12-27 on one machine, an `x5c` under a root that did not issue it: 24
certificates of RSA 8192 bits 34 s in 1.15.0 and 23 s now, 48 of them (62 kilobytes) 73 s and 23 s; 60 of P-256, each
issued by the next, 26 s and 2 s. The keys given together now have one bound (8192 units: 16 keys of 8192 bits, 303 of
3072), past which an RSA, Ed25519 or Ed448 key is not judged and its certificate is left out (`not_read`), and that
check is not made over 32 certificates (SPEC §3.2). The file of anchors of the relying party is judged certificate by
certificate, as before. Each artifact with an `x5c` and each token is
checked on its own, so one more bound is for all of them: once the chains of one verification took 120 s
(`CHAIN_SECONDS`), the chain being checked stops at its next step and those after it are not begun: a check not run
here (`null`, exit 74 with the complete receipt, SPEC §6.10), never a failed one. In 1.15.0 3 artifacts with 16
certificates of RSA 8192 bits each (205 kilobytes) took 66 and 71 s, and the time grew with their number; 8 of them (543
kilobytes) now end in 123 s with exit 74, 4 or 5 chains answered and the others not run, and 80 tokens with 2 such
certificates each (413 kilobytes) in 121 s. A file of anchors is judged once for its bytes and a day, not once for each chain: under the
file of a Linux system (148 certificates, 3 of them with a key not admitted on 2026-12-27) a valid chain of 3
certificates took 5 s in 1.15.0 and takes 0.03 s after the first. A chain those anchors did not issue is still looked
for under each of them, 7 s for one of 3 certificates (12 s in 1.15.0): 16 such chains fit in the 120 s and the ones
after them are `null`, where 1.15.0 answered `false` for each. Corrected with it, there from 1.14.0: a token whose
signer is named by issuer and serial number, and whose path is found only by the checks made again, was `tsa_verified`
false when one of those checks could not be run (an openssl that gave no answer), a failed token and not a check not run.
Reference verifier only: the JavaScript one runs no openssl. Tests: `test_ap2_path_keys.py`.

## 1.15.0 — 2026-12-26

**A mandate whose type cannot be read is no longer passed over.** Up to 1.14.0 `payments` could answer `met` for a pack
that held, beside a good chain, a closed payment written as `delegate_payload: [payment, {}]`, as an object instead of a
list, or with its `vct` hidden: it had no entry. It has one now, `not_evaluated` with `mandate_form_unsupported` or
`undisclosed_digests`, and the pack is not `met` (SPEC §14.1; both verifiers). The rule does not ask what the artifact
is: a receipt, or any artifact with no `vct`, that holds a digest with no disclosure at its top level has that entry
too, so such a pack, `met` in 1.14.0, is not `met` now. The checks of §16 below follow the same rule: a UCP checkout in
a `delegate_payload` that is not a list of one object is refused for what it refutes by itself, and under a key given
each of the three forms is a failed check. Not closed, and said in SPEC §14.1 and §16.5: an artifact is read as the type
it shows, so a token signed with a `vct` at the top level and its `delegate_payload` behind a digest has no entry when
that disclosure is left out; the new member `undisclosed`, in `payments` and, under a business's key, in `context`,
names each artifact that hides something and has no entry, and leaves the answer as it is. Who writes such a mandate must hold its signing key. Tests: `test_ap2_type_unread.py`.

The UCP nested binding of a closed checkout mandate (SPEC §16, sources read on 2026-12-25). A pack that 1.14.0 called
`valid` can be refused; the format of a pack is unchanged.

- `build` and `verify`, both verifiers: a closed AP2 checkout mandate whose `checkout_jwt` holds a UCP checkout must hold
  the business's `ap2.merchant_authorization` (UCP v2026-08-25: "The checkout mandate **MUST** contain the full checkout
  response including the `ap2.merchant_authorization` field"), and `checkout_hash` must be the hash of that
  `checkout_jwt`. Up to 1.14.0 `build` and `verify` looked at neither. New receipt member `ucp_binding`, one entry for each
  closed checkout mandate that verified, always made; `checkout_hash_mismatch`, `merchant_authorization_missing`,
  `merchant_authorization_malformed` (a signature that has not the length of its algorithm included) and
  `merchant_authorization_alg_not_allowed` need no key and make the pack not `valid`.
- `verify --ucp-merchant-key NAME=FILE` (library: `context.ucp_merchant_keys`; reference only): under the business's ES256
  key both its signatures are checked, the second over the RFC 8785 form of the checkout without `ap2`
  (`merchant_signature_invalid`, `merchant_authorization_invalid`); a mandate that is not `verified` is
  `policy.unmet` `context`. A key given asks for that signature on every closed checkout mandate of the pack: one that
  is not named and not refuted is `failed` with its reason (`merchant_key_not_given`, `undisclosed_digests`,
  `checkout_jwt_malformed`, `not_ucp_checkout`, `mandate_form_unsupported`), an artifact whose type cannot be read is
  `failed` (`undisclosed_digests`, `mandate_form_unsupported`), and the pack is not `valid` (SPEC §16.3).
- `payments`: the check `ucp_binding` on a UCP checkout. Without `--merchant-key` it is `not_evaluated`, so `met` is false
  where 1.14.0 could say true; other checkouts are judged as before.
- Measured on the six vectors of vishkaty/ucp-conformance (MIT, copied in `spec/vectors/ucp_conformance/`): 1.14.0 accepts
  the three nested negatives; now two are refused without a key and the third (terms changed after the business signed)
  under the key; the three valid chains are accepted and 15 of 15 altered copies refused, as before.
- SPEC §6.9: the equation of `valid` names the two receipt members beside the five states, `ucp_binding` and `not_before`
  (the second has decided `valid` since 1.8.0, §12.3, and was not in the equation); `verifiers/states_controls.py` checks it.
- Not checked, and said in SPEC §16.5: the terms of the business's session, where its key comes from, ES384, ES512 and
  EdDSA (`not_evaluated`), and any key in the JavaScript verifier. UCP requires the platform and the business to verify
  the business's signature: a pack that is `valid` with `merchant_key_not_given` has not had that verification.
- Security, a file of `--tsa-cert` or `--trust-anchor` with many BEGIN lines that no END follows: the search for the END
  went to the end of the file from each of them, in `_pem_certificate_file` (`pemCertificateFile` in the JavaScript
  verifier) and in `_anchors_above`, so the time grew with the square of the file. Measured on
  1.14.0 on 2026-12-25 (Python 3.11.2, processor time): 4000 such lines (109 KiB) took 3.5 s in the first and 3.1 s in the
  second, 16000 (437 KiB) 60 s and 57 s, and 2.3 s in the expression of the JavaScript verifier. Now 16000 take 8 ms and
  1 ms, and the blocks found are the same. Test: `test_ap2_pem_search.py`.
- `verify --tsa-cert` and `--trust-anchor`: every path up from the signer is tried (SPEC §3.2, §6 step 7; reference
  only, the JavaScript verifier runs no openssl). openssl builds its chain on the first untrusted certificate of the
  issuer's name and does not go back; 1.14.0 took away the certificates that lead nowhere and said that a loop was not
  covered. Measured on 1.14.0 and on this tree before the change, on 2026-12-25 with OpenSSL 3.0.22: a valid token and a
  valid x5c chain were refused, in one order of the certificates at least, with two intermediates of one name and two
  keys under the root (the filter of 1.14.0 dropped the certificate below them), with a second certificate of the
  intermediate under a CA whose `pathLenConstraint` that path breaks, and with two CAs certified by each other when the
  intermediate has `pathLenConstraint` 0. Now a check that is still refused is made again on each path up from the
  signer, given alone, the shortest first: 32 certificates and 256 runs of openssl at most, past which the refusal
  stands. Nothing more is trusted: each answer is the whole check on a subset of what was given. Test:
  `test_ap2_path_keys.py`.
- `ap2_nucleo/` is omega-nucleo-comune 0.10.0 (tag v0.10.0, commit 4794457): the point checks of Ed25519 and Ed448 keys
  count in the bound of work of a call, so in a token the key after 1024 Ed25519 or 256 Ed448 keys is `not_read`, where
  the time grew with their number.
  Security, from the core 0.10.0 (its rule 8): of a DER structure 65536 elements at one level and 128 octets of an object
  identifier are read, no more; a token with more is refused before any signature is checked (`the token's SignerInfo is
  not read`). Measured on 2026-12-26 with `weak_token_signature` on a token of 16 MiB filled with elements of 2 octets:
  with the core 0.9.1 no reason, 4.5 s and a peak of 860 MiB for the process; now the refusal, 0.3 s and 271 MiB.
- `payments --prior NAME=USES,TOTAL,CURRENCY[,LAST_IAT]` (library: `prior`; reference only; SPEC §14.7): the payments made
  under an open payment mandate before those of the pack, stated by the one who runs the check. The budget and the
  recurrence count them, and the result repeats the statement. Without it the results are those of 1.14.0, which see
  the payments of the pack only. Of the 104 third-party vectors of SPEC §15.4, three state an earlier spend: with it 69
  agree (67 before), 14 are laxer (16 before).
- JavaScript verifier, as a library: `verifyEvidence` and `evaluatePayments` refuse an option they do not have
  (`TypeError`). Up to 1.14.0 it was passed over, so `evaluatePayments(pack, { prior: … })` would have answered as if
  nothing had been stated.
- An option with a value is given once, in both command lines: `--trust-anchor`, `--tsa-cert`, `--min-anchors`, `--at` and
  `--subject` twice are a usage error, exit 2. Up to 1.14.0 the last one was taken and nothing said of the first, so
  `--tsa-cert A --tsa-cert B` verified under B alone: several certificates go in one PEM file. The options made to be
  repeated (`--key`, `--trusted-producer-key`, `--require-binding` and the others that collect a list) are as before. Test: `test_ap2_option_once.py`, and three cases of `verifiers/differential_oracle.py`.
- SPEC §11.3: which form of an open mandate to keep, the one its issuer gave with every disclosure (a recommendation).
- Test vector `spec/vectors/ap2_chains/sdk_transaction.json`: one whole transaction by the AP2 SDK (both chains, both
  receipts, public keys, the SDK's own answers), and the script that makes one.
- Conformance set: 95 vectors (+ 5, `make_vectors_1150.py`); the runner compares `payments.undisclosed` as well.
- CI: the macOS cells are a job of their own, `tests-macos`, at most five at a time.

## 1.14.0 — 2026-12-22

Security: every key of a TSA path and of an x5c chain, and the digests of 224 bits of a TSA token's signature, have a
day, and a key of the path under which anyone signs is refused (rules 5 and 6 of omega-nucleo-comune 0.9.0).

- Security, `verify --tsa-cert` and `--trust-anchor` (SPEC §3.2 "The keys of the path", §6 step 7): up to 1.13.0 no key
  of a certificate was judged, and `-auth_level 1` takes an RSA key of 1024 bits, a key on secp256k1 and an RSA key
  with e = 3. Measured on 2026-12-22 with OpenSSL 3.0.22 on 1.13.0 (commit c186b6f), each of these keys in each place:
  a TSA path with it as the root of `--tsa-cert`, the intermediate in the token or the TSA's own key was
  `tsa_verified: true` in both forms of `sid`; an x5c chain with it as the root of `--trust-anchor`, the intermediate
  or the leaf was `chain_verified: true` (end to end, a secp256k1 intermediate: `issuer_identity` `verified`,
  `ca_certified`). Now every key of the path, anchor and signer included, is admitted on its day, by
  `path_key_problem` of the core: RSA (rsaEncryption, RSASSA-PSS) of 3000 bits or more, ECDSA on P-256, P-384, P-521,
  brainpoolP256r1, brainpoolP384r1, brainpoolP512r1, Ed25519, Ed448, ML-DSA-44/65/87 and pure SLH-DSA of 192 and 256
  bits on every day; RSA of 1900 to 2999 bits before 2029-01-01; RSA of 1024 to 1899 bits before 2019-10-01; every RSA
  exponent odd, 2^16 < e < 2^256; anything else on no day. The day: for the TSA path, the UTC day of the check (the
  token proves when the evidence existed, not that its own keys were reliable later); for an x5c chain, the UTC day of
  the earliest TSA-verified `genTime` of the pack, at which the chain is already validated (a proof of existence, ETSI
  EN 319 102-1 V1.4.1 §5.2.8.4.1), else the day of the check. openssl is given only the certificates whose key is
  admitted (the token's, those of `--tsa-cert` and `--trust-anchor`, the x5c intermediates; the TSA's and the x5c
  leaf's own key judged too) and runs at `-auth_level 1 -propquery ""` (the core's `LOOSE`); when that check is refused
  and something was left out, it runs again on the files as given: passing there is `tsa_verified: false` with
  `tsa_note` "a certificate of the path holds a key not admitted on YYYY-MM-DD (weak_key; ...)", or `chain_verified:
  false` with `issuer_identity` `not_evaluated` `chain_unresolved` and that text as its detail; else the check is refused,
  with the refusal of the files as given. So a weak certificate off the path changes nothing, and a weak twin of an intermediate (its name, another
  key, signed by the same root) is no longer chosen in its place: on c186b6f such a twin before the intermediate made a
  valid token `tsa_verified: false` in both forms of `sid` (after it, in the subjectKeyIdentifier form), and a valid x5c
  chain `chain_verified: false`.
- `verify --tsa-cert` and `--trust-anchor`, a second certificate of an intermediate that leads nowhere (a
  cross-certificate under a root that is not given, or under one left out for its key): openssl builds its chain on the
  first untrusted certificate of the issuer's name and does not go back, so the valid path beside it was refused in
  one order of the two. Measured on c186b6f, the cross-certificate before the intermediate, its root not given: a
  valid token `tsa_verified: false` in the issuerSerial form, a valid x5c chain `chain_verified: false`. Now a check
  that is refused is made again without the untrusted certificates that no certificate given has issued, and so on up
  (`_issued_ones`, asked of openssl at the time of the check; nothing more is trusted), and the file of admitted
  anchors holds only the certificates that still reach a root of it. Not covered: certificates that issue each other
  in a loop (two CAs cross-certified both ways) can still hide the path beside them, as up to 1.13.0; the answer is
  then the refusal, or the key not admitted when the files as given pass through a key left out.
- Security, `verify --tsa-cert` and `--trust-anchor` (SPEC §3.2 "The keys of the path"): a key of the path under
  which anyone signs is refused on every day. The core 0.9.0 gives the reason `eddsa_point` to an Ed25519 or Ed448 key
  that RFC 8032 does not decode or that is of small or mixed order, and `rsa_key` to an RSA key that fails the partial
  public-key validation of NIST SP 800-89 §5.3.3 (a prime modulus, whose private exponent anyone computes, among
  others). Measured on 2026-12-22 with OpenSSL 3.0.22 on this release before the change (commit d8e59fb, core 0.8.0):
  a root of `--tsa-cert` whose Ed25519 or Ed448 key is set to a point of small order, under which a TSA certificate is
  "signed" with R of small order and S = 0, and a root whose RSA modulus is the prime 2^3217 - 1, under which a TSA
  certificate is signed with d = e^-1 mod (n - 1), each without the root's private key, gave `tsa_verified: true` in
  both forms of `sid`. Now `tsa_verified: false`, `tsa_note` "a certificate given holds an Ed25519 or Ed448 key
  under which anyone signs (eddsa_point; ...)" or "... an RSA key that fails NIST SP 800-89 5.3.3 (rsa_key; ...)", and
  for an x5c leaf under such a root `chain_verified: false` with the same text. When the check on the certificates
  kept is refused, the second run on the files as given (above) is made only when every key left out is `weak_key`
  (`SECOND_RUN`, a closed list): a key not read (`not_read`), `eddsa_point`, `rsa_key` and a reason a later core adds
  are the answer, with no second run; the note says "given" and not "of the path", since without that run a
  certificate left out is not known to be on it. Such a certificate off the path, beside a path of admitted keys,
  changes nothing, as a weak one (rule 6 of the core: measured, `test_a_key_anyone_signs_under_off_the_path`).
- For who verifies packs made earlier: the format and every vector are unchanged (every certificate of the vectors is
  on P-256). A TSA path of RSA keys of 2048 bits verifies as before up to 2028-12-31 and is `tsa_verified: false` from
  2029-01-01, also for packs anchored before; an x5c chain of such keys stays `chain_verified: true` after that day when
  the pack has a TSA-verified token from before it.
- Security, rule 5 (SPEC §3.2): a token signed over SHA-224 is `tsa_verified: false` from 2029-01-01, one over
  SHA-512/224 or SHA3-224 on every day; up to 1.13.0 all three were taken (measured on c186b6f: a token of `openssl ts
  -reply` signed over SHA-224, and one re-signed with `openssl cms -sign -keyid -md sha224`, were `tsa_verified: true`
  / no reason). `weak_token_signature(der, *, at)` now requires `at`, "YYYY-MM-DD", as the core does (a call without it
  is a TypeError); `key_id_token_problem` takes `day=` (by default the day of the check). The digest is judged before the keys of
  the path and before openssl: a token that both rules refuse carries the reason of its digest (SPEC §3.2).
- `ap2_nucleo/` is omega-nucleo-comune 0.9.0 (tag v0.9.0, commit ff5f0e4), copied by its `nucleo_sync.py` (with its
  new `ed448_order.py`); ci.yml checks the copy against that tag; `SOURCES.json` pins v0.9.0. Its `ed25519_order` gives
  the same answers.
- CI: two of the three tests of `test_ap2_currency_table.py`, those against ISO 4217, ran nowhere: they are skipped
  without `CV_ISO4217_LIST`, and no job set it. The static job now downloads list one from SIX (Pblshd 2026-09-17; `SOURCES.json` pins its sha256,
  so the weekly check names a new list) and runs the file with it, red when a test is skipped; no copy of the list is
  kept (NOTICE). Measured on 2026-12-22: with the list the three tests pass; with JPY renamed in it two fail; without
  the variable the step is red, and with JPY renamed the step is red too (its shell has no `pipefail`: the exit of the
  tests is read from `PIPESTATUS`).
- `build`: a FIFO given as the file of an artifact or of `--key` was waited on for ever (measured on 2026-12-22 on
  9def94d: `build ev.json a=FIFO` had not ended after 15 s), as `--transaction-data` and `--merchant-key` were up to
  1.12.0, and the read asked for 64 MiB at once. The file is now read as those are: a regular file only, opened without
  blocking, exit 2 `cannot read ... (not a regular file)`; a directory and a device give that reason too (they gave
  `IsADirectoryError` and `exceeds 67108864 characters`). The text read is the same (15 forms of file compared).
- Security, Windows: the directory of the files openssl is given (the token, the anchors kept) and of the private copy
  of a pack is now made by the core's `private_tmpdir` (`ap2_nucleo/files.py`), which gives it an access list of this
  user alone. It was made by `os.mkdir(path, 0o700)`, a mode Windows applies only from Python 3.9.20, 3.11.10, 3.12.4
  and 3.13 (docs.python.org, `os.mkdir`, read on 2026-12-22): before those it took the list of the folder above, the
  user's own `%TEMP%` by default. Measured by the five Windows cells of the CI (`PrivateDirectory` in
  `test_ap2_bytes_every_os.py`; run 51181848222). On POSIX nothing changes (mode 0700). What it costs on Windows: the
  core reads this user's SID with `whoami`, so where no process can be started the directory is not made. There
  `verify --tsa-cert` / `--trust-anchor` is still exit 74 with the receipt, and its line is `check not run here: cannot
  write a temporary file for openssl: …` (it was `cannot run openssl here: …`: run 51181848222, under a Job Object of
  one process); `restriction` and `payments`, which make a private copy of the pack and ran there up to 1.13.0, are
  exit 74 (`cannot write the private copy of the pack`: not measured on Windows, simulated on Linux under
  `RLIMIT_NPROC` 1 with a core that starts a program at that point).
- CI and tools: ruff 0.17.8 in the static job (0.15.12 was two minor versions behind and no entry of `SOURCES.json`
  watched it; now one of `kind: pypi` does). The generators of the vectors, of the samples and three tools open their
  text files with `newline="\n"` (17 places), so that Python's text mode does not write CRLF on Windows.
- Tools and tests (not in the wheel), the findings of a check of repeated classes of defects, all closed:
  - `verifiers/lax_python_ablation.sh`: when `mktemp` failed, `cd ""` stayed in the checkout and the ablation edited
    the real `ap2_evidence.py`, then exited 0 (measured on 2915a92, on Linux, with `TMPDIR=/nonexistent`: sha256
    `6672bec3…` -> `a09807a0…`, exit 0; macOS' `mktemp` does not fail on a `TMPDIR` that is missing). Now exit 1 and
    the file untouched.
  - `spec/vectors/ap2/make_vectors_1120.py`: with a `cryptography` that has `mldsa` but not the algorithm it rewrote
    30 files and then failed; it now tries first and exits 2 having written nothing.
  - `node`, `git`, `openssl`, `bash` and `ps` are found with the core's `which_absolute` in the tools and in
    `_ap2_platform.py` (never the current folder); Windows' `icacls` by its full path in System32.
  - `_ap2_platform.cpu_seconds`: a process that ends between open() and read() of `/proc/<pid>/stat` is the promised
    `OSError`, not an `IndexError`.
  - `run_ap2_conformance.py`: NaN, Infinity and -Infinity in an expected file are an error of the vector set (exit 2,
    SPEC §7: not JSON). They were read as floats: of the 52 places of `valid_signed.expected.json`, each tried with
    the three, at the twelve values of `normative` the vector was a FAIL, exit 1; at the other 40 another check
    already gave exit 2. A tool named
    in `requires` is a bare program name on an absolute folder of PATH, anything else is absent (SKIP): a path was
    run (`"/usr/bin/openssl"`: PASS up to 2915a92). Both in `test_ap2_conformance.py` (on 2915a92: one fails, one
    ends in an error).
  - the differential oracle reads a missing algorithm as no backend; a check of booleans no longer takes 1 or 1.0;
    three test files assert the state with the reason; `test_three_writes_give_three_names` (new).
  - `.classi_ok`: 17 findings that are not defects, each with its measured reason (an eighteenth was the date of a
    draft's state wrapped onto the next line of this file, in the entry of 1.12.0: it is on its line now).
  - Each change above has its test: `test_ap2_platform_helpers.py` (new, 8 tests: on 2915a92 six of them do not
    pass) and two more cases in `test_ap2_conformance.py`.
- Review of 2915a92 and a7b2e1e, before any release:
  - Security, never released: from 2915a92 `build --key NAME=FILE` (and `--status-key`, and an artifact's file)
    repeated the system's own text of a plain `OSError`, which names the path, and the path may be a private key
    given in place of its file's name: on Linux past 255 bytes (`[Errno 36] File name too long: '{"kty": …, "d": …}'`),
    on Windows for any JSON (`[WinError 123]`; the five Windows cells of CI run 51181848222, `test_ap2_secrets.py`).
    Only the two reasons written by this program are repeated now (`not a regular file`, `file too large`); two more
    cases in `test_the_command_line` (on a7b2e1e it fails).
  - Windows, tests: a faked `subprocess.run` answered for the core's `whoami` too, and under a Job Object of one
    process the first program refused is `whoami`, not openssl (the same run: `test_ap2_numbers.py`,
    `test_ap2_openssl_not_run_tsa.py`, `test_receipt_not_written.py`). The fakes now let `whoami.exe` through
    (`_ap2_platform.all_but_whoami`) and the test of the Job Object takes either line.
  - CI: the cells on an Intel Mac have 90 minutes, not 60: they took 41 to 56 minutes in three runs and in run
    51193455905 `macos-26-intel` was cancelled at 60, every step before it green.
- SPEC §15.2, sources: on 2026-12-21 IT-Wallet's `remote-flow.rst` changed at the head of `versione-corrente` (pull
  request #1245, commit 76d68bc, in no release on 2026-12-22): `transaction_data` an array of base64url strings as in
  OpenID4VP §5.1, `transaction_data_hashes_alg` in each object. That is the reading this check already makes; the check
  is unchanged, the SPEC says so, and `SOURCES.json` pins 76d68bc.
- `openssl verify` of the x5c chain and of the signer of a subjectKeyIdentifier token now also passes `-propquery ""`
  (OpenSSL 1.1.1 accepts SHA-1 at level 1 and does not know the option; those checks already needed OpenSSL 3.0 for
  `-no-CAstore`).
- Tests: `test_ap2_path_keys.py` (new, 17 tests: each kind of key in each place of a TSA path, both forms of
  `sid`, and of an x5c chain on three days; RSA of 1023, 1024, 1899, 1900, 2999 and 3000 bits, P-224, P-384, P-521,
  brainpoolP384r1/P512r1 and Ed448 on the days 2019-09-30, 2019-10-01, 2019-10-02, 2028-12-31, 2029-01-01, 2029-01-02;
  the TSA path at 2028-12-30 to 2029-01-02 and 2019-09-30/2019-10-01; weak certificates off the path and a weak twin; a
  weak anchor beside an admitted one; a second certificate of the intermediate that leads nowhere, in both orders, one
  and two certificates up, in the token and in the file of anchors, and at a proven time for certificates that have
  ended; the digest of the token judged before the keys, on a path of P-256 keys and on one that both rules refuse;
  an Ed25519 and an Ed448 root of small order and an RSA root of prime modulus, each with a certificate signed under
  it without its private key, in the TSA path (both forms of `sid`) and as the root of an x5c leaf; such a root off the
  path, in the file of anchors, in the token and in the x5c, beside a path that verifies and beside one that is
  refused; the second run as a closed list;
  files with openssl trust settings; a refusal that stands; end to end with `issuer_identity`). On d8e59fb, the
  first form of this release with the core 0.8.0, the four tests of the core 0.9.0 do not pass (two fail, two end in
  an error, `SECOND_RUN` and the reason `eddsa_point` not being there) and the other 13 pass, once "0.8.0" in the notes
  of that commit is written "0.9.0", the word these tests expect (with that commit as it is, nine of the 13 fail too,
  on that word alone). On c186b6f 11 of those 13 fail (with `_check_day` given to that module so that the test can fix the day; without it every test of this
  file and of the next fails or ends in an error, the function not being there); the two that pass there are the
  controls (a refusal that stands, the table against its oracle). `test_two_certificates_of_one_ca` of
  `test_ap2_chain_digests.py` has the second certificate in the x5c too, in both orders (red on c186b6f for the one
  under a root not given).
  `test_ap2_tsa_token_digest.py` (14 tests; on c186b6f, `_check_day` given, 8 fail: six through `at`, which that version
  does not take, one for the copy of the core, and `test_a_token_signed_over_sha224`, whose token that version takes on
  2029-01-01; that test is skipped where openssl writes another digest for sha224, as OpenSSL 4.1.0 did on Windows, and
  the name alone is judged on every openssl): `test_the_closed_list` and `test_generated` expect SHA-512/224 and SHA3-224 refused
  (1.13.0 took them, as the list it closed); new `test_the_digests_of_224_bits_have_a_day` (both forms of `sid`, the
  days around 2029-01-01); `test_ap2_chain_digests.py` and `test_ap2_tsa_token_digest.py` fix the day of the check at
  2026-12-22, since their chains are of RSA keys of 2048 bits. Mechanical mutants of the new lines of ap2_evidence.py,
  one at a time (26, each run on the three files above): all fail a test; one of them, the
  file of anchors written whole instead of its admitted certificates, passed the first round and fails
  `test_a_weak_anchor_beside_an_admitted_one`, added for it. With the day of the check moved to 2029-01-01 in a copy,
  every test file of the suite passes: no other test depends on the day.

## 1.13.0 — 2026-12-21

Security: a TSA token signed over SHA-1 or MD5.

- Security, `verify --tsa-cert` (SPEC §3.2): `-auth_level 1` (1.11.3) looks at the certificates of the chain, not at the
  digest the TSA signed the token with (SignerInfo digestAlgorithm, RFC 5652 §5.3). On 1.12.0 these tokens were
  `tsa_verified: true` under a SHA-256 chain (measured with OpenSSL 3.0.22 on 2026-12-17): a token of `openssl ts
  -reply` signed over SHA-1 or MD5; a token re-signed by `openssl cms -sign -keyid -cades -md sha1` (the
  subjectKeyIdentifier form; with `-md md5` it was refused for its ESS attribute); a SHA-1 or MD5 token whose
  digestAlgorithm is written as sha1WithRSAEncryption or md5WithRSAEncryption, which openssl reads as SHA-1 and MD5; and
  a reply with a byte after it. Now, before openssl is run, every SignerInfo is read as DER and its digestAlgorithm must
  be one of a closed list, the ten SHA-2 and SHA-3 identifiers 2.16.840.1.101.3.4.2.1 to .10; anything else is
  `tsa_verified: false` with the reason in `tsa_note` ("the token's signature is made over SHA-1 (SignerInfo
  digestAlgorithm)", "... over the algorithm <OID> ...", "the token's SignerInfo is not read"). A pack anchored by such
  a token and checked with `--tsa-cert` now has `time_anchor` `not_evaluated` (`tsa_invalid`), as for any token the TSA
  check refuses; without `--tsa-cert` nothing changes. The check is `weak_token_signature` (new, public): rule 5 of
  omega-nucleo-comune 0.7.0, run from `ap2_nucleo/`, an unmodified copy of that core (commit c4f8a55, made by its
  `nucleo_sync.py`; CI compares it with the tag, the wheel carries it with its LICENSE, NOTICE and manifest). A checkout
  used without installing needs `ap2_nucleo/` beside `ap2_evidence.py`, as it needs `pqcrypto/`. `key_id_token_problem`
  runs it too. It needs no openssl: with openssl absent such a token is `false` too, and a token inside the list stays
  `null` (SPEC §6.10). The JS verifier does not check the TSA (`tsa_verified: null`, declared). The format and every
  vector are unchanged. A reply that is not DER as a whole, which openssl accepts (bytes after it, a length not in its shortest
  form: three of the four re-wrapped copies of `test_ap2_anchors.py`), is now `tsa_verified: false` ("the token's
  SignerInfo is not read"); it was already counted as one anchor with the token it copies (SPEC §3.3).
- `test_ap2_tsa_token_digest.py` (12 tests, one of them generated: 300 lists of SignerInfos against the rule written out
  in the test, and every byte of a reply changed; three need no openssl and are never skipped: the token of the vector
  `anchor_valid.json` with its digest renamed, openssl taken away from the verifier, and every file of `ap2_nucleo/`
  against its manifest). On 1.12.0 11 of the 12 fail (five of them because `weak_token_signature` or the copy is not
  there); the twelfth is the positive control, SHA-256, SHA-384, SHA-512 and SHA3-256 in both forms of `sid`.
- Ed25519 producer signatures (SPEC §5, where the rule is now written): the check before OpenSSL's verify is now `ed25519_order` of the common core
  (`ap2_nucleo/`), in `pqcrypto/sigsuite.py`, and the same code in the JavaScript verifier (copied from
  cryptovalid-opencore `verifiers/js/cvverify.mjs`, relicensed by the copyright holder). Besides the 10 keys of the fixed
  list of 1.2.1 (each of them is a key of small order or a key that does not decode), a key of mixed order and an R of
  small order are now a FAIL. OpenSSL's cofactorless verify accepts both: with a key A + T (T of small order: 2, 4 or 8)
  the holder of A signs for it whenever the order of T divides the hash, and R = identity with S = k·a verifies; neither
  is a forgery without the secret, but one secret then signs under eight keys (A + T for each T of small order). The
  check costs one scalar multiplication for each distinct key (2000 keys in one pack: about ten times the time of 1.12.0 in
  either verifier, 3 to 7 s against 0.4 to 0.7 s; one machine under varying load, 2026-12-21); each verifier keeps the answers of at most 4096 keys (`verifyEvidence` of the JavaScript
  verifier is exported: a Node process that lives long is given any number of keys).
  `test_ap2_ed25519_order.py` (10 tests; eight in both verifiers when node is present, the ninth and tenth are that bound in each; each of
  the eight first checks that OpenSSL accepts the signature): with the two files of 1.12.0, 6 of the 10 fail (four with PASS
  where FAIL is expected, two because the bound is not there); the other four are the must-pass twin, the identity key
  with an ordinary R (S = r verifies on any message), the eight points of small order as the key and four keys that do
  not decode, which the fixed list and the rule `y` below p already refused and the key check alone refuses now. 28 mutants of the new lines (Python and JavaScript)
  and one that takes the bound away in JavaScript fail the tests; two more, in the JavaScript decoding (`y` not below p, `x` = 0 with the sign bit set), change no
  verdict: such a key is of small order, or no signature under it is known.
- Tests: `test_ap2_x5c_leaf_der.py` built the two certificates that `openssl verify` reads with the current clock from a
  fixed date (2026-11-21) plus 30 days; from 2026-12-21 the test failed on 1.12.0 too (measured on a clean copy of
  1.12.0 that day). They now start from the current clock. `pqcrypto/test_acvp_mldsa65.py` run from a checkout also puts
  the folder above on the path, where `ap2_nucleo/` is.

Transaction context (SPEC §15, new):

- SPEC §15 (new), reference verifier only: `verify` can be told the transaction — `--at`, `--expect-aud`,
  `--expect-nonce`, `--transaction-data` (library `context`). The receipt then carries `context`; an expectation not met
  is `policy.unmet` `context`, not valid, exit 1. `transaction_data` is the OpenID4VP 1.0 (Final, Appendix B.3.3) and
  IT-Wallet mechanism: the verified KB-JWT must carry the hashes of the strings the verifier sent, under an algorithm
  the request allowed (`sha-256` when it named none). A claim of a KB-JWT
  whose signature was not verified never meets an expectation.
- SPEC §15.3 (new): `payments --merchant-key NAME=FILE` verifies the merchant's ES256 signature on a `checkout_jwt`;
  `payments --one-transaction` checks each payment's `transaction_id` against the checkouts of the pack and reads each
  AP2 receipt against AP2's receipt schemas (member `receipts`).
- Without these options every answer is the one of commit 4daa063 (this release before §15); the format of the pack and every vector are unchanged. The
  JavaScript verifier has none of them.
- `verifiers/third_party_vectors.py` (SPEC §15.4): 104 third-party vectors with their authors' expected outcomes.
- `SOURCES.json`: draft-ietf-oauth-status-list at -22 (2026-12-15; its one normative change, beside updated references, is in the CWT form, not read here).
- `test_ap2_context.py` (22 tests; 21 fail on commit 4daa063, the control without a context passes).

## 1.12.0 — 2026-12-12

A minor version: it adds members and checks a pack may carry; a pack without them is read as by 1.11.2, and every
1.11.2 vector (the same files as 1.11.1) keeps its expected file. The refusal of a supplied key with a private member, new
in 1.11.2, holds for the keys this version adds too (below).

- SPEC §2.2 (new), §9.1, both verifiers, `build`: the AP2 mandate type of an artifact. `build --mandate-type NAME=VCT`
  (library `mandate_types={NAME: VCT}`; a hop of a chain by its name `N.i`) declares it, one of `mandate.checkout.1`,
  `mandate.checkout.open.1`, `mandate.payment.1`, `mandate.payment.open.1`; it is sealed as `mandate_type` in the
  artifact entry, and the `vct` of the Mandate Content must equal it exactly — AP2 at `e1ea56d`: "Implementations MUST
  match the exact vct string, including the version suffix". Reasons, each that artifact's error (a refusal at `build`):
  `vct_missing` (AP2 makes `vct` REQUIRED; the SDK's models default it, so the SDK accepts its absence — declared),
  `vct_mismatch`, `vct_form_unsupported`, and `mandate_type_chain` (a declared hop after a closed mandate, or after an
  open one of the other family: the SDK's typed chains are open-then-closed of one family). A type outside the four is
  refused. The verifier's artifact entry carries `mandate_type` when the check passed. Up to 1.11.0 the `vct` was not
  checked at all (README, "What this package does NOT yet do"). A 1.11.1 verifier refuses a pack with the member
  (unknown key, §9.1). `test_ap2_mandate_type.py` (12 tests, among them 160 generated packs checked against the rule
  written out in the test, in both verifiers; all 12 fail on 1.11.1, most because `build_evidence` has no
  `mandate_types`).
- SPEC §4.1 (new), both verifiers, `build`: an AP2 receipt's `reference` has two definitions today — the specification's
  text at `e1ea56d` ("calculated in the same manner as the `sd_hash` would be": the closed mandate's
  `issuer-JWT~disclosure*~`) and the SDK's (`get_closed_mandate_jwt`: the issuer-signed JWT alone), which AP2 PR #406
  (open on 2026-11-25, after issue #405) proposes to make the text's, with a MUST to report which form matched. This package chooses neither in silence: for every
  artifact that verified and carries a top-level string `reference`, the receipt member `receipt_references` lists, by
  name, the artifacts the value names under `issuer_jwt` and under `sd_hash` (base64url, compared byte for byte); `build`
  returns the same list. No verdict changes. `test_ap2_receipt_reference.py` (5 tests, a receipt the AP2 SDK issued among
  them; 4 fail on 1.11.1, the fifth is the control without `reference`).
- SPEC §14 (new), both verifiers, command `payments` (library `evaluate_payments`, JS `evaluatePayments`): every closed
  AP2 mandate of a valid pack judged against each open mandate of its family up its chain, under the evaluation rules of
  AP2 at `e1ea56d` for the ten constraint types — amount range, payees, instruments, PISPs, execution date, reference,
  budget, recurrence, merchants, line items (AP2's maximal flow) — the preset properties, and the `exp` and `iat` of the
  open mandate against the payment's `iat`. A constraint, or a member of the payment, under a digest with no disclosure is
  `not_evaluated`, never met; a negative amount never lowers a sum; an `iat` outside the years 1970–9999 is no order. The budget and the recurrence
  of an open payment mandate are counted over every payment of the pack made under it (one mandate = one signed
  header and payload, whatever the ES256 signature beside it: anyone can compute a second valid one), in the order of the closed hops' `iat`, each payment listed with its amount,
  `iat` and `issuer_jwt_hash`. Closed by construction: an unknown constraint type fails (AP2's rule), an unknown name is
  `not_evaluated`, a mandate whose `vct` is none of AP2's four is an entry `not_evaluated` / `vct_unknown` and the pack is not
  `met`, nothing outside the lists is `verified`. Up to 1.11.1 no payment was judged against its mandate (§11
  compares two mandates only). `test_ap2_payments.py` (33 tests, all fail on 1.11.1; every pack also evaluated by the JS
  verifier, receipt equal; the maximal flow against every assignment on 300 small graphs). `verifiers/payment_rivals.py`: 600 generated cases against
  @ar-agents/ap2 0.3.1 and ap2-protocol-js 0.1.0, run not copied; every disagreement explained in SPEC §14.6 by the AP2
  sentence it rests on (no crash of either). `_verify_restrictions` now reads the pack through the same single-read
  snapshot as `payments`.
- SPEC §2.3 (new), §9.1, both verifiers, `build --status-token / --status-fetch / --status-key`: a mandate whose claims
  name a Token Status List entry (`status.status_list`,
  draft-ietf-oauth-status-list-21, in the RFC Editor queue as of 2026-11-25)
  gets its Status List Token sealed in the pack (`status_snapshots`: the token, the key, supplied or fetched,
  and when), checked at build as at verify; both verifiers report, offline, `valid`, `invalid` (revoked), `suspended`,
  `application_specific` or `reserved` AT the token's `iat`, or `not_captured`; no network at verify. Every step of the
  draft's §8.3 that fails is that artifact's error, named; a ZLIB stream with bytes after it, or inflating past 16 MiB,
  is refused. Up to 1.11.1 a `status` claim was an ordinary claim. `test_ap2_status_list.py` (14 tests, all fail on 1.11.1;
  the draft's Appendix C vectors at 1, 2, 4 and 8 bits, 2^20 entries each, in both verifiers, `spec/vectors/status_list/`).
- SPEC §2.4 (new), both verifiers, `build`: the issuer signature in ML-DSA-65 as RFC 9964 (May 2026) writes it for JOSE —
  header `alg` `"ML-DSA-65"`, key `kty` `"AKP"` with `alg` and a 1952-byte `pub`, FIPS 204 pure ML-DSA with the empty
  context — beside ES256, under a supplied key or the header `jwk`. A key with `priv`, an `alg`/`kty` mismatch, a `pub`
  of another length, or another key source is that artifact's error, named; a verifier without ML-DSA gives no verdict
  on the artifact (`issuer_mldsa_backend_absent`), never a pass. Two AKP keys are compared on `kty`, `alg`, `pub` (up to
  1.11.1 every key comparison read `kty`, `crv`, `x`, `y`, which two AKP keys share as absent). Up to 1.11.1 such an
  artifact was `issuer_alg_not_es256`; that name stays for every other `alg`. `test_ap2_issuer_mldsa.py` (7 tests, all fail on 1.11.1: RFC
  9964 Appendix A.1's ML-DSA-65 example verifies in both verifiers, `spec/vectors/rfc9964/`; 120 generated signatures and
  keys, the same answer in both).
- SPEC §2, §2.3, §2.4: the rules of 1.11.2 for what is sealed hold for the inputs of this version too — a `--status-key`
  is sealed as `kty`, `crv`, `x`, `y`, `kid` (`status_key_members_not_sealed` names the rest) and refused with a private
  member; an ML-DSA-65 key as `kty`, `alg`, `pub`, `kid`; `--status-fetch` refuses a `status_list` uri with user
  information before the network; the usage errors of `--status-token`, `--status-key`, `--mandate-type` and
  `--status-fetch` do not repeat a key or a long name. `test_ap2_secrets.py`: 3 more tests.
- SPEC §7: 29 vectors (90 in all), `make_vectors_1120.py`, and the `report` keys `errors`, `mandate_types`, `statuses`,
  `receipt_references`, `payments`.
- The files `build` reads (`--key`, `--status-token`, `--status-key`, the artifacts) are read to 64 Mi characters, not to the
  end of a device; a pack is read with a buffer of its size (it reserved 64 MiB).
- SPEC §3.1, the reference: an integer or an exponent written with more digits than its range can hold is judged on its
  length. Up to 1.11.1 the reason depended on the Python (`not JSON` past 4300 digits, the range otherwise), without
  that limit (3.13 with it turned off) three million digits took 5 s, and under `accept_integral_floats` an exponent with 5000 leading
  zeros was refused by the reference and read by the JS verifier. `test_ap2_numbers.py` (one test).
- `verifiers/states_controls.py`: the control of `holder_binding` knows the chain hop of 1.9.0 (no vector had one).
- 71 tests in five new files (70 fail on 1.11.1 and on 1.11.2, on Python 3.9, 3.13 and 3.14; the other is a control) and one each in `test_ap2_conformance.py` and
  `test_ap2_numbers.py`; `verifiers/differential_oracle.py`: 919 comparisons, 0
  disagreements (13 declared). Generated packs outside the suite: 10 400 through `verify` and 3 000 through
  `payments`, the same answer of the two verifiers on each.
- `verifiers/sdk_crosscheck.py`: a refusal for the declared `mandate_type` (§2.2) or for a status snapshot (§2.3) is of a
  layer the AP2 SDK does not have; the bench now compares the token underneath. Measured on 2026-12-11 (AP2 SDK
  `e1ea56db72a6`, `sd-jwt` 0.10.4), vectors and hostile corpus: 855 artifacts, 0 undeclared disagreements.
- An openssl that checked nothing gives no verdict (SPEC §6.10): a library it cannot load (exit 127), a configuration it
  cannot read, the usage text of LibreSSL, and an exit 0 without the words of acceptance, as LibreSSL 4.4.1 gives for every
  command when `OPENSSL_CONF` names a configuration of OpenSSL 3, are now a check not run (`null`, exit 74). Up to 1.11.3 they
  were a refusal of the chain or of the token; none was an acceptance.
- Two certificates of one CA in the file of `--trust-anchor` or `--tsa-cert` (one leads to no root of the file, is signed
  with SHA-1, or has a limit, as pathlen, that the other has not): a valid chain was still refused in some orders of the
  file. The chain is now looked for along each path of certificates up to a root, the shortest first, 256 paths at most. Two certificates of one name inside the token, or in `x5c`, can still decide.
- It updates itself (it proposes, it does not apply): Dependabot every week for the Actions and pip; the CI also runs
  every Monday; `SOURCES.json` lists the sources this work has pinned (the IETF drafts it reads, the AP2 SDK commit of
  the cross-check, gitleaks) and `.github/workflows/sources-drift.yml` checks them every Monday with `fonti.py` of
  omega-nucleo-comune. On 2026-12-12 three drafts had moved since the revisions read until then (SD-JWT VC 27 -> 28,
  draft-krausz 03 -> 04, draft-xg-payment-dispute-profile 02 -> 03). Read the same day: the parts of SD-JWT VC and
  draft-krausz this format cites are unchanged; the mapping of SPEC §10 now follows xg -03, whose settlement anchor
  now carries the receipt's `mandate_hash` and may carry an `anchor_signature` of the settling party, outside this format. The pins name those revisions; no verdict changes.

## 1.11.3 — 2026-12-11 — security: a chain signed with MD5 or SHA-1; the order of the anchors of one name

The tag v1.11.3 was not released on its own: 1.12.0 is the first release with these changes.

- Security, `verify --trust-anchor` and `--tsa-cert` (SPEC §3.2, §6 step 7): a certificate of the chain signed with MD5 was
  accepted, in the `x5c` chain (`chain_verified: true`, which clears `self_asserted_only`) and in both forms of the TSA
  check (`tsa_verified: true`), because `openssl verify` and `openssl ts -verify` accept it at the security level they use
  by default. RFC 6151 §2 (Informational, March 2011): MD5 "is no longer acceptable where collision resistance is required
  such as digital signatures". The three checks now run with `-auth_level 1`, which refuses SHA-1 signatures too, so an
  `x5c` chain or a TSA certificate signed with SHA-1 is now refused. The signature of a supplied root on itself is not
  read: an old root signed with either is still an anchor.
- `--trust-anchor` or `--tsa-cert` with two CAs of one name, and a certificate without authorityKeyIdentifier: a valid chain
  was refused depending on the order of the file, because openssl builds the chain on one certificate of the issuer's
  name only. A refused chain is now checked again on the certificates of the file that signed it, and every order gives
  the same verdict. A chain that ends at no supplied root is refused as before. A refusal costs one or more runs of
  openssl for each certificate of the file, when it holds more than one. A file with a `TRUSTED CERTIFICATE` block
  (openssl's trust settings, `openssl x509 -addreject`) is checked once, as openssl reads it: a certificate it rejects
  stays rejected, and the order of such a file can still decide. A file openssl cannot load (a damaged block in it) is
  refused as before (SPEC §6.10), and a certificate whose `-----BEGIN` line does not start its line is no anchor, as before.
- A certificate of the file that is not a self-signed root is a link like the others: an intermediate, or the leaf or
  TSA certificate itself, signed with MD5 or SHA-1 is refused also when the file holds it.
- An openssl that does not know an option of `ts -verify` (LibreSSL, OpenSSL 1.1.1) is a check not run (`null`, SPEC
  §6.10), as it was for `verify`. OpenSSL 1.1.1 accepts a SHA-1 signature at `-auth_level 1` (measured with 1.1.1w), so
  the command also carries `-propquery ""`, which only OpenSSL 3.0 or later knows and which changes nothing there: with
  1.1.1 no token is `tsa_verified: true`.
- OpenSSL as AlmaLinux and Fedora package it (Red Hat's crypto-policies) lets the system's policy allow SHA-1: after `update-crypto-policies --set LEGACY` on AlmaLinux
  9.9 (OpenSSL 3.5.9), and by default on Fedora 40 (3.2.4), a certificate signed with SHA-1 is still accepted; one signed
  with MD5 is refused there too (measured on 2026-12-11).
- `test_ap2_chain_digests.py` (3 tests; the first two fail on 1.11.2), with OpenSSL 3.0.22 and 4.1.0. The JS verifier does not
  validate chains (`null`, declared). The format and the 61 vectors are unchanged.
- A `cryptography` that has the `mldsa` module and not the algorithm (measured with the Linux wheel of 47.0.0, older than
  the 48 this package requires): the backend was taken as present and the check of an `ml-dsa-65` signature raised an
  exception. It is now a missing backend, as without the module; the messages that asked for `cryptography>=50.0.1` now
  say 48, as `pyproject.toml` does.
- CI: also Linux and Windows on ARM64, macOS 15 and macOS on Intel; `ruff` for unused imports and names and syntax errors.

## 1.11.2 — 2026-11-26 — security: `build` sealed secrets given with a key or a URL

- Security, `build --key` and `build_evidence(keys=…)` (SPEC §2): the key the caller gives was sealed in the pack as given,
  with every member of the JWK. The documents called it the verification key and did not say that it must be the public
  one; a key that is not the issuer's is refused because the signature is checked, but a builder who gave the issuer's own
  private JWK wrote `d` into the evidence file (measured on 1.8.0, 1.10.0 and 1.11.1 from PyPI; other versions not
  measured). Now `key.jwk` holds `kty`, `crv`, `x`, `y` and a string `kid`, nothing else: other members are ignored (RFC
  7517 §4) and named, never their values, in `key_members_not_sealed` of the result; `d`, `p`, `q`, `dp`, `dq`, `qi`,
  `oth`, `k` (RFC 7518 §6) and `priv` (RFC 9964 §3) are `issuer_key_private`: exit 1, no file, the reason naming the
  member. A token whose header `jwk` or `cnf.jwk` carries one of those is refused too: the pack's copy of the header and
  of the claims would write it in clear beside the token (measured for the header on the same three versions).
- Security, `build --tsa`, `build --jwks-url`, `stamp --tsa` (SPEC §2): the password of a URL given with user information
  ended in the pack. Measured on the same three versions (others not measured): `build --tsa https://user:password@host/`,
  with no port, wrote the password in `rfc3161_timestamp.note` (the error of the HTTP library repeats it: `nonnumeric
  port: 'password@host'`), and with an HTTP proxy that answered the URL was sealed whole in `tsa_url`; `stamp` and a
  second `--tsa` printed that error, or the URL, and did not write it. A `--jwks-url` with one was not fetched there
  (no file); `build_evidence` with the fetch replaced sealed it whole in `jwks_url`. Now it is a usage error (exit 2), before the network
  and before a file, that does not repeat the URL; so is a URL without a host, not ASCII or with a space, which an error
  note could have repeated. The path and the query are sealed as before: they must not carry a credential.
  The note of a TSA that could not be asked now holds the kinds of the errors, the HTTP status and the errno, never their
  text, which can carry the URL.
- The usage errors of `--key`, `--jwks-url`, `--tsa` and `--trusted-producer-key`, and argparse's "unrecognized arguments",
  do not repeat what was given (a key typed in place of its file's name was on stderr), but for a name of at most 32
  characters before the `=`, which a message still names.
- If you gave `--key` a private JWK, or a URL with a password, to a version up to 1.11.1, the packs built with it carry the
  secret: replace it. To look for it: `artifacts[].key.jwk` with any member but the five above; an `@` before the host
  of a `tsa_url` or of a `jwks_url`, and an `@` in the `note` of `rfc3161_timestamp`; and, for a token that carried a
  private key itself, one of the nine members above in `artifacts[].header.jwk` or in a `cnf.jwk` of
  `artifacts[].resolved_claims`.
- Verify, the format and the 61 vectors are unchanged. A supplied key with a member the verifiers' profile refuses (a
  float, an integer beyond 2^53, 511 levels) builds now: the member is not sealed. `test_ap2_secrets.py` (16 tests, 11 fail
  on 1.11.1): a canary in every input that takes a key or a URL, searched in every output raw, hex, base64, base64url and
  decimal, in both verifiers, `examples/` and the producer's identity; `test_ap2_key_choice.py` (3 tests: 2 fail on 1.11.1).

## 1.11.1 — 2026-11-25 — 1.11.0, with three corrections made before it was released

The first released version of 1.11: 1.11.0 was tagged (v1.11.0) and not released, neither on GitHub nor on PyPI; what it
changes is in the section below and is in this version too. No verdict differs between the two.

- SPEC §3.1 said that the usage error of an evidence path that names no file is "one line on stderr": the reference
  writes its usage and the reason (two lines at 80 columns, more where argparse wraps the usage), the JS verifier one
  (its usage). The SPEC now says a message on stderr and
  nothing on stdout, which is what both do; the entry of 1.10.0 below has the same words, and they were wrong there too.
  `test_ap2_cli_help.py` counts the lines.
- `.gitattributes` (`* -text`): a checkout has the committed bytes whatever `core.autocrlf` says. Git for Windows sets it
  to true, and such a checkout of 1.10.0 turned the line ends of its text files: the receipt's `tsa_cert_sha256`
  was another one, the verdict the same (measured on Linux with `anchor_valid` and its certificate with CRLF line ends). The CI now
  asks for that conversion on every system instead of turning it off. `test_ap2_checkout_bytes.py`: the bytes of a clone
  with `core.autocrlf=true`, and the control without the file.
- `.coverage`, a coverage measurement committed by mistake on 2026-09-22 (in the repository from v1.1.0 to v1.11.0), is
  removed. It is in no wheel and no sdist (measured on those of 1.10.0 on PyPI and on those of this version).

## 1.11.0 — 2026-11-25 (tagged, not released) — the downgrade of a hybrid producer block, the same bytes on every system, one nesting bound on every Python

A minor version: it adds refusals (README "Versioning"). A pack that was `valid` under a pinned producer set holding an
`ml-dsa-65` key, with no `ml-dsa-65` signature in its block, is not any more; nothing else that was `valid` changes but under a pinned set outside its grammar (now the caller's
error) and, in the JS library, under a pin passed as one string, which no longer matches as a substring (both below); and
every 1.10.0 vector keeps its expected file and is reproduced as before (all 59 by the reference, and by the JS
verifier the 52 that do not need openssl). Of the 49 tests added, 36
fail on v1.10.0 (as a failure or as an error) on Python 3.9, 3.13 and 3.14 on Linux, and the other 13 pass on both; on
1.11.0 all 49 pass there.

- Security: the openssl the reference runs is never one in the current folder. Up to 1.10.0 it ran what
  `shutil.which("openssl")` answered (`verify --tsa-cert`, `--trust-anchor`, `build --tsa`, `stamp`), and
  `key_id_token_problem` ran a bare `openssl` by default. On Windows shutil.which, and the system's own lookup of a bare
  name, look in the current folder before PATH (CPython 3.9 and 3.11 always, 3.13 unless
  NoDefaultCurrentDirectoryInExePath is set), and on every system an empty or relative PATH entry is the current folder:
  an `openssl.exe` placed beside the evidence was run. Now `_which_absolute` keeps only an absolute answer and searches
  only the absolute folders of PATH, on Windows those that name a drive (`C:\`) or a server and a share, by one rule
  on every Python and not by ntpath (`\tools`, a folder of the current drive, is absolute to it up to 3.12 and not
  from 3.13; `\\server` alone has a drive for it from 3.11 and none on 3.9; any character before a colon is a drive) (from cryptovalid-opencore
  `verifier.which`, f7883c9, by the same author). `test_ap2_which.py`: a planted openssl that leaves a marker is not run
  by any of the three places that run openssl (reached through an empty PATH entry on POSIX, through shutil.which's own rule on Windows); with
  shutil.which put back, each runs it (the positive control).
- SPEC §5, §6 step 6, §6.9, §10, both verifiers: a pinned producer set that holds an `ml-dsa-65` key requires a valid
  `ml-dsa-65` signature under a pinned key. Removing the `ml-dsa-65` entry of a hybrid block and setting `scheme` to
  `classical-only` leaves a block that verifies; up to 1.10.0 that pack was `valid: true` with both producer keys
  pinned, also with `--trust-set-complete` and `--require-producer`, and only `--require-pq` refused it (measured on
  2026-11-24 on the PyPI wheel 1.10.0, SHA-256 `36a176df…accc`, and on the tag v1.10.0 in both verifiers; raised in
  google-agentic-commerce/AP2#338). Now it is not `valid`, `policy_ok` is false and `policy.unmet` names
  `trusted_producer_keys`, whatever ML-DSA-65 backend the verifier has. A set without an `ml-dsa-65` key accepts a
  `classical-only` block whose key it pins, as before. SPEC §5 says that a pinned set is one producer's: a set that
  joins a hybrid producer's keys with a `classical-only` producer's refuses the second's packs (no silent acceptance);
  a relying party keeps one set per producer. The canonical scope statement (§8) is unchanged.
  `test_ap2_pin_pq.py` (12 tests, the content changed and re-signed with the classical key alone among them); two vectors,
  `producer_pq_stripped_pinned` and `producer_pq_stripped_classical_pin` (`make_vectors_1110.py`, derived from
  `valid_signed` with no new key).
- JS verifier: a pin passed to `verifyEvidence` as one string (`trusted: {ed25519: "<key>"}`) was compared with
  `String.includes`, so `"x<key>y"` pinned `<key>`; it is now that one key, as in the reference. The command line always
  passed lists and was not affected.
- SPEC §5, both verifiers: the pinned set has a grammar, `{sig_alg: key or list of keys}` with `sig_alg` one of `ed25519`,
  `ecdsa-p256`, `ml-dsa-65`. A key pinned under another name (`--trusted-producer-key ML-DSA-65=…`) was not an `ml-dsa-65`
  key of the set, so the stripped pack above stayed `valid` beside the `ed25519` pin (exit 0, both command lines); in the
  JS library a `Set`, a number or an object under `ml-dsa-65` did the same, and `null` there was a TypeError from inside
  the verifier; in the reference `None` there switched the rule off. Now each is the caller's error: a usage error (exit 2)
  on both command lines, `ValueError` in the reference, `TypeError` in the JS library. A changed behaviour: a pin under a
  name the format does not define (`--trusted-producer-key ml-dsa-87=…`, `{"ml-dsa-87": …}`) was ignored up to 1.10.0
  and is now that error too. A key is a string that is not empty: `""` under `ml-dsa-65`, in either library, left the rule
  off (the stripped pack `valid` beside the `ed25519` pin, measured on 2026-11-25 before the release), while `[""]` did
  not; an empty key anywhere in the set is now that error (the command lines never passed one).
- Files are written with `\n` on every system. `build`, `sign_evidence`, `stamp`, the private copy of `restriction` and
  `ProducerIdentity.save` opened their file in text mode without `newline=`, so on Windows every line end was `\r\n`
  (reported by cryptovalid-opencore's Windows port on 2026-11-24): the bytes of the pack, and the SHA-256 of the whole
  file that SPEC §10 tells a relying party to record, differed from the same pack written elsewhere. `digest_ok` itself
  does not depend on line ends (the digest is over the canonical form, §3): a pack with every `\n` turned into
  `\r\n` verifies with `digest_ok: true` under 1.10.0 (measured on Linux). The receipt and the messages on
  stdout/stderr keep `\n` too (the code turned it into `os.linesep`), as the JS verifier writes them.
  `test_ap2_bytes_every_os.py` reads the code for text writes without `newline=` (six on v1.10.0) and the bytes written.
- SPEC §3.1: a `--key` file of `build` and a fetched JWKS body are bounded like the pack, by the nesting counted on the
  text before the parser (512). Up to 1.10.0 they were bounded by json's RecursionError, whose depth differs by Python:
  measured on 2026-11-24, `json.loads` of 5000 nested arrays raises it on 3.9 and 3.11 and returns on 3.12–3.14, and of
  20000 returns on 3.14 only; a `--key` JWK with a member 5000 deep was exit 2 on 3.9 and exit 1 on 3.13, 20000 deep
  exit 2 on 3.13 and exit 1 on 3.14 (v1.10.0). Now a key file deeper than 512 is the refusal `build` gives a pack that
  deep (exit 1, `json_too_deep: nesting exceeds 512`, no file) on every Python, and a JWKS body deeper than 512 is
  `JWKS body is not JSON: json_too_deep: nesting exceeds 512`. `test_ap2_depth.py` updated (two keys of its table).
- CI: every push to any branch; Linux on Python 3.9, 3.10, 3.11, 3.12, 3.13 and 3.14, macOS on 3.13 and Windows on 3.9 and 3.13, each
  with node 24 and OpenSSL 3, and Linux 3.9 and 3.14 with node and openssl removed from the runner; every action pinned
  by commit SHA. In the cells without openssl and node, `test_ap2_conformance.py`,
  `test_ap2_evidence.py`, `test_ap2_restriction.py` and `verifiers/type_fuzz.py` skip, with the reason, what needs them:
  without them they failed.
- Receipts and messages are written as UTF-8 whatever the encoding of the stream, unless `PYTHONIOENCODING` is set (then the
  encoding it names, as before). Windows gives a pipe the ANSI code page, so a message with `§` was written as 0xA7 there
  and not as the JS verifier writes it. This holds on every system: under a stream that is not UTF-8 (a Latin-1 locale,
  a UTF-16 stream set by a caller in process) `§` was 0xA7, or UTF-16 with its byte order mark, and is now 0xC2 0xA7
  (measured on Linux); set `PYTHONIOENCODING` to keep the stream's encoding.
- `stamp` on Windows: the lock of the read-modify-write is a named mutex of the session, keyed by the directory's real
  path; `os.open` of a directory is PermissionError there, so up to 1.10.0 every `stamp` on Windows was "cannot open the
  pack's directory" (CI run of 2026-11-24). On POSIX the lock is flock on the directory, as before.
- Windows, the rest of what the package does differently there (none of it measured on Windows before 1.11.0): a pack
  replaced by `sign`, `build` over an existing file or `stamp` keeps its access list (the equivalent of the mode kept on
  POSIX; a new file gets the folder's inherited list); the producer identity written by `ProducerIdentity.save` gets an
  access list of one entry, the user, before the key is written (the equivalent of mode 0600, which sets only the
  read-only attribute there); `os.fchmod`, which Python has on Windows only from 3.13, is `os.chmod` of the same new file
  before that; and an openssl that crashed (an NTSTATUS code such as 0xC0000005 as its exit code, Windows having no
  signals) is a check not run here, as a signal is on POSIX (SPEC §6.10), not openssl's answer.
- A full non-blocking pipe on Windows. Python before 3.12 reports it as ENOSPC and not as BlockingIOError: it is waited for
  like one, only when the descriptor is a pipe (a full disk stays exit 74), and the receipt is written there in pieces of
  4096 bytes: a BufferedWriter given more than its buffer had handed part of it to the pipe before raising, and that part
  came again at every retry (a receipt of about 98 KB arrived as 47 MB, CI run 45561704870, Windows, Python 3.9, before the
  release). The JS verifier's `writeSync` takes 0 bytes there with no error and was exit 74 with the usage line lost; on
  Windows 0 on anything but a regular file is now waited for (CI run 45575984198, Windows, Python 3.9 and 3.13, node
  24.22.3: the tests of both pass; the one failure of that run, on 3.13, is the `\tools` case of the first point).
- `stamp` into a directory that does not let this user create a file is exit 74 at once on every system. Up to 1.10.0 it
  used tempfile.mkstemp, which on Windows tries another name after a PermissionError: up to Python 3.12 whenever os.access
  calls the directory writable, and os.access there reads only the read-only attribute, not the access list, so into a
  directory whose list denies writing `stamp` tried name after name and did not end (CI, Windows, Python 3.9: the test
  was cut by its 15-minute bound); on Python 3.13 and 3.14 mkstemp stops after 20 names (measured on 3.13.15 and 3.14.8), and the same
  code ended with 74 on Windows 3.13 in that run. The temporary file beside the pack (`stamp`, `sign`, `build`) and the private directories of
  openssl and of `restriction` are now created by the package, retrying only a name already taken, at most 64 times
  (on Windows a name is taken when anything is there, a link or a folder too, and it is not opened: creating a file at
  a link to a name that does not exist creates that name there, measured on Windows before the release).
  When the mode or, on Windows, the access list of that temporary file cannot be set, `stamp` now closes it before
  removing it (its descriptor stayed open, measured on Linux; Windows cannot remove a file that is open — that case is
  not measured on Windows).
- The tools that print (`verifiers/*.py`, the conformance runner, the vector generators, `examples/make_samples.py`)
  write UTF-8 unless PYTHONIOENCODING names another encoding: on Windows the differential oracle printed `§` in the ANSI
  code page and the test that reads its output got nothing.
- `release.yml` (new): on a tag, the wheel and the sdist built from `git archive` of the tag, their
  SHA256SUMS checked on a line of its own, build provenance attested, a draft release; `pypi.yml` also checks that
  attestation before it uploads. `verifiers/lax_python_ablation.sh` takes the interpreter from `PYTHON` and reads and
  writes its copy as UTF-8.

## 1.10.0 — 2026-11-22 — fixes after an internal review of 1.8.0, measured again on 1.9.0 on 2026-11-20

A minor version, not a patch: it adds refusals (README "Versioning": "new refusals may change in a minor release"), a
reason of `ap2-evidence-pack/states-1` (`key_purpose_not_signing`) and a receipt member (`x5c_leaf.key_purpose`), and a
pack that was `valid` under a pinned producer set without a producer block is not any more. Drafted as 1.9.1; no 1.9.1
was released.

Each item below was reproduced on the tag v1.9.0 (de28c3a) and on v1.8.0 (d5601e4) with a script made for it. Of the
58 tests added, the 45 that state the new behaviour fail on v1.9.0, as a failure or as an error (a constant or a
function they read does not exist there; the thirteen of `test_ap2_x5c_leaf_der.py`, its controls included, read
functions that 1.9.0 does not have); the other 13 are seven controls (one is the chain of AP2's sample certificate,
which this version does not change), the unchanged direction (`build` refusing, a refusal of openssl staying `false`,
node:crypto refusing a JWK coordinate not below p, a directory or a FIFO without read permission staying a refusal,
a certificate file written with blanks staying readable) and the skip condition of `test_ap2_wheel_contents.py`, which pass
on both. Measured on Python 3.9, 3.11 and 3.13, one result per test method.

- SPEC §6 step 2, both verifiers: the issuer signature is verified only under the `alg` the signed header names, ES256.
  Up to 1.9.0 `verify` checked ES256 whatever the header said (`build` refused it): a pack whose issuer header, signed
  by the issuer, says `none`, `HS256`, `ES384` or `RS256` over an ES256 signature was `valid: true` in the Python and
  the JavaScript verifier. Now that artifact's error `issuer_alg_not_es256` (RFC 7515 §5.2 step 8), the same message
  in both receipts (the reference writes `Ap2EvidenceError: ` before it).
  `test_ap2_issuer_alg.py`: 68 generated `alg` values in Python, 30 in JavaScript, `build` refusing four of them,
  and seven values with the key taken from the header's own `jwk` instead of a supplied key.
- SPEC §3.2, §6.10: on the key-identifier path of an RFC 3161 token (a SignerInfo naming its signer by
  subjectKeyIdentifier) openssl ran outside `_run_openssl`: an openssl killed by a signal in `cms -verify` or in
  `verify`, or one giving no answer within 30 s, made `tsa_verified` `false`. It is now `null`, a check not run here,
  with the reason in `tsa_note`, as on the `openssl ts -verify` path. A refusal of openssl stays `false`. The two
  temporary files this step writes for openssl (the token, the certificates of the token) go through `_tmp_write`: one
  that cannot be written is a check not run, `null` (SPEC §6.10), where up to 1.9.0 it was `false` (measured with open()
  raising ENOSPC on each).
- `stamp --tsa` and `build --tsa` read the TSA reply whole: an 8 MiB reply was read to the last byte. At most
  1 MiB + 1 byte is now read (`MAX_TSA_REPLY_BYTES`, the bound the JWKS fetch already had) and a larger reply is not
  anchored, with a note. `test_ap2_openssl_not_run_tsa.py`: 10 tests.
- SPEC §6 step 7, §6.9, both verifiers: an x5c chain that validates to the relying party's anchor clears
  `self_asserted_only` only when its leaf is issued for signing — keyUsage, when present, with digitalSignature or
  nonRepudiation/contentCommitment (RFC 5280 §4.2.1.3); extendedKeyUsage, when present, listing id-kp-documentSigning
  (RFC 9336) or the mDL Document Signer purpose `1.0.18013.5.1.2` (RFC 5280 §4.2.1.12; the closed list is this format's
  choice, SPEC §6 step 7 gives the reasons). anyExtendedKeyUsage alone is not a purpose (the CA/Browser Forum Baseline
  Requirements for TLS, S/MIME and code signing forbid it in the certificates they profile; pyca/cryptography 50.0.2 and
  openssl refuse it in a leaf, measured 2026-11-21); beside an accepted purpose the leaf is accepted for that purpose.
  The mDL purpose is the one of AP2's sample SD-JWT signer certificate (`code/samples/certs/ds_cert_sdjwt.pem`, copied in
  `spec/vectors/ap2_certs/` with its source): on the branch before this choice (95a8c30) that certificate was
  `extended_key_usage_not_signing`, now it is a signing purpose in both verifiers. Up to 1.9.0 neither extension was read: a leaf with keyUsage keyCertSign only and extendedKeyUsage serverAuth
  only, under the anchor, gave `chain_verified: true`, `self_asserted_only: false`, `issuer_identity` `verified /
  ca_certified`. Now `chain_verified` stays `true`, the flag stays set and `issuer_identity` is `contradicted /
  key_purpose_not_signing` (a new reason of `ap2-evidence-pack/states-1`; `valid` does not change, as for
  `chain_broken`). Each `x5c_leaf` carries `key_purpose` (`{"signing", "reason", "matched"}`, `matched` the purpose that matched) in both verifiers, with or without an
  anchor; the differential oracle compares it. The walk reads DER (minimal definite lengths, X.690 §10.1; every
  element inside its parent; nothing after the certificate): a long length form where the short one fits is malformed
  or unreadable, in both verifiers. Verdicts: no vector changes (of the six x5c leaves the vectors of 1.9.0 hold in `spec/vectors/ap2`, three
  distinct certificates, four carry a critical keyUsage with digitalSignature and no extendedKeyUsage, two carry neither
  extension: `signing: true` for all six). `test_ap2_x5c_purpose.py`: 16 tests, three of them for the next entry and
  three for AP2's sample certificate (its purpose in both verifiers, its chain to the sample issuer at a time inside
  its validity, refused at today's clock); the other 10 — 400 generated leaves checked against
  the rule written from the generator's parameters, 43 extension values written by hand (malformed, duplicated, DER
  edges), eleven TBS walks written by hand (one and two `[3]` fields, two that are not the Extensions syntax, one with
  long-form lengths, six that are not DER) and 3000 byte mutations of
  a leaf, the same answer in both verifiers, and the whole path under openssl with ten leaves.
- SPEC §2 (d), both verifiers: the x5c leaf is DER, by one set of rules written in the SPEC, and what a receipt says
  of it is read by that walk, not by a library. Up to 1.9.0 each left the question to its library, and they
  disagree: measured 2026-11-21 on 1.9.0,
  a leaf whose serial has the length `81 nn` where the short form fits, signed again, was a certificate for the JS
  verifier (node:crypto reads BER; `valid: true`) and not for the reference (cryptography refuses it; that artifact's
  error). With minimal lengths alone, 52 of 5205 one-bit and one-byte changes of one leaf were still a certificate for
  one verifier only (one fixed leaf, seed 11, 12 000 cases): 49 for the JS verifier only — the contents of a BOOLEAN or
  of the version INTEGER, a UTF8String retagged, a constructed OCTET STRING, a SET retagged primitive — and 3 for the
  reference only, a UTF8String retagged OCTET STRING or GeneralizedTime. Now both walk the whole leaf
  (`x5c_leaf_der_problem`, `x5cLeafDerProblem`) under ITU-T X.690 (02/2021, in force) and the shape of RFC 5280 §4.1 —
  one-octet tags from a closed list, minimal definite lengths, at most sixteen constructed elements around an element,
  BOOLEAN `00`/`FF`, minimal INTEGERs, valid OIDs, BIT
  STRING unused bits, strings in their alphabets, UTCTime and GeneralizedTime as RFC 5280 §4.1.2.5 writes them, SET OF
  in order, the fields of tbsCertificate in order, version v3, a positive serial, `critical` never FALSE, name values of a
  closed list of string types, no unused bit in the public key and the signature — and a leaf that breaks one is that
  artifact's error, `x5c leaf is not DER: <rule>`, the same rule named in both. Measured after, the same day: 0 such
  differences on those 12 000 cases and on 128 000 more (a generator kept outside this repository, four seeds of 20 000 over three leaves —
  byte, bit, inserted and removed octets, long forms, and changes rebuilt on the tree: tags, BOOLEAN, INTEGER, strings,
  times, version, `critical`, SET order, constructed and primitive forms, OIDs — and the reviewer's generator, four seeds
  of 12 000); positive control, the same generator with the walk switched off: 956 differences on 3000 cases. Those
  generators change octets and break rules; the reviewer's structural one, which changes the tree of five leaves and
  writes it back with minimal lengths, found on d76b66c (the branch before this entry was closed; 12 000 changes, seeds 1
  to 3) 989 leaves that passed the walk and were a certificate for one verifier only and 569 accepted by both with a
  different `x5c_leaf`: what each library still decided and wrote after the walk (AlgorithmIdentifier parameters, an
  empty or repeated RDN value, a TeletexString above `7F`, a BMPString surrogate pair, a GeneralizedTime of year 0000,
  how a multi-valued RDN, an unknown attribute type, a control character, an empty name or an early date was written),
  all of it in 1.9.0 too. Closed here: no library reads the leaf to decide whether it is a certificate or what a receipt
  says of it (with a trust anchor the reference still gives the chain to `openssl verify`, for `chain_verified` and the reason
  `chain_broken` only).
  Both verifiers read subject, issuer, serial
  and validity from the walk with the rendering SPEC §2 (d) writes (RFC 4514 §2; short names of RFC 4514 §3 and of a
  list of string attribute types of the IANA LDAP Descriptors registry, written in SPEC §2 (d) — the registry holds
  others, `mail` and `dmdName` among them —, every other type dotted with `#` and the hexadecimal of the value), and
  ask their library only whether the public key, read from the walk, is a point of P-256. New rules, each a
  refusal named in both: `name` (an empty RDN, an attribute type twice in an RDN), `algorithm` (the two signature
  AlgorithmIdentifiers equal and one of ecdsa-with-SHA256/384/512 without parameters, sha256/384/512WithRSAEncryption
  with NULL or none, Ed25519), `key` (EC P-256, uncompressed point, each coordinate below p: SEC 1 §2.3.6), `string`
  also for a TeletexString above `7F`, a
  BMPString surrogate and a UniversalString code point above `10FFFF` or a surrogate, `time` also for a GeneralizedTime
  before 2050 (RFC 5280 §4.1.2.5). Measured after, 2026-11-21, with the same structural generator (seeds 1 to 4, 16 020
  leaves): 0 certificates for one verifier only, 0 accepted with a different `x5c_leaf` (on d76b66c, seeds 1 to 3: 989 and
  569). That generator never writes a coordinate of the key at or above p: a review of 3f829de (2026-11-22) found that
  a leaf whose x is written x + p, signed by its CA, was a certificate for the reference (cryptography's
  `EllipticCurvePublicNumbers` reduces x modulo p) and `key` for the JS verifier (node:crypto 22.23.2 and 24.19.0
  refuse it); 1.9.0 and d76b66c refused it in both (measured again the same day). The `key` rule now asks each
  coordinate below p, in both walks.
  node:crypto is no longer asked to read the certificate, so it no longer aborts on a key that is the point at
  infinity: that leaf is `key` in both (the abort, reproduced the same day on node 22.23.2 and 22.23.5, the latest 22,
  with SIGABRT; node 24.22.3 throws instead). Stricter than cryptography 50 by choice (each counted on those runs): a
  serial that is negative or zero, a PrintableString or IA5String outside its alphabet, a time or a name value of a type
  outside the lists, the algorithms and the key form above. Real certificates, the same day (174 distinct: 148 of the
  system store, 25 of the TLS chains of ten public sites, AP2's sample signer certificate), read as a leaf: 14 pass (4
  of the store, 9 TLS, AP2's sample); 129 are `key` (RSA and P-384 keys: an ES256 leaf is P-256), 22 `algorithm` (root
  CAs signed with SHA-1), 8 `serial` (root CAs with serial 0) and 1 `time` (a root CA whose validity is a
  GeneralizedTime before 2050); the reference and the JS verifier give the same rule and the same names on each.
  `organizationIdentifier` (2.5.4.97: ITU-T X.520 (10/2019) §6.4.4; ETSI EN 319 412-1 V1.7.1 §5.1.4, the legal person
  identifier of qualified seals, `VAT…`, `NTR…`, `PSD…`) is not in the IANA registry (read again on 2026-11-22), so it
  is written dotted, as RFC 4514 §2.3 asks for a type whose short name is not registered: `2.5.4.97=#0c…`, though
  OpenSSL prints `organizationIdentifier=`. `x5c_leaf` changes on real names, measured on those 174 (2026-11-22): 6
  differ from what cryptography wrote — 3 where it wrote `2.5.4.97=VATES-…` or `2.5.4.97=VATHU-…` and the walk writes
  `#` and hexadecimal, 3 where types it wrote dotted are now named (`2.5.4.5=` `serialNumber=`,
  `1.2.840.113549.1.9.1=` `emailAddress=`, and on an EV certificate `2.5.4.15=` `businessCategory=`, whose two
  jurisdiction types, outside the table, are now `#` and hexadecimal) — and 4 from what node:crypto wrote (OpenSSL's
  `organizationIdentifier=` on those 3, `jurisdictionST=` and `jurisdictionC=` on the EV certificate, now dotted).
  keyUsage also follows X.690 §11.2.2 (trailing 0 bits removed): `03 02 00 80` is now
  `key_usage_malformed`
  (2 of 170 real certificates with keyUsage break it, two root CAs of one issuer). No vector changes.
  `test_ap2_x5c_leaf_der.py`: 13 tests (one case per rule in both verifiers, 1500 generated changes compared on the
  whole identity of the leaf, the rendering of names, serials and times in both verifiers, a pack whose leaf
  has `critical` `01`: `valid: true` for the JS verifier on 1.9.0, an artifact error in both now; a leaf that both
  libraries refuse, its rule named in both receipts; a leaf whose key is the point at infinity, a receipt from the JS
  verifier; an anchor with serial 0 that still anchors a chain while a leaf with serial 0 is refused: the serial rule is
  the leaf's only; a synthetic PSD2 qualified seal subject, its organizationIdentifier dotted); all 13 fail on 1.9.0,
  Python 3.9, 3.11 and 3.13.
- SPEC §3.1, the reference: a JWK coordinate is below the prime p of P-256 (RFC 7518 §6.2.1.2 and §6.2.1.3 write it by
  SEC 1 §2.3.5, a field element in [0, p − 1]). Up to 1.9.0 the reference gave the JWK to cryptography's
  EllipticCurvePublicNumbers, which reduced an x written x + p to a point, while node:crypto refused the same JWK
  (measured 2026-11-22 on 1.9.0, function by function, node 22.23.2 and 24.19.0): the same class as the x5c leaf's key
  above. Written so, x + p fits 32 octets only when x is below 2^256 − p, about one point of P-256 in 2^32; a signature
  under such a key, which this measure did not produce, would verify in the reference only. Now `JWK x/y is not a
  point of P-256`, as for a point off the curve, in the one function that reads a JWK as a key (`_pubkey_from_jwk`: a
  `--key` file, a header `jwk`, a JWKS key, `cnf.jwk`). `test_ap2_key_choice.py`: 2 tests.
- SPEC §6 step 6, §5, §6.9, both verifiers: a pinned producer set (`--trusted-producer-key`, `trusted_producer_keys`)
  implies `require_producer`. Up to 1.9.0 the set was applied only to a block that was present: the producer block
  removed from a pack whose key was pinned gave `valid: true`, `policy.unmet: []`. Now `policy_ok` and `valid` are
  false and `policy.unmet` names `trusted_producer_keys`. Verdicts change on one vector: `stripped_signature`
  (already `valid: false` under `require_producer`) gains `trusted_producer_keys` in `states.policy.unmet`; the
  other 56 vectors reproduce their expected files unchanged. `test_ap2_producer_pin_implies.py`: 3 tests, the 12
  combinations of block (pinned, not pinned, absent) × set × `require_producer` in both verifiers.
- SPEC §7: one conformance vector, `issuer_alg_not_es256` (`spec/vectors/ap2/make_vectors_191.py`): an ES256
  signature of the issuer under a signed header that says `"alg": "none"`, an artifact error (`sealed_content`
  `contradicted` `artifact_invalid`). On v1.9.0 both verifiers report it `valid: true`.
- SPEC §7: one conformance vector, `issuer_x5c_key_purpose_not_signing` (`make_vectors_191.py purpose`, with
  `issuer_purpose_ca.crt`): an x5c leaf whose keyUsage is keyCertSign only and whose extendedKeyUsage is serverAuth
  only, under `trust_anchor` the CA that issued it — `valid`, `issuer_identity` `contradicted /
  key_purpose_not_signing`, `self_asserted_only` true; it needs openssl (the JS verifier reports it SKIP). On eade795,
  before the rule: `verified / ca_certified`, `self_asserted_only` false, measured 2026-11-21. Fifty-nine vectors.
- CI and `test_ap2_wheel_contents.py`: the file asks git whether it tracks the tree (`ls-files --error-unmatch
  pyproject.toml`) before it builds, and ci.yml runs it on the checkout after installing `build` and `setuptools`, failing if it skips. Up to 1.9.0
  its positive control (a wheel built without the package-data table lacks the ACVP vectors) ran in no job: where the
  suites run there is no `build` module, so the file skipped; and on a `git archive` with `build` present both tests
  errored (`git ls-files` exit 128) instead of skipping, measured 2026-11-21. Now: on the work tree with `build` and
  setuptools 84.2.1, OK (no test skipped; also on Python 3.9 with setuptools 79.0.1 and on 3.13); on a `git archive`
  with `build`, skipped; without `build`, skipped; on an archive unpacked, untracked, inside the work tree of another
  repository, skipped (with `rev-parse --is-inside-work-tree`, the first form of this check, both tests errored there:
  a third test of the file measures it).
- SPEC §1 and §9.1, both verifiers: `tsr_b64` under `rfc3161_timestamp.anchored: false` is a refusal (`malformed`,
  "tsr_b64 is not allowed under anchored false"). Up to 1.9.0 §1 wrote the unanchored block as `{"anchored": false,
  "note"?}`, closed, while §9.1 listed `tsr_b64` for both values and the verifiers followed §9.1: such a pack was
  admitted with `time_anchor` `not_evaluated / not_present` and the token was never read. §1 now also lists `tsa_url`
  under `anchored: false`, which the builder writes when a TSA reply is refused.
- SPEC §3.1, command line of both verifiers (`verify`, and `restriction` in the reference): an evidence path that names
  no file, or a regular file this process may not read, is a usage error (exit 2, one line on stderr, nothing on stdout), as
  `--tsa-cert` has been since 1.6.0. Up to 1.9.0 it was a receipt with `admission: refused`, `refusal_class:
  malformed` and exit 1, a statement about a pack nobody read. A FIFO, a device or a directory stays the refusal of
  §3.1 (`not a regular file`), whatever its permissions; `verify_evidence()` still returns a refusal receipt for every
  path string, one with a NUL byte included (up to 1.9.0 that one was a `ValueError` traceback).
- SPEC §6.10, both verifiers: a `--tsa-cert` or `--trust-anchor` file that is readable but holds no PEM block labelled
  CERTIFICATE, X509 CERTIFICATE or TRUSTED CERTIFICATE whose base64 characters decode to a DER SEQUENCE is a usage error
  (exit 2), in `verify` and in `restriction`. Bytes outside the base64 alphabet are ignored: the blanks
  and control bytes openssl drops from a PEM line do not make a usage error (a certificate pasted with trailing blanks
  verified in 1.9.0; `test_ap2_evidence.py` holds nine spellings that OpenSSL 3.0.22 reads). A file that passes the
  test and that openssl cannot read is `tsa_invalid` / `chain_unresolved`, as before. Up to 1.9.0 an empty or non-PEM
  file reached openssl and the receipt said
  `tsa_invalid` / `chain_unresolved`, a statement about the pack when no certificate was given (measured 2026-11-22 on
  the 1.9.0 wheel). The library: `verify_evidence(tsa_cert=…, trust_anchor=…)` and `verify_restrictions(tsa_cert=…)`
  raise `ValueError` for the same files and for a path that is not a readable regular file (`/dev/zero` is not read);
  `verifyEvidence` of the JavaScript verifier throws `TypeError` for the same `tsaCert`.
- SPEC §6.9, both verifiers: a receipt member `tsa_cert_sha256`, present on an admitted pack only when a TSA certificate
  file was given — the SHA-256 of that file, of the bytes the §6.10 check read. Up to 1.9.0 a receipt with `tsa_invalid` did not say which certificate it
  was read against, and another TSA's certificate and an altered token give the same reason. `restriction` receipts do
  not carry it.

## 1.9.0 — 2026-11-20 — AP2 chains in their native form; receipts bound to the closed mandate; a binding policy; false greens closed

SPEC 1.9.0 (§1, §2.1, §3.1, §3.2, §4, §6 step 2, §6.9, §7, §9.1, §9.2, §10, §11, §13; each rule written before the code). Measured on
2026-11-18 on the PyPI wheel 1.7.3 (sha256 109227df…203b5c00), on the tag v1.8.0 (d5601e4) and on the PyPI wheel 1.8.0, on
662 SD-JWTs found in public repositories and on the goodmeta/ap2-conformance vectors. A minor version: the pack gains a
provenance class (`chain_cnf`), a key member (`chain_from`) and a binding member (`over`) that a 1.8.x verifier refuses;
a pack built by 1.8.x is read as before, with the bindings over the issuer JWT it does not record listed in the receipt
(SPEC §4). The work started as 1.8.1; the entries below that say 1.8.1 are part of this release.

### AP2 (measured on 2026-11-18 on 1.8.0: what the format exists for did not work)

- **AP2 delegation chains `<hop0>~~<hop1>...` are read as AP2 writes them (SPEC §2.1).** 1.8.0 refused every native chain
  with `malformed disclosure: invalid base64url segment` (the 143 distinct chains found in 14 public repositories, 156 occurrences; 0 of 23 goodmeta
  vectors, the 3 valid ones included). `build` now splits a chain given for `N` into the artifacts `N.0`, `N.1`, …; the
  root takes the key named for `N`, every later hop is verified with the previous hop's `cnf.jwk` (new provenance class
  `chain_cnf`, with `chain_from` naming that hop, reconciled offline by both verifiers) and must satisfy the AP2 SDK's hop
  rules (`kb_sd_jwt.verify` at e1ea56d): KB-SD-JWT `typ`, exactly one of `sd_hash` / `issuer_jwt_hash` equal to the hash of
  the previous hop, `cnf` on intermediate hops only, `iat` present on the terminal hop. `aud`, `nonce` and the values of
  `iat` and `exp` are not checked (transaction context and time, declared).
  On the 23 goodmeta chain vectors: the 3 valid ones verify; of the 9 "reject" vectors that 1.8.0 gave `valid: true`
  when split by hand, 6 are refused, each for the vector's own reason (sd_hash mismatch, both binding claims, neither,
  wrong typ, terminal with cnf, intermediate without), and `aud_mismatch`, `nonce_mismatch`, `expired` stay valid
  (declared, §2.1); the other 10 "reject" vectors were refused before and are now (signature or alg 5, x5c 5), and
  `valid_x5c`, which goodmeta expects valid, is refused: its certificates are base64url where RFC 7515 §4.1.6 says
  base64. A terminal hop without `iat` is refused as the SDK refuses it. On
  145 tokens holding `~~`, re-read from 15 public repositories at the commits recorded (143 chains, and 2 SD-JWTs with
  an empty component, refused as such): in 107 chains every hop after the root verifies under the previous hop's
  `cnf.jwk` and the hop rules (the root's signature is not part of this count: its key is not in those files); 36 are
  refused by name — a hop rule 16, a hop's signature 4, a number that is not an integer or needs the option 7, a
  32-byte signature 3, a disclosure no digest refers to 3, a payload that is not JSON 2, a key that is not P-256 1.
  1.8.0 read none of the 143.
- **The KB of a chain hop is evaluated (SPEC §2.1, §6.9).** 1.8.0 gave `holder_binding: not_evaluated` on every hop (0 of
  109 split chains): the key is in the previous hop. A `chain_cnf` artifact is now a `holder_binding` element, `verified`
  when the hop verifies under the previous hop's `cnf.jwk` and its binding claim matches; otherwise that artifact's error.
- **A receipt binds the closed mandate (SPEC §4, `over: "issuer_jwt"`).** The AP2 SDK computes a receipt's `reference` as
  the SHA-256 of the closed mandate's issuer JWT (`get_closed_mandate_jwt`, `mandate.py` 402-417 at e1ea56d); 1.8.0 looked
  only for the hash of the compact form and found no binding (measured on an SDK-issued receipt). Bindings are now also
  searched over each artifact's issuer JWT and recorded with `"over": "issuer_jwt"`; the `issuer_jwt_hash` hop binding is
  found the same way. The goodmeta receipts, whose `reference` is over the compact form, bind as before. A pack built
  before 1.9.0 records no such binding and stays valid: the recorded set may be the recomputed one without every
  binding over the issuer JWT (all of them, never some), and the receipt then lists them in `bindings_not_recorded`
  (both verifiers). Measured: a pack built by v1.8.0 from an SDK chain split by hand and its receipt
  (`spec/vectors/ap2_chains/pack_built_by_1.8.0.json`) was `binding_mismatch` under the first draft of this change
  (5a09a53) and is `valid: true`; `test_ap2_chains.py` removes every subset of such bindings from 6 generated packs
  (120 cases, both verifiers, the list in one order in both).
- **`--require-binding IN->TO` (SPEC §6.9).** A relying-party policy, repeatable, in both verifiers and the library
  (`require_bindings`): each pair must be a recomputed binding, else `policy.unmet` `require_binding`, the missing pairs
  in `policy.require_binding_missing`, and not valid. No default (the format cannot know which artifact must be bound).
  On the 12 goodmeta receipt vectors under `receipt->` the closed hop: the 3 accept vectors are valid, the 3 wrong-key
  or tampered ones are refused at build, `reference_mismatch` (payment and checkout), `reference_is_root_hash` and
  `missing_reference` are not valid; `missing_payment_id` and `error_without_error_code` stay valid (receipt contents this
  format does not read, declared). A chain mixing two mandates (the SDK refuses it) is refused at build (§2.1).
- **A plain JWS** (an AP2 receipt) enters as `<jwt>~`; `sd_jwt_no_separator` now says so.
- **Benches.** `test_ap2_chains.py` (18 tests; on an archive of 6728413, with the vectors copied, the first 12 fail;
  the two of the all-or-none rule fail on 5a09a53; four were added on review: the delegate KB-JWT one fails on
  98520d6, two hold rules whose mutants no test killed there, one holds the declared case of a KB-JWT outside a chain;
  `test_cli_require_binding` and `test_hop_rules_at_verify`, with the cases added to them, fail on 98520d6 too). The differential oracle gains the chain cases — packs built from
  the SDK and goodmeta vectors, the policy met and unmet, the three new members given wrong values, removed and moved,
  ten CLI forms of `--require-binding` — and
  compares each artifact's `chain_hop`, the policy's missing pairs and `bindings_not_recorded`: 574 cases, 0
  disagreements, 12 declared (Node 24.19.0); with the JavaScript check of `chain_from` switched off it reported 1 (run
  when the cases were 569).

### TSA signer named by key identifier (SPEC §3.2)

- **More than one ESSCertID** is read as RFC 2634 §5.4 / RFC 5035 write it: the first is the signer's, the ones after it
  limit the token certificates the path may use (closed shapes: known algorithm, certHash of its length, no certificate
  twice, a later issuerSerial naming the certificate it hashes). Up to 1.8.x the key-identifier step refused any list
  longer than one, so a TSA that lists its chain was `tsa_verified: false` there (the same class as cryptovalid-opencore
  SPEC v0.11 §11 step 7, Sectigo). `test_ap2_tsa_ess_ids.py`: 3 of 4 tests fail on 6728413 and on v1.8.0 (the fourth,
  one ESSCertID, is the control).

### Messages and help (measured on 1.8.0, 2026-11-18)

- A pack built by 1.0.x is refused as before, and the refusal now names it ("the scope of ap2-evidence-pack
  1.0.0-1.0.2 … a pack built by 1.0.x"), in both verifiers (SPEC §1); 1.8.0 said "honest_scope does not match the
  canonical scope". Reading 1.0.x packs is not offered (SPEC §1: their rules are the ones 1.1.0 corrected).
- `sd_jwt_final_component_not_kb_jwt` asks whether the trailing `~` is missing; `sd_jwt_empty_component` names the chain
  form `~~`.
- SPEC §3.1: a number that is not an integer stays outside this format, now stated against RFC 7519 §2 with the reason and
  the count measured (8 of 662 public SD-JWTs). Its error says so with or without `--accept-integral-floats`
  (`float '0.1' in the SD-JWT: not an integer within +/-(2^53-1)`), in both verifiers; 1.8.0 answered "needs
  accept_integral_floats", an option that refuses the same token.
- `ap2_chain_malformed` names the two forms a chain cannot take: a last hop with no `~`, a KB-JWT on a hop before the last.
- The KB-JWT that ends a chain (a dSD-JWT+KB, draft-ietf-oauth-delegate-sd-jwt-00 §5.1.1) is verified with the `cnf.jwk`
  the last hop delegates to, in both verifiers; before this, in the first 1.9.0 drafts, it was `verified: null` with the
  holder key reported unknown, and one signed by a key foreign to the chain built and verified `valid: true`.
  A public fixture of that form (eudi-dev/eudi-dev, `e2e/fixtures/delegate-sd-jwt-kb.txt`, read and not copied) has its
  KB-JWT verified under that key. Two rules of that draft's §6 the AP2 SDK does not ask are hop rules too: exactly one
  disclosed `delegate_payload` element (step 3.2, `chain_delegate_payload`) and a KB-SD-JWT+KB before a delegate KB-JWT
  (step 4.2, `chain_kb_jwt_after_terminal_hop`); the 107 public chains that verified still do, token by token.
- The third-stack bench (`verifiers/sdk_crosscheck.py --hostile`, CI job `third-verifier`) was red on the 1.9.0 drafts
  since 1.8.1 (14 undeclared differences, measured 2026-11-18 against the AP2 SDK at e1ea56d over `sd-jwt` 0.10.4; green on
  v1.8.0): a refusal naming `chain_from` is a layer of the pack the third stack does not have; the missing trailing `~`
  (RFC 9901 §4) is declared in the direction "we refuse, the third stack accepts", on its vector and on the oracle's copy;
  the oracle's KB-JWT without `cnf.jwk` and with the right `sd_hash` is declared as `holder_key_unknown` is. Re-measured
  2026-11-18: 491 packs seen, 245 refused before the mandate layer, 402 artifacts compared, 287 claim-sets compared,
  0 undeclared disagreements; the seeded divergence is still reported (exit 1).
- `--require-binding=-x->y` is a usage error (exit 2) in the Python CLI too, as for every other option with a value; the
  first 1.9.0 drafts read `-x->y` as a pair there while the JavaScript verifier refused it. `test_ap2_cli_help.py` now
  reads the options with a value from the parsers and asks each one the seven flag-like forms.
- SPEC §10: the informative mapping follows draft-xg-payment-dispute-profile-02 (§8.2, §8.3, §4; it was -01 §4.2, §4.3, §3).
- README: the section "Honest scope" is titled by what it holds, "What a pack proves, and what it does not" (the field
  `honest_scope` keeps its name: it is the format's).

### False greens (`valid: true` where the input breaks RFC 9901), in 1.7.3 and 1.8.0, Python and JavaScript

- **An issuer JWT with no `~` at all** (`<jwt>`): read as an SD-JWT with no disclosures; `build` wrote the pack and
  both verifiers said `valid: true`. RFC 9901 §4: `SD-JWT = JWT "~" *(DISCLOSURE "~")`.
- **An empty component** (`<jwt>~~<d1>~<d2>~`, and `<jwt>~<d1>~<d2>~~`): the empty component was dropped in silence;
  `build` wrote the pack and both verifiers said `valid: true`. RFC 9901 §4: a Disclosure is at least one base64url
  character; only the last component may be empty.
- **A KB-JWT without `cnf.jwk` whose `sd_hash` is the hash of another presentation**: `valid: true`, `holder_binding`
  `not_evaluated / holder_key_unknown`, the same receipt as with the right `sd_hash`. RFC 9901 §4.3.1: the Holder MUST compute
  `sd_hash` over this presentation, and checking it needs no key. RFC 9901 §7.3 step 5.g asks a Verifier to check it
  only when Key Binding is required (and step 5.a then needs the holder key); this format checks it on every KB-JWT it
  carries (SPEC §9.2, this format's rule, as it already did for the KB-JWT `typ`).

Each is now that artifact's error, its name first in the message (the Python receipt writes the exception class
before it, `Ap2EvidenceError: sd_jwt_no_separator: …`): `sd_jwt_no_separator`, `sd_jwt_empty_component`,
`sd_hash_mismatch` (in `verify` and in `build`). Not a green, but the same class:

- **The trailing `~` omitted** (`<jwt>~<d1>~<d2>`): `<d2>` was taken as the KB-JWT, so `resolve_disclosures` answered
  without it, and the artifact failed only as "kb-jwt must have 3 dot-separated segments" (build refused, verify an
  artifact error with that text, both verifiers). Now `sd_jwt_final_component_not_kb_jwt` (a last component that is
  neither empty nor three dot-separated segments), before anything is resolved.

The 84 artifacts of the shipped vectors are none of these (79 end with `~`, 5 with a KB-JWT). One test helper of this
repository wrote `<jwt>~~` for a token without disclosures (test_ap2_evidence.py): corrected.

### Found by an external review of 1.8.0 (2026-11-18), each measured on the PyPI wheel 1.8.0

- **The trust anchor included the system CAs (§6 step 7).** `_verify_x5c_chain` ran `openssl verify -CAfile <anchor>`
  without `-no-CApath -no-CAstore`, so openssl added its default store (the system CAs, `SSL_CERT_FILE`,
  `SSL_CERT_DIR`). An ES256 artifact whose `x5c` leaf is issued by a CA "rp-ca", verified with `--trust-anchor` an
  unrelated CA, gave `issuer_identity` `verified / ca_certified` and `self_asserted_only: false` as soon as rp-ca was in
  the default store (`not_evaluated / chain_unresolved`, `true`, without it). Anyone holding a certificate of a public CA
  passed as certified under the relying party's anchor. Now the anchor given is the only one, as the TSA key-identifier
  step already did; an openssl before 3.0, which does not know `-no-CAstore`, gives `chain_verified: null`,
  `instrument_failure`, a check not run here (§6.10, exit 74), never `chain_unresolved`. Reference only (the JavaScript
  verifier validates no chain and never clears `self_asserted_only`). The other openssl calls were checked:
  `ts -verify -CAfile` does not read the default store (measured with the same environment: FAILED under an unrelated
  CA file), `cms -verify -noverify` validates no chain, `ts -query` trusts nothing. `test_ap2_x5c_anchor_only.py`
  (3 of 6 tests fail on the previous commit; the bench's positive control: plain `openssl verify` answers OK under the
  simulated store).

- **A traceback on a Beacon certificate time (§12.2).** A `not_before` pack with the real NIST pulses and certificate,
  the certificate's notBefore carried to month 13 (`261321000000Z`, the digit pattern still matches) and the pack
  resealed: `verify` ended with `ValueError: time data '20261321000000Z' does not match format`, exit 1 and an empty
  stdout, against the README's "never a traceback" (`ap2_nist_beacon._gtime` called `strptime` outside any try; `build`
  stopped the same way). Now the fields are read at fixed positions and a value that is no calendar time is
  `certificate_time`, that block's error (exit 1 with its receipt), as the JavaScript verifier already answered. Same
  class, found by reading the code: a TSA-verified genTime with second 60 or 61 (a leap second) passes `time.strptime`
  and stopped `datetime.strptime` in the window check; it is now NB3 `not_evaluated:verified_time_not_a_time` (§12.3),
  in the reference and in the JavaScript window rule (which gave `failed:window_inverted`, a null compared as 0;
  unreachable there, as it has no TSA-verified time). `test_ap2_beacon_times.py`: 4 009 generated UTCTime and
  GeneralizedTime values (out-of-range fields, 29 February, other tags, non-ASCII digits, offsets, fractions) against an
  oracle written apart, in both verifiers; 5 of 9 tests fail on the previous commit.
- **The reserved names as plain keys (§3.1, §6 step 2).** RFC 9901 §4.1 item 7: "The payload MUST NOT contain the
  claims _sd or ... except for the purpose of conveying digests"; §4.1.1: `_sd_alg` "MUST NOT be used in any object
  nested within the payload". Both verifiers kept a plain `"..."` key as an ordinary claim (`{"iss":"x","...":"hidden"}`,
  a nested one, an array element `{"...": d, "k": 1}`) and dropped a nested plain `_sd_alg` in silence, `valid: true`
  (measured on the PyPI wheel 1.8.0). Now, in the payload and in every disclosed value, a key `...` anywhere but as the
  only key of an array placeholder is kept and reported (`reserved_names_in_clear: {"...": n}` in the artifact entry of
  the receipt and in the build result), and a key `_sd_alg` below the payload's top level
  is `sd_alg_not_top_level`, that artifact's error in `build` and `verify`, reference and JavaScript. The RFC
  addresses both to the Issuer and gives the Verifier no rejection step, so this is this format's rule (the `sd-jwt`
  reference implementation 0.10.4 keeps the first and drops the second, read in its source). A disclosed claim NAMED
  `_sd_alg` stays an ordinary claim, as since 1.7.0; the control of `test_ap2_sd_rules.py` that carried a plain nested
  `_sd_alg` beside it now carries a plain claim instead. `test_ap2_sd_plain_reserved.py`: 400 generated payloads (a
  reserved key planted once at a random depth, in the payload or inside a disclosed value, or none), library, `build`,
  sealed packs in both verifiers (a plain `...` valid and named, a nested `_sd_alg` refused). A restriction
  record (§11) whose reference constraint carries a `_sd_alg` key was `restricts_disclosable`; such a token is now
  refused before that rule (`test_ap2_restriction.py`, SPEC §11.1 and §11.3 say so).

### Changed

- **`ap2-evidence --help`.** `-h` or `--help` as the only argument prints every command with its options (stdout,
  exit 0), and no argument at all is a usage error that names the commands (exit 2); the usage line says
  `ap2-evidence`, the installed command (it said `ap2-evidence-pack`). Up to 1.8.0 both answered "error: unexpected
  argument" and there was no help anywhere (measured on the PyPI wheel 1.8.0). After a command, `-h`/`--help` stays a
  usage error, as the grammar of `verify` is shared with the JavaScript verifier. `test_ap2_cli_help.py`. A help that cannot be written
  (stdout on `/dev/full`, or closed) is exit 74 with "help not written" on stderr, through the receipt's writer; the first
  draft of this entry used `print()` and exited 0 there (`test_ap2_cli_help.py`; `test_receipt_not_written.py` now asks
  the usage error of `verify -h`, since `-h` alone is no longer one).
- **`sd_hash` without `cnf.jwk`** (§9.2): computed in both verifiers; a wrong one is the error above; a right one gives
  `kb_jwt.sd_hash_ok: true` with `verified: null` and the state `not_evaluated / holder_key_unknown`, as before. `build`
  does not seal `sd_hash_ok` in that branch, so a 1.8.0 verifier, which would refuse a sealed member it does not
  recompute (§9.1), reads a 1.8.1 pack.
- **TSA signer certificate not found** (§3.2, §6.9; as cryptovalid-opencore SPEC v0.11 §11 step 6): under `--tsa-cert`,
  a token whose signer certificate is neither in the token nor (for the key-identifier form) in the `--tsa-cert` file was
  `tsa_verified: false`, `time_anchor` `not_evaluated / tsa_invalid` — a signature never evaluated reported as one that
  does not verify (measured on v1.8.0: freetsa's token with its certificates removed and the freetsa CA given, openssl
  "PKCS7_get0_signers:signer certificate not found"). Now `tsa_verified: null`, `tsa_reason:
  "signer_certificate_absent"`, `time_anchor` `not_evaluated / signer_certificate_absent` (ETSI EN 319 102-1 V1.4.1
  §5.2.3.3: INDETERMINATE / NO_SIGNING_CERTIFICATE_FOUND). Time bounds as with `tsa_invalid`: the token is not counted,
  gives no proven upper bound, `--require-anchor` is unmet if it was the one needed; the binding and `valid` otherwise
  unchanged. A `--tsa-cert` file that cannot be read (a library call; the CLI refuses it as a usage error) presumes
  nothing: openssl reports it, `tsa_verified: false`, as before. Reference only (the JavaScript verifier checks no TSA). test_ap2_tsa_key_id.py: a key identifier that names
  no certificate given is now `null` (was `false`).
- **`typ` with parameters (§13).** `_media_type` folded the whole value, so `check_jose_header` found `x+jwt;p=A` equal
  to `x+jwt;p=a` (parameter values are case-sensitive, RFC 7515 §4.1.9) and `kb+jwt; p=a`, `kb+jwt;p="a"`,
  `KB+JWT;P=a` different from `kb+jwt;p=a` (measured on v1.8.0). Now the value is read as an RFC 9110 media type (type,
  subtype and parameter names folded A–Z, values as written, quoted-string equivalent to token, parameters in any order,
  a name twice or anything outside the grammar is no media type), in the reference and in the JavaScript verifier. A
  KB-JWT `typ` with a parameter stays refused; an `expected_typ` that is no media type is a ValueError. A `;` with no
  parameter after it (`kb+jwt;`, `kb+jwt ;`, `KB+JWT;;`, `x+jwt;p=a;`) makes the value no media type: RFC 9110 §5.6.6
  allows an empty parameter, this format does not (SPEC §13), so the KB-JWT `typ` `kb+jwt;` stays that artifact's error
  and `check_jose_header` answers `typ_mismatch` for `x+jwt;` against `x+jwt`, as under 1.8.0. A first wording of this
  release read an empty parameter as none and accepted those values (measured on 2026-11-18 by the release review);
  `test_ap2_media_type.py` and `test_ap2_kb_typ.py` name them.

### Tests and benches

- Vectors: + `sd_jwt_no_separator`, `sd_jwt_empty_component`, `holder_sd_hash_mismatch_no_key` (each `valid` under
  1.8.0 in both verifiers), `sd_jwt_no_trailing_tilde` (an artifact error under 1.8.0 too, for the other reason); 57.
- `verifiers/differential_oracle.py` compares each artifact's KB-JWT receipt and the name of a grammar or `sd_hash`
  error, with seven new hostile files: 0 disagreements on 502 cases (12 declared), measured on 2026-11-18 with Node
  24.19.0; with the 1.8.0 JavaScript verifier in its place the same oracle gives 13 disagreements: the four new vectors, the seven new
  hostile files, the vector `holder_key_unknown` (its receipt now carries `sd_hash_ok`) and the older hostile file
  `kb-two-segments` (its last component is now named by the grammar).
- `test_ap2_sdjwt_grammar.py`: 1 500 generated serializations (0 to 4 disclosures, empty components anywhere, KB-JWT
  present or absent, last components of one, two and four segments, no `~`), each expected from the RFC 9901 ABNF and the
  generator's labels, in both verifiers; `sd_hash` right or wrong with and without `cnf.jwk` over 0 to 3 disclosures; 7
  of its 9 tests fail on v1.8.0. `test_ap2_tsa_signer_absent.py`: tokens made here in both SignerInfo forms x
  certificates kept/removed x three pins x intact/altered, and a pack's time bounds; its 3 tests fail on v1.8.0.
  `test_ap2_media_type.py`: 3 000 generated pairs against an oracle written apart, both verifiers; 3 of its 5 fail on
  v1.8.0. Each new check (the three grammar names, `sd_hash_mismatch`, the TSA signer lookup and its state, the media
  type's quoted values and folded names), removed alone, turns its test red. Tests that wrote `<jwt>~~`, a KB-JWT with
  `sd_hash: "x"` and no `cnf.jwk`, or called `verify_kb_jwt` without the presentation, are corrected.

## 1.8.0 — 2026-11-18 — a "not before" bound: a NIST Beacon value sealed with the payment

SPEC §12, the optional top-level block `not_before`, inside the §3 digest: one object with salted commitments to the
payer's and payee's IBANs (MOD 97-10 checked before committing) and, optionally, to the names and the payer's details —
no personal data in clear; disclosure {member, salt, value} on request, deletion by destroying the salts — the amount, the
currency, a payment id (Max35Text, SEPA set), a record salt and a NIST Beacon 2.0 value, beside the named pulse, its
predecessor and the certificate. Commitment encoding and the five commitment member names: SHA-256("cryptovalid-payment/1/"
|| member || 0x00 || 16-byte salt || normalised value), as cryptovalid-payment/1; a committed or disclosed name uses only
code points assigned in Unicode 13.0.0, so that NFC gives the same bytes in Python and JavaScript (§12.6 names where the
block differs from cryptovalid's payment entry). NB3 compares a genTime with any number of fraction digits exactly. `verify` checks the pulses (signatures, outputValue, chain, commitment, pinned
certificate), the amount against the AP2 mandate the block names (NB2), and the window [T, the earliest TSA-verified
genTime] (NB3); a failed check makes the pack not `valid`. `build_evidence(..., not_before=...)` writes it and refuses a
block that does not verify; `make_payment` makes the commitments from clear values; `check_disclosure` checks a disclosure. New module `ap2_nist_beacon.py`
(prototype, standard library). The AP2 mandates are unchanged; a pack without the block is read as by 1.7.3 except where
the §13 and §3.2 changes below change the outcome (a KB-JWT `typ` of `KB+JWT`, the TSA tokens named there); a 1.7.3
verifier refuses a pack with it (unknown top-level key). The JavaScript verifier reads and checks the block as the reference does (same grammar, NB codes, receipt,
commitment encoding and disclosure check); `verifiers/differential_oracle.py` compares them on 232 not_before packs, 1
positive control and 48 direct function cases (0 disagreements of 281, `test_js_not_before.py`); its NB3 never closes the window, having no TSA
verification (the divergence the format declares for every TSA check). A pulse timeStamp or a `created_utc` that is no
calendar time is refused / `failed:created_utc_not_a_time` (the first draft stopped on them with a traceback).

Also in 1.8.0 (SPEC §13): the JOSE header profile. `decode_jose_header` (public: strict base64url, UTF-8, a JSON object
with no member twice), `check_jose_header(header, expected_typ, allowed_algs)` with closed reasons in a fixed order and
`typ` compared as RFC 7515 §4.1.9 says (case-insensitive, `application/` implied), and `check_jose_profile` with four
built-in profiles and their sources (OpenID4VCI 1.0 Final App. F.1 `openid4vci-proof+jwt` and D.1 `key-attestation+jwt`,
SD-JWT VC -27 §2.2.1 `dc+sd-jwt`, RFC 9901 §4.3 `kb+jwt`; versions read on 2026-11-17). `parse_sd_jwt` names the dots it
found. `test_ap2_jose_header.py`: 9 tests; the three EUDI TS3 headers (lines 427, 439, 496, `typ` `JWT`) give
`typ_mismatch` against their profiles; the ModI example's truncated token prefix is refused as a header and its `RS256`
is not the `ES256` shown; 5 000 generated headers agree with an oracle written apart. 15 hand mutants: 14 detected,
1 equivalent (a profile's `typ` written in another case: the comparison ignores case).

Also in 1.8.0 (SPEC §3.2): the key-identifier step closed by construction, after the port of the same step to
omega-cra-evol, which was stricter. Measured on 2026-11-17 with that port's generative bench: a token with two
SignerInfos, both verifying, was `tsa_verified: true` (RFC 3161 §2.4.2: "MUST NOT contain any signatures other than the
signature of the TSA"); now `false`, as `openssl ts -verify` answers for the other form. An openssl whose `verify` does
not know `-no-CAstore` (before OpenSSL 3.0) was `tsa_verified: false`; now `null` with the note and `_not_run` (§6.10),
a check not run. The signed attributes, the ESS attribute and the ESSCertID get the closed shapes of
cryptovalid-opencore (the CMS signature, checked first, already refused every change: 536 variants, 0 accepted).
`test_ap2_tsa_key_id.py`: 3 tests added (`ClosedShapes`), all 3 fail on the head before. 11 hand mutants: 5 detected, 6
equivalent (the shape checks behind `openssl cms -verify`, which refuses any change to the signed attributes first).

Also in 1.8.0, packaging: the wheel carries `ap2_pqcrypto/vectors/acvp_mldsa65_sigver_pure.jsonl` and
`NIST-ACVP-NOTICE.txt` (package data). Measured on 2026-11-17 on the 1.7.3 wheel from PyPI (sha256 109227df…) in a
clean venv: ML-DSA-65 is registered and verifies (the signature suite never reads a vectors file), but the shipped
`ap2_pqcrypto/test_acvp_mldsa65.py` failed with FileNotFoundError, its vectors file not being in the wheel.
`test_ap2_wheel_contents.py` builds the wheel from the tracked files, checks both files are inside and runs the
installed test (positive control: the build without the package-data table lacks the file).

Also in 1.8.0: the ACVP vectors of `pqcrypto/` are generated from NIST's data. Until now
`pqcrypto/vectors/acvp_mldsa65_sigver.txt` was a byte-for-byte copy of the nine-case file of navigatorbuilds/elara-mesh,
a project under AGPL-3.0, inside this Apache-2.0 repository; it is removed (a new commit, the history is not
rewritten). `pqcrypto/vectors/make_acvp_mldsa65.py` reads usnistgov/ACVP-Server at commit a7f283cd…
(internalProjection.json of ML-DSA-sigVer-FIPS204, sha256 47cdd631… checked) and writes every case of the ML-DSA-65
external/pure group, 15 (3 valid, 12 modified), one JSON object per line with the hex in lower case:
`acvp_mldsa65_sigver_pure.jsonl` (sha256 d6282263…; the old file 7ef50ee7…, another format). The NIST values of the
nine old cases are the same in the new file. `NIST-ACVP-NOTICE.txt` acknowledges NIST, keeps its notice and says what
was changed. The idea of an ACVP subset run by both stacks is credited to navigatorbuilds, as before; their file is no
longer here. `pqcrypto/test_acvp_mldsa65.py` reads the new file closed (exactly its keys, lower-case hex) and adds a
positive control: a valid case with one signature byte changed does not verify, and lines outside the format
(upper-case hex, a number for a boolean, a missing or extra key such as `sk`, the old pipe format) are refused.

Also in 1.8.0: the minor units of `MINOR_UNITS` (and of the JS verifier) are cited as the ISO 4217 minor units of
five currencies (EUR, USD, GBP, CHF 2; JPY 0), five facts, not a copy of the agency's list one;
`test_ap2_currency_table.py` compares them with the caller's own download of list one (`CV_ISO4217_LIST`; measured on
the list published 2026-09-17) and the JS table with the Python one, and catches a changed value (positive control). A
draft of this release cited Unicode CLDR 49 instead; CLDR's `digits` are not ISO 4217 minor units (HUF, IDR, COP, IQD
differ), so that citation is removed. As cryptovalid-opencore SPEC §18 "Currencies", no currency list is shipped.

Also in 1.8.0, sources (text only, no verdict changes): draft-ietf-oauth-sd-jwt-vc is cited at -27 (16 November 2026,
current on the datatracker on 2026-11-17) everywhere; it was -23 in eight places (counted with git grep). The §2.5 sentences quoted for the key
policy are the same in -27, which adds "The recipient's policy determines which mechanism applies to an Issuer; the
SD-JWT VC does not" and "A recipient MUST NOT treat inputs of other mechanisms as identifying the Issuer unless its
policy binds them to that identity"; the sentences that said sd-jwt-vc is silent on a header naming another key now say
it does not make one an error. SPEC §12: Regulation (EU) 2024/1624 (AMLR) Art. 90 and Art. 77(3), the Digital Omnibus
proposal (COM(2025) 837, "Awaiting committee decision") and Regulation (EU) 2026/1744 (Digital Omnibus on AI, which
does not amend the GDPR) read on the primary sources on 2026-11-17 (they were read in secondary sources); Regulation (EU)
2023/1113 Art. 14, crypto-asset transfers, quoted with the items this pack does not bind (a stated limit).

Also in 1.8.0 (SPEC §7.3, §9, §13): the KB-JWT header's `typ` is compared as RFC 7515 §4.1.9 says, in the reference and
in the JavaScript verifier: `KB+JWT` and `application/kb+jwt` are `kb+jwt`. Up to 1.7.3 the comparison was byte for byte,
so a holder-binding JWT with `typ: "KB+JWT"`, the same media type, was that artifact's error. Only A-Z are folded: the
first wording of `check_jose_header` lowercased with `str.lower`, which makes U+212A KELVIN SIGN a "k" (JavaScript's
`toLowerCase` too; measured on 2026-11-17), so `\u212aB+JWT` passed as `kb+jwt`; it no longer does (§13 already said
"ASCII case"). `test_ap2_kb_typ.py`: 6 tests; seven spellings of the type accepted, nineteen others and five
non-strings refused, a missing `typ` refused; 2 000 generated values against an oracle written apart and, the same
values, the reference against the JavaScript function (no difference); a pack whose KB-JWT says `KB+JWT` verified by
both. On the branch before this change 4 of the 6 fail. 13 hand mutants of the changed lines (Python and
JavaScript): 12 detected, 1 equivalent (`str()` of a JSON value that is not a string is never `kb+jwt`).
`verifiers/schema_mutants.py` expected the `typ-case` mutation of the KB-JWT header (`KB+JWT`) to be that artifact's
error; it is now `UNCHANGED` (the outcome of the unmutated pack), with a `typ-application-prefix` one
(`application/kb+jwt`), and a `typ-kelvin-sign` one is the artifact's error in both verifiers. On the branch before this
change the bench reports the two `UNCHANGED` ones as unmet.
The oracle of `test_ap2_jose_header.py` lowercased with `str.lower` too, so it agreed with the defect; it now folds
A-Z only, and its generated headers (which draw U+212A) fail on the branch before this change and pass now.

Also in 1.8.0 (SPEC §3.2): an RFC 3161 token whose SignerInfo names its signer by subjectKeyIdentifier (RFC 5652 §5.3) was
`tsa_verified: false` even when valid, because `openssl ts -verify` cannot read that form (measured on 2026-11-17 with
OpenSSL 3.0.22); it is now checked step by step with the same checks and the same anchor (`--tsa-cert` as CAfile, the
token's certificates as untrusted, no system store; names compared as OpenSSL's X509_NAME_cmp compares them).
`test_ap2_tsa_key_id.py`: 12 tests on CAs, TSAs and tokens made with
openssl, each case signed in both forms from the same TSTInfo: the two verdicts are equal and as expected, the valid
key-identified token is false on 1.7.3 and on the earlier 1.8.0 draft and true now; another TSA's key, another CA, a
leaf alone, no timeStamping, a `tsa` field of another TSA, the key identifier of another certificate, a system
certificate directory, an imprint not the digest, a time after the certificates' validity and six ESS shapes signed with
the test TSA's key are refused; a `tsa` field in another case, with other spaces, as a PrintableString or as a
subjectAltName dNSName gives the same verdict in both forms (on the first version of this fix, byte for byte, the
key-identifier form refused the uppercase one). 29 hand mutants of the new lines: 27 detected, 2 equivalent (OpenSSL's
`cms -verify` refuses a duplicated or multi-valued ESS attribute before the attribute check, and writes the signer only
after a successful verification).

README, "Try it in 30 seconds": two commands on the NIST pulses and the AP2 documentation token shipped here, with
their output as measured.

README, "Contact and citation": the offer of paid evaluation pilots is removed; no paid pilot, support contract or
commercial licence is offered (non-commercial open source).

## 1.7.3 — 2026-11-06 — the key the caller names is the policy; header key sources not used are named and compared

**The defect** (SPEC §2, measured 2026-11-03 on 1.7.2). The key was chosen in the order supplied key > header `x5c` >
header `jwk` > `--jwks-url`. A `--jwks-url name=https://…` given for a token whose protected header carries `jwk` or
`x5c` was therefore never fetched: the header key was snapshotted (`jwk_header` / `x5c_header`) and `build` ended with
exit 0. The source of trust the caller chose lost, in silence, to the key the signer declared about itself.
draft-ietf-oauth-sd-jwt-vc-23 (31 October 2026) §2.5: "A recipient MUST determine and validate the public verification
key for the Issuer-signed JWT using a supported key discovery and validation mechanism that is permitted for the given
Issuer according to policy" — the caller's flag is that policy.

**1.7.3** (SPEC §2 (a)–(d), §6 step 2, §9.2; both verifiers):

- (a) a key the caller names — `--key` / `keys` (`supplied`) or `--jwks-url` / `jwks_urls` (`jwks_fetched`) — is the
  artifact's verification key whatever the header carries; the header `x5c`, then `jwk`, only when the caller names
  none. A header parameter whose name is present is carried, whatever its value: an `x5c` or `jwk` that is empty or
  `null` is no longer passed over (it is refused as unusable).
- (b) both a supplied key and a JWKS URL for one artifact: the CLI exits 2 (usage, no file, before any key file is read
  or URL fetched), `build_evidence` raises `Ap2EvidenceError`. A `keys` value that is not a non-empty object, or a
  `jwks_urls` value that is not an `https://` string, is a refusal, `null` included: on 1.7.2 a `keys` value `{}`, `[]`, `null` or `""`
  and a `jwks_urls` value `""`, `5` or `null` each fell back to the header key (`jwk_header`), and a `keys` value `5` was an
  `AttributeError` traceback, measured.
- (c) the key of a JWKS: only usable ES256 keys count (EC, P-256, `x`/`y` strings, no other `use` or `alg`, `key_ops`
  containing `verify` when present; the others are not considered, RFC 7517 §5, and counted in the key's `note`); with
  a header `kid` (a string, else a refusal) exactly one usable key with that `kid`, without `kid` exactly one usable key;
  none or more than one is a refusal. On 1.7.2, without `kid`, the first entry was taken whatever its type (a set
  `[RSA, P-256]` was refused, `only EC/P-256 JWKs are supported`, its P-256 key never tried; a set of two P-256 keys with the
  signer's second was a signature failure). A redirect of the JWKS URL to a URL that is not `https://` is a refusal: on
  1.7.2 a 302 to plain http was followed and the set read over http was snapshotted as `jwks_fetched`, exit 0, measured.
- (d) every `jku`, `jwk`, `x5u`, `x5c` of the header that is not where the key came from is NAMED — in the build result
  (`key_material_not_used`, new, present when not empty), in the key's `note`, and in the receipt
  (`artifacts[i].ignored.key_material`, new slot, both verifiers). A `jwk` or `x5c` among them must name the snapshotted
  key (for `x5c` the leaf's key): otherwise `build` refuses (after the signature check) and both verifiers report that
  artifact's error. This is this format's choice, declared in SPEC §2 (d) and §9.2: neither RFC 7515 nor sd-jwt-vc-23
  says what a recipient does with a header naming another key. `x5t`/`x5t#S256` and `kid` against a supplied key are not
  compared (declared).

**Compatibility.** No change to the pack format or to `evidence_format`; no member is added to a closed object. A pack
built by 1.7.3 verifies under 1.7.2 (the new `ignored` slot is only in 1.7.3 receipts). A pack 1.7.2 wrote whose protected
header carries a `jwk` or `x5c` that is not the source of its key and is not that same key — another key, or a value that
is no key (`null`, a string, `[]`, a string that is not a certificate) — is valid under 1.7.2 and that artifact's error
under 1.7.3, in both verifiers, in `verify` and in `restriction` (which verifies the pack, SPEC §11.2). 1.7.2 `build` wrote
such packs in every class: `supplied` (the supplied key won over any header), `x5c_header` beside a `jwk` of another key or
no key, `jwk_header` beside an `x5c` `null` or `[]`, `jwks_fetched` beside a `jwk` `null` or an `x5c` `null` or `[]`.
Measured 2026-11-03 over {no key, supplied, JWKS} × six `x5c` × five `jwk` × {`jku`, `x5u`}: 1.7.2 built 208 packs, all
valid under 1.7.2 in both verifiers, 164 of them an artifact error under 1.7.3 in both; the 44 packs 1.7.3 built there are
all valid under 1.7.2. The build result gains `key_material_not_used`; the
receipt gains `ignored.key_material`. A library call `_snapshot_key` (private) no longer treats a falsy key or URL other than `None` as absent;
`build_evidence` refuses `keys` / `jwks_urls` that are neither `None` nor objects, `[]`, `""` and `0` included.

**Also fixed** (found by the generative test below, measured on 1.7.2): a JWK whose (x, y) is not a point of P-256 — a
`--key` file, a header `jwk`, a JWKS key, a `cnf.jwk` — made `build` raise a `ValueError` traceback (exit 1, no reason);
it is now a refusal, `JWK x/y is not a point of P-256`. The verifiers already reported it as that artifact's error; only
the text changes. And the JS verifier read an `x5c` leaf followed by more bytes as its certificate (node:crypto parses the
prefix), where the reference refuses it as not DER: measured on 1.7.2 for an `x5c_header` pack (JS valid, reference that
artifact's error); both now refuse it, in the provenance check and in the §2 (d) comparison.

**Vectors** (50 → 53; JS 44/50 → 47/53, the six openssl vectors SKIP as before): `key_header_jwk_differs`,
`key_header_x5c_differs` (artifact errors) and `key_material_not_used` (valid, `report.ignored` `key_material`
`["jku", "jwk", "x5c"]`), `spec/vectors/ap2/make_vectors_key_choice.py`. On 1.7.2, in both languages, the first two are
`valid: true` and the third reports `ignored: {}`, measured 2026-11-03.

**Benches.** `verifiers/differential_oracle.py` compares each artifact's `ignored` report too (or that it is an error),
and runs five signed tokens with a key source not used (a `jwk` of another key, a `null` `jwk`, an `x5c` not base64, an
empty `x5c`, `jku`+`x5u` beside the same `jwk`). `verifiers/schema_mutants.py` adds 27 mutations (`--full`; 15 in the quick run) of the signed header
(`jku`/`x5u` of every hostile type: REPORT `key_material`; `x5c` of every hostile type, a list of a number, not base64,
not a certificate: that artifact's error). `verifiers/sdk_crosscheck.py` counts a §2 (d) refusal as a layer the third
stack has no notion of (it is handed the snapshotted key only).

New tests: `test_ap2_key_choice.py` (12): the build over every combination of {no key / supplied right / supplied wrong /
JWKS} × {thirteen JWK Sets, an http URL, an unreachable one} × {header `x5c`: absent, the signer's, another, the negated
point of the signer's key, `[]`, `null`} × {header `jwk`: the same six kinds and one mixing two keys' coordinates} ×
{`kid`: absent, matching, another, unknown, empty} × {`jku`, `x5u`: neither, one, both} — 15 120 builds, each compared with an
outcome written from the SPEC text (class, names not used, or the reason of the refusal), every pack built verified in
both verifiers; the verify side on 896 hand-made packs in both verifiers (one an `x5c` leaf followed by a byte); the CLI against a local https JWKS
(a certificate made in the test, no network), and a redirect from it to plain http; both sources at once; empty, `null` and mistyped caller values; a `kid` that is
not a string (refused before any fetch); the note; a JWK off the curve; the edges of a usable key (`x` not a string
beside a usable key, `use` or `alg` `null`, `key_ops` a string) and of the same key (a header `jwk` with another `kty` or
`crv`, same coordinates).

Measured 2026-11-06 in one run on a `git archive` of this release (the tree of this text, before this paragraph was
written): the 18 suites, 348 tests, pass on Python 3.9.25, 3.11.2 and 3.13.15 with `cryptography` 50.0.2 and on 3.11.2
with 48.0.0, the declared floor, leaving no temporary directory (`test_packaging.py` skipped its `tomllib` tests on 3.9 and
its wheel-contents test where the `build` package was not installed, as in 1.7.2); every module runs the same tests as a
script and as a module; the gate (the sample pack exit 0, tampered exit 1); the oracle 0/210 (12 declared); the ablation
(each strict layer red alone); the type fuzz 1 390/1 390 inputs answered with a verdict; the wheel built, installed alone
in a clean venv, imported and verifying a vector, shipping `ap2_pqcrypto/` and no `pqcrypto/`; cryptovalid-opencore
master at `c94a439` against the wheel, its five AP2 suites and its front-end (built pack exit 0 under `ap2` and `auto`,
tampered exit 1). The schema-mutation bench (`--full`): 25 098 files, every mutation its SPEC class in both verifiers, 0
disagreements; against the 1.7.2 verifiers the same run leaves the 27 new mutations without their class in each language
and nothing else. The oracle with the 1.7.2 reference against this JS verifier: 9 disagreements, the eight key-source
cases and `provenance-supplied-unverifiable` (a `supplied` key beside a header `jwk`: `ignored.key_material`). The new
tests against 1.7.2: 12 of 12 fail; on the build space, 5 488 of the 15 120 combinations get another verdict there
(built against refused, or another class: 2 100 JWKS cases built with `x5c_header`, 900 with `jwk_header`; 960
`ValueError` tracebacks for a jwk off the curve), 0 on 1.7.3. Measured 2026-11-03, on the commit before the review: fifty mutants of the changed lines (Python and JS), on a
green bench: 49 killed; the survivor drops `!x5c.length` in the JS check, equivalent (`[][0]` is `undefined`, refused by the
next clause with the same message). Thirteen more mutants of an independent review of the same lines: six killed, seven
survived (the `x`/`y` string check, `kty` and `crv` in the same-key comparison in Python and `kty` in JS, `use`/`alg`
`null`, an empty `key_material_not_used` entry), none equivalent; the test of the usable-key and same-key edges kills
all seven. The third-party job (`verifiers/sdk_crosscheck.py --hostile` with the AP2 SDK) was
not run locally for this release.

## 1.7.2 — 2026-11-03 — numbers inside a token: an error by default, read under an explicit option; a supplied key names an artifact

**Numbers in the SD-JWT layer** (both verifiers, SPEC §3.1). The AP2 SDK at `e1ea56d` (`Budget.max: float`) signs every
budget as a JSON float: `Budget(max=10)` is `"max": 10.0` (from `1e16` up, an exponent: `1e+16`). JSON Schema Core 2020-12 §6.3 says such a literal "SHOULD NOT"
be written where an integer is meant. 1.7.2 keeps refusing it by default and gives the relying party an explicit option:

- default: a literal with a fraction or an exponent in any JSON text of a token (issuer header and payload, disclosures,
  KB-JWT) is that artifact's error, the literal named first: `float '10.0' in the SD-JWT needs
  accept_integral_floats`. The verdict is the one 1.7.1 gave (`float '10.0' in the evidence file`); only the message changes.
- `--accept-integral-floats` on `build`, `verify` and `restriction` (`accept_integral_floats=True` in the library, a
  boolean — anything else is a `ValueError`; `--accept-integral-floats` / `acceptIntegralFloats` in the JS verifier; a
  policy key of an expected file, SPEC §7): a literal whose value is an integer within ±(2^53−1) is read as that integer,
  decided on its decimal digits, not through binary64 (`10.000000000000000001` is not an integer here, though `float()`
  makes it 10). The signature, the disclosure digests and `sd_hash` are checked over the bytes as signed; the pack records
  the integer. The receipt then carries `accept_integral_floats: true` and, per artifact, `integral_literals_read`; `build`
  reports the same two members. Without the option neither member is present, and the receipt is the 1.7.1 receipt except for the message of an
  artifact whose token has such a literal (the first item): measured 2026-11-03 against 1.7.1 on every vector and every
  hostile file of the oracle, run without the option in both languages, the only other difference was the text of
  openssl's own errors, which changes from run to run. A pack
  built under the option verifies only under it.
- `0.29`, `1e-7`, `9007199254740992.0` stay that artifact's error with or without the option. In the evidence file
  itself a float stays a refusal with or without it.

Four conformance vectors (46 → 50; the JS verifier 40/46 → 44/50, the six openssl vectors SKIP as before):
`sd_number_integral_literal` (`10.0`, `250.00`, `1700003600.0` signed; default: that artifact's error),
`sd_number_integral_literal_accepted` (the same bytes under the option: valid, the integers recorded),
`sd_number_fraction` and `sd_number_fraction_accepted` (`0.29`: an artifact error either way). A 1.7.1 verifier fails
`sd_number_integral_literal_accepted` in both languages (`valid: false`, measured 2026-11-03) and does not know the flag
(exit 2). On six open payment mandates minted with the SDK at `e1ea56d` (`max` 10, 10.0, 0.29, 250, 1000 JPY, 100 EUR,
measured 2026-11-03): 1.7.2 refuses all six by default; under the option it builds the five integral ones, both verifiers
verify them, and `0.29` is refused.

**A supplied key names an artifact** (SPEC §2). `--key name=jwk.json` and `--jwks-url name=URL` with a name that is not
an artifact of the build, or a name given twice to one flag, are a usage error (exit 2, no file, before any key file is
read or URL fetched); `build_evidence` refuses such a `keys` / `jwks_urls` name (`Ap2EvidenceError`, no file). Measured
2026-11-03 on 1.7.1: `--key nope=k.json` and `--key payment=k.json --key payment=k.json` both built a pack, exit 0 — the
first with the header key (`jwk_header`), so a mistyped name left the caller's key decision out of the pack with no sign.

**Benches.** `verifiers/differential_oracle.py` and `verifiers/schema_mutants.py` read the policy of an expected file from
a closed list: a key they do not know stops them. Up to 1.7.1 the schema-mutation bench dropped `trust_set_complete`
without a word; it now passes it, and leaves out `tsa_cert` and `trust_anchor` on purpose (openssl checks the JS verifier
cannot run), declared in the code. Both pass `accept_integral_floats`; the mutation bench keeps it on the resealed content
and its mutations, where the container's policy is dropped. The oracle also compares `accept_integral_floats` and
`integral_literals_read`, runs the four token-number cases and the file float under the option too, and counts 202 cases,
0 disagreements, 12 declared (53 vector runs + 126 hostile files + 4 positive controls + 19 CLI cases).
`verifiers/sdk_crosscheck.py` lists the default refusal among the §3.1 refusals declared stricter than RFC 9901.

New tests: `test_ap2_numbers.py` (21: the digit algorithm against exact decimals on 2 842 distinct generated literals and
the JS algorithm on 1 941; the default and the option in both verifiers, the CLI and the build; the option's type; a token without such a literal
giving the same receipt with and without the option but for the two members; the 30-character cut and the list per
artifact in both verifiers; `restriction` under the option end to end, library and CLI; the option on the receipt inside
`Ap2WriteError`; the JS option's type and `--accept-integral-floats=1`; two threads, one value each), `test_ap2_supplied_key_names.py` (8). Two suites (`test_ap2_evidence.py`, `pqcrypto/test_pqsig.py`) no longer leave temporary directories. `test_packaging.py` no longer takes a `build/` folder left in the tree by `python -m build`
for the `build` package (it imported as a namespace package and ran the wheel test where the tool is absent).

Measured 2026-11-03 in one run on a `git archive` of this release (the tree of this text, before this paragraph was
written): the 17 suites, 336 tests, pass on Python 3.9.25, 3.11.2 and 3.13.15 with `cryptography`
50.0.2 and on 3.11.2 with 48.0.0, the declared floor, leaving no temporary directory; `test_packaging.py` skipped its three
`tomllib` tests on 3.9 and its wheel-contents test where the `build` package was not installed (3.9, 3.13, the floor),
and the wheel was measured apart: built, installed alone
in a clean venv, imported and verifying a vector; every module runs the same tests as a script and as a module; the gate
(the sample pack exit 0, tampered exit 1); the oracle 0/202 (12 declared); the ablation (each strict layer red alone); the
type fuzz 1 390/1 390 inputs answered with a verdict; cryptovalid-opencore at `66ebd08` against the wheel, its five AP2
suites and its front-end (built pack exit 0 under `ap2` and `auto`, tampered exit 1); the third stack at `e1ea56d`
(`sdk_crosscheck.py --hostile` exit 0; with a seeded divergence exit 1, reported).

## 1.7.1 — 2026-10-30 — the depth of the resolved claims is bounded; `build` refuses what `verify` refuses

Closes the paragraph "Known, not fixed in 1.7.0" below.

**Not additive** (both verifiers, SPEC §6 step 2): resolved claims that nest deeper than 512 — the bound of SPEC §3.1,
counted as §3.1 counts a JSON text, the payload object at depth 1 — are that artifact's error, `disclosures_too_deep`,
whatever the depth of each JSON text they come from. A chain of disclosures, each nested in the one before, keeps every
text of the token shallow and resolves into claims as deep as the chain; up to 1.7.0 nothing bounded them. Both
resolvers (`resolve_disclosures`, `resolveDisclosures`) now walk iteratively, with an explicit stack, so neither the
bound nor its error depends on the interpreter's recursion limit or the engine's stack. `valid` changes on no pack: a pack
holding such a token was never valid (a file within the §3.1 bound cannot record claims that deep, so `claims_match` was
false). What changes is the artifact's entry in the receipt and what follows from it: measured on 1.7.0, on a token whose
claims resolve 513 levels deep or more the reference reported `claims_match: false` with no error up to a depth that
depends on the interpreter and on the caller's stack (the `verify` command: 991 on Python 3.9 and 3.11, 994 on 3.13;
`verify_evidence` from a shallow caller: 993, on 3.13 at least 995), and the JS verifier at every depth measured from 513
to 1500, and so `issuer_identity` `self_asserted` and the key's class in `provenance_classes`; 1.7.1 reports the
artifact's error, `issuer_identity` `not_present`, `provenance_classes` empty, and on `issuer_identity` and
`holder_binding` the `detail` "artifacts that are errors are stated in sealed_content only". One conformance vector, `sd_disclosures_too_deep` (a chain of
513 object disclosures; 45 → 46; the JS verifier 39/45 → 40/46, the six openssl vectors SKIP as before): a 1.7.0 verifier
fails it, measured in both. RFC 9901 sets no depth bound; `verifiers/sdk_crosscheck.py` counts the vector with the
refusals under this repository's §3.1 profile, declared stricter (the third stack accepts it: 6 → 7 artifacts in that
line).

**`build` refuses what `verify` refuses** (SPEC §3.1): the pack is checked under the profile before any TSA is asked —
its canonical form, and the size of the file the writer would write against the 64 MiB bound — and the size again with
the TSA blocks; a pack the profile refuses is not written — the `build` command exits 1 with one line
`{"error": "the pack would be refused by verify (SPEC §3.1): …"}` on stderr. A supplied key nested deeper than the
interpreter can canonicalise is the same refusal, `json_too_deep`. A `--key` file nested too deep to parse is a usage
error (exit 2) instead of a traceback, and so is a `--key` file that is not a non-empty JSON object. `stamp` and
`sign_evidence` measure the pack with the block they add and refuse, the pack unchanged, one that would exceed 64 MiB
(`stamp` exit 1, once the TSA has answered; measured before the check: a pack 200 bytes under the bound became, with a local TSA, 67 109 963
bytes after `stamp` and 67 116 150 after `sign_evidence`, and both verifiers refused it). A JWKS body that parses but is not
`{"keys": [object, …]}` (RFC 7517 §5) is a build refusal: measured with the fetch replaced in-process (the https request
itself is not measured), a list, a string, `null`, `"keys": 5` or `"keys": [5]` was a traceback on 1.7.0. `build_evidence`
given a string holding a high and a low surrogate as two code points (escaped, they pass the canonical check as a valid
pair), or a supplied key that is not JSON (a cycle, a set, bytes, an integer past the interpreter's digit limit), refuses
instead of raising `UnicodeEncodeError`, `ValueError` or `TypeError` (library input only: the JSON parser joins an escaped
pair, and argv on Linux yields only lone low surrogates, U+DC80–U+DCFF for bytes that are not UTF-8, which the canonical
check refuses as `lone_surrogate`; measured on 1.7.0, `build --subject` or an artifact name holding such a byte was a
`UnicodeEncodeError` traceback, exit 1).

Before and after, measured 2026-10-29 (`nice -n 19 env -u PYTHONPATH`; chains of one form, object or array disclosures,
at every depth of 505–515 and 985–995 resolved levels, and at 1500 and 20000; Python 3.9, 3.11 and 3.13 on 1.7.0, all
three on 1.7.1):

| | 1.7.0 | 1.7.1 |
|---|---|---|
| `build` command | writes a pack its own `verify` refuses as `json_too_deep` at 510–988 levels (510–990 on 3.13); from 989 (991) exit 1 with a traceback | writes up to 509 (the claims sit three levels down in the pack); 510–512 exit 1 `json_too_deep`; from 513 exit 1 `disclosures_too_deep`; no traceback, no file |
| `build_evidence` | the same, `RecursionError` from a depth that depends on the caller's own stack (991, 993 on 3.13, from a shallow caller) | `Ap2EvidenceError` as above |
| `resolve_disclosures`, §11.3 step 5 census | `RecursionError` at 1500 and 20000; the census also from 995–997 resolved levels, by interpreter, form and the caller's stack (from a shallow caller, two runs: 3.9 995 object chain and 996 array chain, 3.11 996, 3.13 997) | `disclosures_too_deep` from 513; the same under a recursion limit of the caller's stack + 60 |
| `verify`, token in a file the bound admits | artifact error `RecursionError: maximum recursion depth exceeded` from 992 with the `verify` command (995 on 3.13), from 994 through `verify_evidence` from a shallow caller (on 3.13: not at 995, at 1500); `claims_match: false` below | artifact error `disclosures_too_deep` from 513 |
| JS verifier, same files | `Maximum call stack size exceeded` at 20000, `claims_match: false` at 1500 | `disclosures_too_deep` from 513 |
| `build --key` (3.11) | a JWK member that is a float or nested 600 deep: a pack `verify` refuses; a member nested 987 deep or more (measured 987–1000; also 3.9, from 989 on 3.13): a `RecursionError` traceback; a file 100000 arrays deep, or one that is a list, a string, a number or `true`: traceback; a file that is `null` or `{}`: the pack is built with the header's self-asserted key, the file ignored | exit 1 with the profile's reason; exit 2 |
| `build`, a pack over 64 MiB | written (a token with one 50 MB disclosure: 116 670 431 bytes; a pack of 67 108 865 bytes); both verifiers refuse it | exit 1, `evidence file exceeds 67108864 bytes`, no file, no TSA asked; a pack of exactly 67 108 864 bytes is written and valid |
| `stamp`, `sign_evidence`, a pack 200 bytes under the bound | written over the bound (67 109 963 / 67 116 150 bytes); both verifiers refuse it | refused, the pack unchanged (`stamp` exit 1) |

`test_ap2_depth.py` (14 tests): 52 generated chains — fixed chains at every threshold and 24 random ones of 495–530 levels
mixing plain objects, plain arrays, object and array disclosures, the generator knowing the claims it meant — through the
library, the §11.3 census, `build_evidence`, `verify_evidence`, `verify_restrictions` and the JS verifier (one Node
process); 14 chains of 511 disclosures whose leaf is a scalar (`null` included: not a level) or an empty container (a
level); the `build` command at eight depths, eight `--key` files and a pack over 64 MiB, and the size bound before and
after the TSA (a stub TSA); the bound at the byte (a pack of exactly 64 MiB, 40 MiB of it two-byte UTF-8, written and
valid; one byte more refused, ASCII or two-byte), `stamp` and `sign_evidence` on a pack 200 bytes under the bound (a local TSA),
surrogate code points and four keys that are not JSON from the library, ten JWKS bodies. On 1.7.0 the file is red (the module copied into that tree,
95 failures and 94 errors on Python 3.11).

**Audit of the same class** (recursion on input a verifier or `build` reads): the two resolvers are iterative now; the
strict JSON parsers were bounded already (the reference by a linear pre-scan, the JS parser by a counter); the canonical
form (`_canon`, `canon`), the binding scan (`find_bindings`, `findBindings`), the pack writer and SPEC §11 recurse only over
what these bounds admit, at most 512 levels plus the pack's own three; the JWKS body is parsed under a catch-all that
turns a parse error, `RecursionError` included, into a build refusal, and its shape is checked after it (above). `ProducerIdentity.load` (the producer's own key file, library only) is unchanged.

**Measured on 1.7.1** (2026-10-29 and 2026-10-30, `env -u PYTHONPATH`, every job of `.github/workflows/ci.yml` run locally
as written on a `git archive` of the release code; Node 22.23.2 / OpenSSL 3.5.7 here, 24 in CI): 15/15 suites green, 307
tests run by unittest, on Python 3.9, 3.11 and 3.13 (`cryptography` 50.0.2) and on Python 3.11 with the declared floor
`cryptography` 48.0.0 (`test_ap2_depth.py` 14 — new —, `test_ap2_conformance.py` 38); `test_packaging.py` skips its three
`tomllib` tests on 3.9 and its wheel-contents test on the floor, where `build` is not installed; every module runs as many
tests as a script and as a module; the build/verify/tamper gate; the reference conformant 46/46, the JS verifier 40/46
(the six openssl vectors SKIP); `differential_oracle.py` 189 cases (49 vector runs + 117 hostile files + 4 positive
controls + 19 CLI cases), 0 disagreements, 12 declared; the ablation (every strict layer red alone); `type_fuzz.py`
1390/1390; the 1.7.1 wheel installed alone in a clean venv and verifying a vector; the third-verifier job (`sd-jwt` 0.10.4,
SDK `e1ea56d`): 164 packs seen, 42 refused before the mandate layer, 181 artifacts compared, 122 claim-sets compared, 0
undeclared disagreements, the seeded divergence reported; `downstream-cryptovalid` (cryptovalid-opencore master at
`66ebd08`: 48 tests, no AP2 test skipped, its front-end passes the built pack and refuses the tampered one). Mutants of
the new lines, one textual substitution each with the targeted tests (plus the identity mutant, which lived): 19 in the
reference and 11 in the JS verifier, 29 detected; the one that lived removed `value = undefined` before the first `next()`
of a fresh generator, which ignores its argument — the line is not in this release. Then 22 on the lines of the profile
check and those added in review (the size bound in `build`, `stamp` and `sign_evidence`, the supplied key, the `--key`
file, the JWKS shape, surrogate code points and keys that are not JSON, and the JS guard without its `node !== null`,
which lived until the scalar-leaf chains): 22, all detected — among them `>` → `>=` at exactly 64 MiB, the size measured
on the canonical form, without the indentation, without `ensure_ascii=False` or in characters instead of UTF-8 bytes, each
detected by the bound tested at the byte.

## 1.7.0 — 2026-10-29 — a repeated digest and a reserved claim name are the artifact's error; a restriction record for an open mandate

**Not additive** (both verifiers, SPEC §6 step 2): an issuer payload in which a digest value is encountered more than once —
in an `_sd` array or as a `{"...": d}` array placeholder, in the payload or inside a disclosed value, matched or decoy — is
that artifact's error (RFC 9901 §7.1 step 4: "If any digest value is encountered more than once in the Issuer-signed JWT
payload (directly or recursively via other Disclosures), the SD-JWT MUST be rejected"), refused at the second encounter,
before anything under it is resolved; a disclosure matched from an `_sd` array whose claim name is `_sd` or `...`, at any
level, is that artifact's error (§7.1 step 3.c.ii.2: "If the claim name is _sd or ..., the SD-JWT MUST be rejected"). Up to
1.6.0 both verifiers accepted both — measured 2026-10-28 on fffadff and re-measured 2026-10-29 (a probe kept
outside this repository, not published: 11 forms of the two rules, three lenses: library, Python CLI on a sealed pack, JS
CLI): a repeated array placeholder in `delegate_payload` expanded the mandate twice into `resolved_claims` with `valid:
true`; the same object digest in two `_sd` arrays inserted the claim in both objects; a disclosed claim named `_sd` or
`...` was inserted as an ordinary claim; 9 of the 11 forms were accepted by every lens (the other two fell to a side
effect, "disclosed claim collides" and "array disclosure must be [salt,value]", not to the rule). `valid` changes on no
pack that was built by `build_evidence` from well-formed tokens; a pack sealed around such a token by other means is now
`valid: false`, `sealed_content` `contradicted` `artifact_invalid`. Three conformance vectors, `sd_digest_repeated`,
`sd_digest_repeated_sd`, `sd_claim_name_reserved` (42 → 45; the JS verifier 36/42 → 39/45, the six openssl vectors SKIP
as before): a 1.6.0 verifier says `valid: true` on all three. The names `_sd_alg`, `_sdx`, `..` stay ordinary claims
in both verifiers: a disclosed `_sd_alg` is kept as a claim at every level and a plain `_sd_alg` below the top level is
dropped, as `sd-jwt` 0.10.4 does (measured 2026-10-29: `{"sub": {"_sd_alg": "sha-512", "k": 1}}` → `{"sub": {"k": 1}}` in
both). That is this format's declared reading (SPEC §6 step 2); RFC 9901 §7.1 read literally does not give the same
result in every case (for one, where a plain `_sd_alg` is at the level of the disclosure's `_sd` key, step 3.c.ii.3
rejects the SD-JWT). The `sd-jwt`
0.10.4 reference library through the AP2 SDK at `e1ea56d` (measured 2026-10-28 and 2026-10-29) accepts the repeated array
placeholder (its `_duplicate_hash_check` in `verifier.py` covers the `_sd` arrays only — the same digest in two `_sd` arrays
it refuses, "Duplicate hash found in SD-JWT") and has no reserved-name check; both are declared divergences of
`verifiers/sdk_crosscheck.py`, with their clause. SPEC §11.3 step 5 no longer keeps a census of its own: `_digest_census`
reads the resolver's (`resolve_disclosures(..., census={})` returns the digests encountered and the ones matched), one rule
and one implementation for the two sections; a repeated digest now ends at §6 step 2: the pack is not valid, that token is
read as no record (its Mandate Content cannot be resolved; measured: `restrictions: []`, `valid: false` on a pack sealed by
other means around such a record, where 54dd18e said `valid: true` and judged it), every other record is `pack_not_valid`
(step 1), and a direct `evaluate_restriction` on such a token says `malformed` / `original_malformed` as before. Proved generatively,
`test_ap2_sd_rules.py`: 240 random payloads with digests in every position (`_sd` at every depth, array placeholders,
inside disclosed values, decoys), 51 with a repeat planted and 54 with a reserved name, the oracle being the generator;
the library, `verify_evidence` on the sealed pack and the JS verifier (one Node process) must resolve the intended payload
or refuse with the rule's reason. On fffadff and on 54dd18e that module is red on exactly the 105 planted cases in every
lens and green on the 135 clean ones (the module copied into those two trees and run by hand, as its docstring says).

**Restriction record (SPEC §11).** AP2 at `e1ea56d` has no way to restrict or revoke a mandate once issued. SPEC §11 (revision 1.7.0) defines this
repository's own profile `io.github.robertolocatelli81.restriction/1`: an SD-JWT in the same pack, signed by the same key,
whose Mandate Content holds one constraint `{"type": "io.github.robertolocatelli81.restricts", "issuer_jwt_hash": H}`
naming the original by the `issuer_jwt_hash` of its signed JWT, carrying the same
`cnf` and terms no broader than the original under closed rules per constraint type. `ap2_evidence.py restriction <pack>
[--tsa-cert PEM]` (library: `verify_restrictions`, `evaluate_restriction`) verifies the pack first, then each record:
`verified` only when bound and no broader; `contradicted` when a rule fails; `not_evaluated` for what the profile cannot
judge (hidden digests, names and types outside its lists, a pack that is not valid, a chain whose earlier link is not
verified). Additive: `verify`, its receipt, the twelve fields, the states and every conformance vector are unchanged; the
JS verifier does not implement §11 (declared). Not a revocation: the original stays valid for whoever holds only it.

Measured 2026-10-28 (Python 3.9 / 3.11 / 3.13, `env -u PYTHONPATH`): `test_ap2_restriction.py` 71 tests (65 by the author,
5 added by the first review, 1 by the second), built from the two open mandates of AP2's documentation decoded verbatim;
13/13 suites green (268 tests on 3.11); 496 mutants of the new lines: with the author's 65 tests 475 detected and 21 not;
re-run on the 70-test file, 477 detected and 19 not — the two that remove a `return` after a negative reason (same `state`,
more `reasons`; one of them crashed on a `constraints: null` of the original) are pinned by two of the first review's tests.
The 19 read: 16 are a no-op, a value nobody reads, a message text or a path not exercised (the 64 MiB bound, `rmtree`
errors); 1 `<=` → `<` on `budget.max` (equal values are an equal copy, matched before; differential fuzz head vs mutant
1500 pairs, 0 differences, control `<=` → `>=` 300/300); 1 `add_help` covered by the CLI grammar; 1 `is` → `is not` in a
help text. Three more of the first review's own mutants survived the 65 and are pinned by its 5
tests: non-ASCII digits in a date (`\d` would read an earlier `not_before` as later), a swap of two neighbours in the
`frequency` order, a non-object constraint of the original copied equal. The second review's 70 targeted mutants (plus the
identity mutant, which survived): 66 killed by the test file, 3 survivors read as equivalent (`valid` is always a boolean in
an admitted receipt; a record naming its own issuer JWT needs a SHA-256 preimage; the `budget.max` case above), 1 pinned by
its test (the `y` of the issuer key: a key with the same `x` and the opposite `y` passed as the same key). On 1.6.0 the 65
tests fail (the functions do not exist) and `verify` of a pack whose record widens the amount to 10^9 says `valid: true`:
1.6.0 records a record, it does not judge it.

Second draft (2026-10-28, from a review): the reference moved from a top-level claim into a constraint of its own type.
Measured with the AP2 SDK at `e1ea56d` (sd-jwt 0.10.4, pydantic 2.12.5): a record with the top-level claim verified ALONE
as an ordinary mandate (`SdJwtMandate.from_sd_jwt`, `MandateClient.verify`, a full chain through `PaymentMandateChain`),
its own `payment.budget` counted per mandate — with O's budget exhausted, R alone still admitted 50000 more minor units.
With the constraint, the SDK refuses R where it reads a typed mandate (`ValidationError` at `constraints[n]`, payment and
checkout) and still accepts O; AP2: "Any unknown Constraints MUST be treated as failing evaluation". New reasons
`restricts_misplaced` (the first draft's top-level place), `restricts_disclosable` (a reference the holder could leave
out); receipt field `claim` renamed `constraint_type`. Intended consequence: R is no longer a mandate on its own for a
verifier that does not implement §11. Where the SDK does not read a typed mandate (`verify_chain`, `sd_jwt.verify`,
`MandateClient.verify` without `payload_type` on a chain) R passes like any token, and no constraint of any open mandate is
evaluated there (SPEC §11.1): a closed mandate chained to R passes `verify_chain` and the sample roles' path as one
chained to O (`sd_jwt.verify` reads one token, not a chain: R alone passes it as O alone does).
Third review (2026-10-28): `delegate_payload` must be a plain key of the payload — as a property disclosure, with a
mandate signed at the top level beside it, the token minus that one disclosure verified in the SDK's typed path as an
ordinary mandate while §11 said `verified`; now `restricts_disclosable`. SPEC §11.1 says that `constraints` may be a
property disclosure and why (the field is required), that `_sd` / `_sd_alg` inside the reference are
`restricts_disclosable`, and that a `delegate_payload` that is not a list makes no record; 3 tests. Cross review
(2026-10-29): the guard reads the payload's own `_sd`, in every position, and nothing nested (a disclosure named
`delegate_payload` inside a delegated Mandate Content is an unknown name there, not the form's key); a `delegate_payload`
list with no object element holding the reference makes no record (SPEC §11.1); 1 test. Second cross review (2026-10-29):
an original whose `delegate_payload` is a property disclosure has two readings — the pack's content and, without that
disclosure, the terms signed at the top level (SDK typed path, measured: a top-level `max` of 10 and of 1000000 beside a
content of 20000; before, `verified` against the content alone) — now `not_evaluated` `original_disclosable` (SPEC
§11.1, §11.3 step 6); one guard, `_dp_disclosed`, for R's step 2 and O's step 6; 1 test. Third cross review (2026-10-29):
SPEC §11.1 says what makes O's two readings (the token minus the disclosure is another set of signed terms) and, with
§11.5, that a presentation of O with array elements left out is not one (the SDK reads the content of the documentation's
open payment mandate, re-signed, minus its `allowed` payee as admitting no payee: measured, declared, the verdict is about
the signed terms); for O
`form_unsupported` is stated after step 6's first clause; 1 test (`constraints` a property disclosure in the payload form
is plain on both sides: a mutant reading that name as the form's key lived; step 4 listed before step 6).
Measured on the §11 draft at 54dd18e (2026-10-29, Python 3.9 / 3.11 / 3.13, `env -u PYTHONPATH`): `test_ap2_restriction.py`
87 tests, 13/13 suites green (284 tests on 3.11); `sdk_crosscheck --hostile` 0 of 177 disagreements. The counts in the
paragraph above are the first draft's. The repeated-digest defect of 1.6.0 was found while building this profile (its
step 5 then checked it on its own records) and is fixed above, in both verifiers.

**Measured on 1.7.0** (2026-10-29, Python 3.11, `env -u PYTHONPATH`, `nice -n 19`): 14/14 suites green, 293 tests
(`test_ap2_evidence.py` 35 — 5 added —, `test_ap2_sd_rules.py` 3, `test_ap2_restriction.py` 88 — 1 added —, `test_ap2_conformance.py`
38); the reference conformant 45/45; `differential_oracle.py` 188 cases (48 vector runs + 117 hostile files + 4 positive
controls + 19 CLI cases), 0 disagreements, 12 declared; `sdk_crosscheck.py --hostile` 163 packs seen, 42 refused before the
mandate layer, 180 artifacts compared, 122 claim-sets compared, 0 undeclared disagreements (two new declared, above; the
third stack's 23 refusals: 12 with a message, 11 uncaught internal errors). The same 14 suites, 293 tests run by unittest,
on Python 3.9 and 3.13 (`cryptography` 50.0.2) and on Python 3.11 with the declared floor `cryptography` 48.0.0;
`test_packaging.py` skips its three `tomllib` tests on 3.9, and its wheel-contents test on 3.13 and on the floor, where
`build` is not installed; the other steps and jobs
of `.github/workflows/ci.yml` run locally as written (Node 22.23.2 here, 24 in CI): every module runs as many tests as a
script and as a module, the build/verify/tamper gate, the ablation (every strict layer red alone), `type_fuzz.py` 1390/1390,
the 1.7.0 wheel installed alone in a clean venv and verifying a vector, the third-verifier job with its seeded divergence
reported, and `downstream-cryptovalid` (cryptovalid-opencore master at `66ebd08`: 48 tests, no AP2 test skipped, its
front-end passes the built pack and refuses the tampered one). Mutants of the new lines, one textual substitution per line
with the targeted tests: 18 in the reference and 8 in the JS verifier, 25 detected; the one that lived replaces a `continue`
by `hidden = 0` before a test of `hidden`, the same behaviour. Three mutants of a review that extended the reserved names in
the JS verifier (`_sd_alg`, every `_sd*` prefix, `..`) lived until six control packs of `test_ap2_sd_rules.py` pinned the
accepted side of the rule in both verifiers; a seventh pins a disclosed `_sd_alg` beside a plain one in a nested object.

**Known, not fixed in 1.7.0** (the same on 1.6.0; measured 2026-10-29 on Python 3.9, 3.11 and 3.13). For a token whose
disclosures nest one inside another, `build_evidence` and the `build` command write a pack that `verify` then refuses as
`json_too_deep` (SPEC §3.1, nesting deeper than 512) when the chain is 510 to 988 disclosures deep (510 to 990 on Python
3.13); from 989 (991 on Python 3.13) `build_evidence` raises `RecursionError`, and the `build` command exits 1 with a
traceback and writes no file. `verify` answers with a verdict, not a traceback: a file nested deeper than 512 is refused
as `json_too_deep`, and a chain of disclosures inside a token that the file itself does not nest, measured at 1000, 1500
and 20000 disclosures, makes the artifact invalid with the error `RecursionError: maximum recursion depth exceeded`. The
library will bound the depth of what it resolves and `build` will refuse what `verify` refuses. Fixed in 1.7.1 (above).

## 1.6.0 — 2026-10-18 — one closed field per question: admission, states, policy

A relying party (a dispute provider, an auditor) used to read the verdict off twelve booleans and their combinations, and
several combinations meant two things: a refusal had `digest_ok: false` like a tampered pack; a producer signature that
could not be checked (`SKIP`) looked like one that failed; `null` meant "nothing claimed" in one field and "not checked
here" in another; exit 74 meant both "a check could not run here" and "the receipt was not written". 1.6.0 adds, in both
verifiers, one closed field per question (SPEC §6.9), defined in this SPEC with the immutable identifier
`ap2-evidence-pack/states-1` and aligned with draft-krausz-verification-state-03 §3.1, §3.3, §5.4.2 (work in progress).
The twelve fields of §6 keep their meaning.

**Not additive** (a verifier, a reader or a runner of 1.5.x sees these differences):

1. **An unknown key inside `artifacts[i]`, its `key`, `kb_jwt` or `verified_at_build`, or inside a
   `producer_signatures.signatures[i]` entry is a refusal** (`refusal_class: unknown_member`, SPEC §9.1), as in every other
   object of §9.1. 1.4.0–1.5.4 made it an artifact error or a FAIL entry, which the twelve fields showed as an altered
   artifact or a failed signature. The twelve fields of two vectors change (measured on the reference, 2026-10-18):
   `unknown_key_artifact` — `digest_ok` and `policy_ok` true → false; `unknown_key_producer_entry` — `digest_ok`,
   `bindings_ok`, `policy_ok` true → false, `producer_present` true → false, `producer_ok` false → null. (The design of
   this release listed the other changes but not `policy_ok`: a refusal receipt has `policy_ok: false`.) `valid` changes on no pack: such a pack was never
   valid. The exit code (1) changes in one branch only: under `--tsa-cert` or `--trust-anchor` on a machine where openssl
   cannot run, 1.5.x reached that check first and exited 74 with no receipt; 1.6.0 refuses before any check runs (exit 1,
   a refusal receipt) — measured 2026-10-18 with an openssl that cannot be started. A 29/29 conformance to 1.5.x is not conformance to 1.6.0.
   Only the unknown-key rule moves; a wrong type or a missing key stays an artifact error / FAIL entry, and the objects
   of §9.2 keep their standard's rule (`header_param_ignored`, `key_jwk_member_ignored` stay valid; an unknown `crit`
   stays the artifact's error).
2. **Exit 74 for a check that could not be run here comes with the complete receipt** (SPEC §6.10): openssl that cannot be
   started, is killed by a signal (1.5.x: `tsa_verified: false`, exit 1 under `--require-anchor`) or does not answer, or
   temporary files openssl needs that cannot be written, under `--tsa-cert` or
   `--trust-anchor`. 1.5.2–1.5.4 wrote no receipt; now stdout holds the receipt (that subject
   `not_evaluated/instrument_failure`, the others evaluated) and stderr one line `check not run here: …`. A receipt that
   cannot be written stays 74 with `receipt not written: …` and no complete JSON: the reader tells the two apart by the
   receipt. The library still raises `Ap2WriteError`, now carrying the receipt in `.receipt`. openssl ABSENT is unchanged
   (exit by `valid`, the field `null`; the subject says `instrument_failure`).
3. **The JS verifier refuses `--trust-anchor`** (exit 2, usage): it cannot validate x5c chains, and 1.1.0–1.5.4 accepted the
   flag and did nothing with it (`chain_verified: null`). Under `--tsa-cert` it states `time_anchor`
   `not_evaluated/instrument_failure` (it counted no anchor before too: fail-closed, now named).
4. **The expected files** carry a required `states` block and may carry the policy keys `trust_set_complete`, `tsa_cert`,
   `trust_anchor` (SPEC §7); a 1.5.x runner stops on them (closed format, exit 2). `requires_backend` is on 21 vectors (12
   in 1.5.4): `digest_mismatch` and the three `producer_*_fails_*` vectors, whose `states` block depends on the ML-DSA-65
   backend, and five of the new vectors — measured with `make_vectors_154.py --declare-backend`.
5. **A `--tsa-cert` or `--trust-anchor` file that is not a readable regular file is a usage error** (exit 2, no receipt;
   both verifiers for `--tsa-cert`). 1.5.4 handed it to openssl and reported the anchor as not TSA-verified and the
   chain as not validated, which 1.6.0 would have named `tsa_invalid` / `chain_unresolved`: statements about the pack
   for a file the relying party never supplied (measured 2026-10-18: `--tsa-cert /nonexistent.pem` on `anchor_valid`).

**Added:**

- `admission` (`admitted` / `refused`) with `refusal_class` (`format_unsupported`, `unknown_member`, `malformed`);
  `states_vocabulary`; `states` — five subjects (`sealed_content`, `holder_binding`, `time_anchor`, `producer_signature`,
  `issuer_identity`), each `{state, reasons, detail?}` with the precedence contradicted > not_evaluated/instrument_failure
  > other not_evaluated > verified; `policy` — `{met, unmet}`. A refused pack has `states` and `policy` `null`.
- `producer_signatures.ok` is always present (`null` without a producer block, and on every refusal): the 1.5.4 reference
  wrote no such key on 12 of the 29 vectors (measured 2026-10-18, no policy flags).
- `--trust-set-complete` / `trust_set_complete=True` (both verifiers): the pinned set is declared complete; a
  `key_unresolved` producer key then also puts `trust_set_complete` in `policy.unmet`. Never a failed signature; `valid`
  unchanged.
- 13 vectors, one per cell of the §6.9 table the others did not reach (`make_vectors_160.py`, whose `states` blocks are
  written by hand from the table and checked against the reference with `--check`: 0 differences), and the `states`
  block of the 29 earlier vectors (`--states`, from the reference, reviewed one by one in the release report).
- `verifiers/states_controls.py` and `test_ap2_states.py`: the pre-registered controls of the design, generative over the
  schema-mutant corpus under four pinned-set inputs — no `contradicted` without a check that ran and failed, no `verified`
  over a check that did not run, the `valid` equation of §6.9, pinned sets that never create or remove a contradiction —
  22 967 receipts, 0 violations; each of six deliberately broken rules turns it red. On the same 22 967 inputs `valid`
  equals the 1.5.4 verifier's on every one (`--old`; `trust_set_complete` is not passed to 1.5.4, and no input of the
  bench sets it).
- SPEC §10 (informative): reading a receipt as a relying party, with the mapping of the 1.6.0 fields to ACP SEP #303
  §7.4a at commit 6710a3a and an informative mapping to draft-xg-payment-dispute-profile-01.

**Third-verifier bench (`verifiers/sdk_crosscheck.py`), found by the first CI run of 1.6.0 (run 39135564764, red).**
Two causes, both in the bench. (1) The unknown-key rule of SPEC §9.1 for `artifacts[i]` moved from the artifact's own
`error` to a refusal of the whole pack (`unknown_member`, `artifacts: []`); the bench read the artifact's `error`, so
controls 4 and 7 saw "no error", and the one pack of the corpus with such a key (the vector `unknown_key_artifact.json`) left the
comparison as "refused before the mandate layer". `artifact_layer_view` now maps that refusal back onto each artifact that carries the key (the others are verified
with those keys removed) and `token_layer_view` looks underneath as before; with that step removed controls 4 and 7 go red
again (measured). (2) The new `holder_key_unknown` vector: we accept with `holder_binding` `not_evaluated`, the third stack,
asked with the KB-JWT's `aud`/`nonce`, raises "No holder public key in SD-JWT". RFC 9901 §7.3 step 1 and §9.5 leave
whether key binding is required to the verifier's policy, and step 5 applies only when it is: not a defect of this format,
which keeps SPEC §6 step 2. The bench gains `DECLARED_WE_ACCEPT`, a declaration in that direction valid only while every
condition holds on the artifact (the third stack's reason, our KB-JWT present and `verified: null`, no `cnf.jwk`), and a
control 8 whose five variants must each stay a disagreement; with the conditions reduced to the name, four of them go
red (measured). A control 9 holds the refusal mapping on two entries with unknown keys and on a refusal that survives
the removal of those keys; the summary line, which still printed "none in the direction 'we accept, a third
implementation refuses'" beside the declared case, now says "none undeclared" and counts the declared one apart. Re-measured 2026-10-18 (AP2 SDK `e1ea56db72a6`, `sd-jwt` 0.10.4, Python 3.11): 160 packs, 177 artifacts
compared, 122 claim-sets, 0 undeclared disagreements, controls green, seeded divergence reported with exit 1.

**Found by the bench before release:** the first draft of the derivation stated `sealed_content: verified` on packs whose
KB-JWT failed, where §6 step 3 sets `bindings_ok: false` without recomputing the binding set — `verified` over a check that
had not run (89 receipts). The binding set is now recomputed for the state whenever every artifact's signature and claims
verified. The pre-registered equation for `valid` (every subject, no `SKIP` term) does not hold on two vectors and is
corrected in SPEC §6.9: `issuer_x5c_chain_broken` (a chain never decided `valid`) and `producer_backend_missing` (a `SKIP`
entry makes the block not `ok` with no check failed).

Measured on 2026-10-18 (Python 3.11.2, cryptography 50.0.1, OpenSSL 3.0.22, Node 22.23.2): conformance 42/42 (reference),
36/42 + 6 SKIP (JS: the six vectors whose `requires` lists openssl — the five under `tsa_cert` / `trust_anchor` and
`anchor_invalid`, which the differential oracle still runs in both verifiers); differential oracle 185 cases, 0 disagreements, 12 declared; schema
mutants (full) 23 486 mutations, 0 unmet, 0 disagreements on 23 545 files.

## 1.5.4 — 2026-10-18 — a producer block that does not verify states no trust and no post-quantum protection

Points 2–5 below come from an independent clean-room verifier by @Tetsurohhori (aos-standard/catalog 556b982), written
from the SPEC text, which agreed with the 26 vectors of 1.5.3 and named the choices the text had left to its reader —
points 2, 3 and 4 are three of them; point 5 is what that verifier does with `pq_protected` (read in its code, not named
by it); point 1 from the measurement of the same verifier on a host whose OpenSSL has no ML-DSA-65.

1. **`requires_backend` (SPEC §7).** On a host with OpenSSL 3.0.22 that verifier agreed on 14 of the 26 vectors of 1.5.3
   (measured 2026-10-18): the other 12 are exactly the vectors whose verdict needs an ML-DSA-65 signature checked, and
   nothing in their `.expected.json` said so, so a verifier without the backend saw disagreements where the SPEC
   (§6 step 6) asks for SKIP. Those 12 now carry `"requires_backend": ["ml-dsa-65"]`. Which 12 is measured, not chosen:
   the reference run on every vector with and without its backend (`make_vectors_154.py --declare-backend`;
   `test_requires_backend_is_the_measured_dependence` repeats it). `run_ap2_conformance.py` counts them SKIP when the
   backend is absent (without it: 17 PASS, 12 SKIP, conformant) and reads the expected files as a closed format: an
   unknown key, policy key, report key or backend name, a policy value of the wrong type, a file that is not UTF-8 JSON
   or repeats a key, and a pack without its expected file (or the reverse) are errors of the vector set, exit 2, never
   ignored and never a verifier's FAIL. The key is
   new rather than a value of `requires`, which runners — ours and that verifier's — read as names of executables: a
   1.5.3 runner ignores `requires_backend`, and the same verifier's runner, unchanged, gives 17/29 on the OpenSSL 3.0
   host (12 disagreements, as before) and, with a two-line backend clause, 17 agree and 12 SKIP.
2. **Order in an `anchors` entry (SPEC §3.3).** For an entry with an undefined mechanism, the refusal naming the
   mechanism comes before the §9.1 scan of that mechanism's keys (there is no key list for an undefined mechanism).
   Both verifiers already did this; the vector `anchors_unknown_mechanism` pins it (with the two checks swapped in a
   copy of the 1.5.3 reference, it is the one vector that fails). Text only.
3. **`bindings_ok` (SPEC §6 step 3)** is `false` when any artifact fails, whatever `bindings` holds, `[]` included.
   Both verifiers already did this; `header_crit_unknown` and `kb_jwt_typ_missing` (`bindings: []`) pin it (with the
   rule removed from a copy of the 1.5.3 Python and JS verifiers, both vectors fail in each). Text only.
4. **`producer_trusted` on a block that is not `ok` (SPEC §5)** is `null`, pinned set given or not: a block that did not
   verify carries no trust statement. 1.5.3 (measured on the reference) reported `true` when every key was pinned and
   the block was not `ok` because an entry failed or `scheme` did not match the entries; `false` when a key was not
   pinned, when an entry was SKIP (an unknown `sig_alg`, or the ML-DSA-65 entry on a verifier without that backend, where
   1.5.4 turns `false` into `null` on every pinned hybrid pack, `valid_signed` included, `valid` `false` in both) or when the
   block held no entry. Vector `producer_mldsa_fails_pinned`.
5. **`pq_protected` on a block that is not `ok` (SPEC §5)** is `false`. 1.5.3 reported `true` whenever the block held a
   valid ML-DSA-65 signature whose key was pinned (or no pinned set was given), whatever made the block not `ok` — a failing classical entry, a `scheme` that did
   not match the entries, a SKIP entry (measured on the reference); and where `producer_trusted` was also `true` (every key
   pinned, the block failing through an entry or its `scheme`) `require_pq` was met and `policy_ok` was `true`.
   Vectors `producer_classical_fails_pinned` (pinned, `require_pq`) and `producer_classical_fails_unpinned`.

**Points 4 and 5 change field values only on packs that were already not `valid`**: a producer block that is not `ok`
makes the pack not `valid` (§6 step 8) in 1.5.3 as in 1.5.4, and `valid` is unchanged on every case measured. The
fields that change are `producer_trusted`, `pq_protected` and, under `require_pq`, `policy_ok`. Measured: with an ML-DSA-65
backend the 1.5.3 verifiers (Python and JS) disagree with the three new vectors (0/3 each; the 1.5.3 reference without
the backend agrees with `producer_classical_fails_unpinned` and reports `false`, not `true`, on the other two); the differential oracle with the 1.5.3 JS
verifier against the 1.5.4 reference reports 10 of 172 cases — the three vectors and seven hostile producer blocks — and
`valid` is `false` in both on all ten. `verify_producer_block` (`pqcrypto/sigsuite.py`, shipped as `ap2_pqcrypto/sigsuite.py`) returns the same keys;
callers that read its `trusted`/`pq_protected` on a block that is not `ok` see `None`/`False`.

Vector set: 29 (7 ACCEPT, 22 REJECT). The three new vectors are derived from `valid_signed.json` by changing one byte
of one producer signature and regenerate byte for byte (`make_vectors_154.py`); none of them needs an ML-DSA-65
backend under 1.5.4 (measured: they pass with and without it).

## 1.5.3 — 2026-10-17 — `stamp` that cannot start openssl is exit 74

- `stamp` asks openssl for the RFC 3161 query before it contacts the TSA. Measured on 1.5.2 (`9a85db5`, Python 3.11.2)
  under `RLIMIT_NPROC` 1, where `fork` is refused: `stamp` exited 1, the code of a refusal, with
  `{"error": "no anchor obtained: BlockingIOError: [Errno 11] Resource temporarily unavailable"}`; the pack was left
  unchanged. Nothing was decided about the pack or the TSA: the query was never made here. In 1.5.3 that openssl, and one
  that gives no answer within the timeout, go through the same path as the checks of `verify` (1.5.2): exit 74, one
  line on stderr, `receipt not written: cannot run openssl here: BlockingIOError: Resource temporarily unavailable: not
  stamped`, nothing on stdout, the pack unchanged. A TSA that answers with no token for this digest, or that cannot be
  reached, is still a refusal, exit 1, as are an openssl absent from the PATH and one that exits with an error for the
  query (as in 1.5.2). `build` with `--tsa` is unchanged: it writes the pack and records the reason as the unanchored
  note, whose text is now `Ap2WriteError: cannot run openssl here: …`, as is the note of a further `--tsa` in
  `anchors_failed`. The README's Versioning section reserves a change of exit codes for 2.0, with the one exception made
  in 1.5.2 and declared limited to it; 1.5.3 extends that exception to this case, and the section now says so. Test:
  `test_stamp_whose_openssl_cannot_be_started_is_74_and_the_pack_is_unchanged`, which fails on 1.5.2 (exit 1), with
  `build` given two `--tsa` and a TSA that cannot be reached in it.

### Known limitations

- A run under a file size limit can leave Python's own bytecode cache cut (measured 2026-10-13 on 1.5.2,
  `9a85db5`). CPython 3.9 and 3.11 write each `.pyc` with one raw write: from a copy without `__pycache__`, one run
  under a limit smaller than a `.pyc` left it cut — `python3 ap2_evidence.py verify` cut `pqcrypto/sigsuite`'s
  (13 628 bytes on 3.9.25, cut under limits of 1 to 4 KiB, whole under 16 KiB; 25 347 bytes on 3.11.2, cut under
  16 KiB too), and `python -m ap2_evidence` also cut `ap2_evidence`'s own (81 795 and 144 498 bytes) — and every
  later run exited 1 with `EOFError: marshal data too short`. The failure is loud — no verdict and no exit code of
  a verdict comes from a cut file — and lasts until `__pycache__` (and `pqcrypto/__pycache__`) is removed, or is
  avoided with `python -B` or `PYTHONDONTWRITEBYTECODE=1`. Python 3.13.15 wrote no cut file in the same runs; a cut
  file put there stops it as well. A wheel installed with pip's default settings has its `.pyc` compiled at install
  time.

## 1.5.2 — 2026-10-13 — a receipt that was not written is exit 74

Both CLIs computed the outcome, wrote the receipt to stdout and exited with the verdict's code without checking that the
write had succeeded. Measured on 1.5.1 with real processes (Linux; Python 3.11.2, and 3.9.25 / 3.13.15 where named; Node
22.23.2), `verify` on `anchor_valid.json`, `digest_mismatch.json` and a valid pack whose receipt is 84 620 bytes (84 432
from the JS verifier):
- stdout on `/dev/full` or on a pipe whose reader has gone: the JS verifier exited 0 or 1 with nothing on stderr; the
  Python CLI exited 120 for the two small receipts (the interpreter's own final flush, "Exception ignored", a code no
  contract names) and 1 with a traceback for the large one, a valid pack.
- stdout closed (`>&-`): the Python CLI exited 0 or 1 with nothing on stderr, and `build` and `stamp` exited 0.
- stdout on a regular file that stops growing (`ulimit -f 4`): with the large receipt the JS verifier wrote 4 096 bytes
  of the 84 432 and exited 0, the Python CLI exited 1 with a traceback. Appended to a file already holding 1 000 bytes
  under a 1 024-byte limit, both took 24 bytes: JS exited with the verdict's 0 or 1; Python exited 120 for the small
  receipts, and 1 with a traceback for the large one and for all three under `-u`.
- stdout a non-blocking pipe read 1 s late: the Python CLI exited 1 with a traceback for the large receipt, and under
  `-u` / `PYTHONUNBUFFERED=1` exited 0 with 65 536 bytes of the 84 620 in the pipe; the same pipe already full at start:
  120 for the small receipts, and under `-u` the verdict's 0 or 1 with nothing written.
- stderr on `/dev/full`, or a non-blocking pipe that is full: a usage error and a refusal of `build` or `stamp` exited
  120 in the Python CLI; the JS usage line was lost with exit 2. stderr closed (`2>&-`): the Python usage and refusal
  text went to stdout: usage exited 1 on Python 3.9 and 3.11, 2 on 3.13; a refusal exited 1 (3.11).
- `build` into a path it could not write: a traceback, exit 1 (the "not valid" code). `build` over an existing pack
  under `ulimit -f 2`: the 5 891-byte pack was left at 2 048 bytes and no longer verified. `stamp` into a directory it
  could not write: exit 1 with its refusal.
- with no writable temporary file (`ulimit -f 0`): `verify --tsa-cert` on a valid pack and `stamp` raised a traceback
  (exit 1); `verify --trust-anchor` reported a valid pack "not valid", exit 1. With the file
  openssl reads cut at 100 bytes, `verify --tsa-cert --require-anchor` exited 1, "not valid".
- with openssl unable to start (`fork` refused under `RLIMIT_NPROC` 1): `verify --tsa-cert --require-anchor` on a
  valid pack gave `"tsa_verified": false`, `"valid": false`, exit 1; `--tsa-cert` alone exit 0 with `"tsa_verified":
  false`; `--trust-anchor` exit 0 with `"chain_verified": false`. With an openssl that answers after 20 s (the limit is
  15 s) `--tsa-cert` and `--trust-anchor` gave the same two `false` fields, exit 0.
- `main()` called in process after the caller wrote text that was still in `sys.stdout`'s buffer, stdout a full
  non-blocking pipe: exit 120.

Now:
- The receipt is written and flushed before the exit code is chosen. Python writes the bytes its stdout text layer
  would write (its encoding and error handler, a byte order mark only where that layer writes one as the first thing
  written) to the byte stream below it, in a loop that checks every count, so a short write under `-u` continues and
  the next failure is seen; text the caller left in the buffer goes first. Node sets the code in the write's callback
  and `error` event, and writes to a regular file synchronously in a loop to the last byte.
- A receipt that does not reach stdout whole exits 74 (EX_IOERR in sysexits.h) whatever the outcome, with one line
  `receipt not written: <reason>` on stderr; if stderr fails too, the exit is still 74. Bytes a pipe has taken count as
  written: a reader that closes after that (`| head -c 100` on a small receipt) is not seen.
- A stdout or stderr that is a non-blocking pipe and full is waited for, as a blocking write waits (Python in `select`;
  Node retries `EAGAIN` after a pause of 1 to 50 ms), never reported as lost.
- A refusal (1) or a usage message (2) that stderr does not take is 74, and stdout stays empty; with a working stderr
  they keep 1 and 2 in every stdout mode.
- `build` and `sign_evidence` write the pack, and `pqcrypto.sigsuite.ProducerIdentity.save` the key file, to a new file
  in the same directory with an unpredictable name created exclusively (`O_EXCL`: a file, FIFO or symlink already at
  that name is neither written, followed nor waited on), flushed, fsync'd and closed, then renamed onto the path; on a
  failure the temporary file is removed and what was at the path stays as it was. The pack keeps the mode of the pack it
  replaces (0666 less the umask for a new one); the key file is 0600, also when it replaces one (1.5.1 kept an existing
  file's mode, 0644 included, and a failed save left a 223-byte key file at 100 bytes, no longer loadable); a key file
  this process may not write (mode 0400) is refused with `PermissionError` and left as it was, as in 1.5.1. A symlink is
  followed and stays a link; a path that is not a regular file (`/dev/stdout`, a FIFO) is written directly, as before.
  One change of behaviour: an existing, writable pack in a directory this process cannot write was rewritten in place
  (exit 0) and is now 74, since no temporary file can be made there. A directory as the pack path is refused before any
  TSA is asked. `build` or `stamp` that cannot write the pack exits 74; after a `stamp` that exits 74, `cannot write the
  stamped pack … not stamped` leaves the pack unchanged, any other reason means the pack holds the new anchor and only
  the receipt was lost.
- A check asked for that cannot be run on this machine is 74, never a verdict: `verify --tsa-cert` and `--trust-anchor`
  when the files openssl reads cannot be written (`cannot write a temporary file for openssl: <reason>`), or openssl
  cannot be started or gives no answer within its time limit (`cannot run openssl here: <reason>`); `verify_evidence`
  raises `Ap2WriteError` there. openssl absent is unchanged: the field is `null` (not measured) and `--require-anchor` /
  `--min-anchors` do not count that anchor (exit 1 when the policy needs it). The TSA query of `build --tsa` and
  `stamp` is read from openssl's stdout, with no temporary file.

Exit codes 0, 1 and 2 keep their meaning; the 1.5.1 entry below says "the exit codes are unchanged" about 1.5.1. The
versioning rule reserves a change of exit codes for 2.0: 74 is the one exception, made here and named in the README's
Versioning section. Receipts written to a regular file are byte for byte those of 1.5.1: `verify` on the 52 JSON files
under the 1.5.1 tree's `spec/` and on a valid pack with an 84 620-byte receipt, Python buffered and unbuffered and Node
22, gave the same exit code, stdout and stderr in 159 of 159 runs.

Limits, declared: with stdout or stderr closed (`>&-`, `2>&-`) Node reopens the descriptor on `/dev/null`, so the JS
verifier's write succeeds and it exits with the verdict's 0/1 (2 for usage); the Python CLI exits 74 there. In process,
after text the caller wrote to a `utf-8-sig` pipe, the receipt carries a second byte order mark (the command line never
does: one receipt per process; measured on Python 3.9, 3.11 and 3.13). All of this is measured on Linux only: on Windows
Python's `select` waits on sockets only, so a full non-blocking pipe there would be 74; Windows and macOS are not
measured.

`test_receipt_not_written.py` (54 tests) runs both CLIs in child processes with real descriptors: a regular file (the
control), `/dev/full`, a pipe whose reader has gone, fd 1 or 2 closed before exec, `RLIMIT_FSIZE`, a non-blocking pipe
already full at start (on stdout and on stderr, with a CPU window a spin cannot pass), `-u`, six encodings against
Python's own text layer, a pack path that cannot be written, an earlier pack and key file left intact, the temporary
name drawn onto a planted file, FIFO and symlink, `RLIMIT_FSIZE` and `RLIMIT_NPROC` under the openssl checks, openssl
gone since `which` and openssl without an answer, a write that takes 0 bytes and an fsync that fails (an `LD_PRELOAD`
shim, skipped without a C compiler), a read-only key file, and `main()` in process. One existing test changes with the
code: `test_ap2_anchors.py` expected exit 1 for `stamp` into a directory it cannot write and now expects 74 (still "not
stamped" on stderr, no traceback). Verdicts, vectors and digests are unchanged. `Ap2WriteError`, raised by
`build_evidence`, `add_anchor` and `verify_evidence` as above, is both an `Ap2EvidenceError` and an `OSError`
(`build_evidence` raised an `OSError` there before; `add_anchor` an `Ap2EvidenceError`). Against the 1.5.1 files the
test file reports 79 failures and errors (subtests included) in 38 of its 54 tests; on 1.5.2 none, on Python 3.9.25,
3.11.2 and 3.13.15. Of 75 mutants of the lines this release adds or changes, it kills 74 (Python 3.11.2, Node 22).
Alive: the JS write without its callback but with its `error` listener, equivalent here: Node reports the failed write
through the event too, and the two gave the same exit code, stdout and stderr in 42 runs (3 packs × 7 stdout modes × 2
stderr modes), where the write without callback and without listener differed in 12.

## 1.5.1 — 2026-10-12 — the JS receipt reaches a pipe whole

The JS verifier called `process.exit()` right after printing the receipt. On a pipe, Node drops what it has not yet
written: an evidence file with a 100 000-character unknown key gave 65 536 bytes of broken JSON on `node ap2-verify.mjs
… | cat` (measured on 1.5.0, Linux, whose pipe buffer is 64 KiB; the receipt is 100 477 bytes), and a valid pack whose
receipt passed 64 KiB exited 0 with a receipt cut the same way. It now sets `process.exitCode` and returns, so the receipt
is written whole; the exit codes are unchanged (0 valid, 1 not valid, 2 usage). `test_js_receipt_pipe.py` writes the
receipt into a real pipe whose reader starts late and reads the verifier's own exit code: an invalid and a valid receipt
over 64 KiB, two small ones and two usage errors. It fails on 1.5.0, and on each of eight mutants of the changed line (the
exit code left at 0, forced to 0 or 1, inverted; `process.exit()` restored, or called after the assignment, on the next
tick or on `setImmediate`). Verdicts, vectors and digests are unchanged; the Python reference was not affected. The JS
verifier is not in the wheel or the sdist: the Python code they ship differs from 1.5.0 only in the `add_anchor`
docstring corrected after the 1.5.0 release.

**Text corrected.** The README's versioning paragraph gave the CLI exit codes as "0 valid, 1 otherwise"; a usage error
exits 2, in both verifiers (the Python CLI already did in 1.0.0).

## 1.5.0 — 2026-10-11 — more than one time anchor: `anchors` (SPEC §3.3)

**Text corrected after the release (2026-10-11, no code change).** The README and the `add_anchor` docstring said `stamp` adds "a
renewal before the first TSA's certificate ages out", and the SPEC §3.3 introduction listed "a renewal token" among the
mechanisms a pack can carry. Neither holds: each token commits to the pack's digest, not to the anchors already there, so
a token added later proves existence from its own time only — not a renewal in the sense of RFC 4998. And "a failing one
fails the pack" (this entry) and "a claimed anchor that fails rejects the pack" (README) were true for a token whose
binding fails, not for one whose TSA signature does not verify under `--tsa-cert`: that one is not counted, which can
fail the pack only through a `--min-anchors` / `require_anchor` policy. Behaviour, vectors and digests are unchanged.

**Why.** One RFC 3161 token depends on one TSA key, which ages. Measured on 1.3.0 and stated in the AP2 #338 discussion:
the format could not carry a second commitment to the same digest — a new top-level key changes the digest, and inside
`rfc3161_timestamp` it was silently ignored (1.3.0) or refused (1.4.x).

**The rule, written first (SPEC §3.3, §9.1, revision 1.5.0).** `anchors` is an optional, non-empty top-level list OUTSIDE the
digest (§3 now excludes four keys; no 1.0–1.4 pack carries it, so no earlier digest changes). Each entry is a closed object
naming its `mechanism`; this revision defines `rfc3161` (`tsr_b64`, `tsa_url`, `note`). An undefined mechanism, an unknown
key or an empty list is a refusal that names it. Every entry is checked like the `rfc3161_timestamp` token; one whose
binding fails fails the pack (one whose TSA signature does not verify under `--tsa-cert` is not counted, as for the
block). `anchors_verified` — the number of DISTINCT anchors (a different signed TSTInfo) that verify (and, under
`--tsa-cert`, are TSA-verified), the block's token included — is a twelfth normative field; `min_anchors` / `--min-anchors N` is the
relying party's policy (`require_anchor` alone is 1). `rfc3161_claimed`/`rfc3161_verified` aggregate over the block and the
entries; on a pack without `anchors` both are what 1.4.x reports. The x5c chain is validated at the EARLIEST `gen_time`
among the TSA-verified anchors. Declared: two tokens of the same TSA count as two anchors (they share its key).

**Both verifiers** (`ap2_evidence.py`, `verifiers/js/ap2-verify.mjs`): the rule above, the same refusal texts, `anchors`
(one result per entry) and `anchors_verified` in the receipt, `--min-anchors` with one grammar (ASCII digits, 1 to 999999,
no leading zero); `min_anchors` / `minAnchors` at the API is an integer ≥ 1 or an error, never a weaker policy.
The JS verifier cannot verify a TSA signature (no openssl), so under `--tsa-cert` it counts no anchor — declared, as for
`rfc3161_timestamp` since 1.1.0.

**Builder.** `build --tsa` may repeat (the first TSA stays in `rfc3161_timestamp`, so a pack built with one TSA is still read
by 1.4.x; the others go to `anchors`; a further TSA that gives no token is listed in the result, `anchors_failed`, and not
written; when the first one gives none, `rfc3161_timestamp` is `anchored: false` with its note, as in 1.4.x).
`stamp <pack> --tsa URL` (one `--tsa` per run) / `add_anchor()` adds an anchor to an existing pack after checking that the
sealed content matches its digest; the digest and the producer signatures do not change; the file is written through a
fresh temporary file in the same directory and renamed, keeping its mode, under a lock on that directory (POSIX), so
concurrent stamps of one pack keep every anchor; a failure leaves the pack as it was.

**Vectors** (`make_vectors_anchors.py`, a second probe TSA whose certificate ships as `anchor_probe_tsa2.crt`): two ACCEPTs
(`anchors_two_valid`, `anchors_only`) and seven REJECTs (`anchors_copied_token`, `anchors_min_not_met`,
`anchors_entry_garbage`, `anchors_entry_wrong_digest`, `anchors_unknown_mechanism`, `anchors_unknown_key`,
`anchors_empty`); 26 vectors, conformant 26/26 in both verifiers. Every `expected.json` carries `anchors_verified`. The
three refusals carry `report.refused`, the exact text: the 1.4.1 verifiers refuse these packs too, for another reason
(`top level: unknown key "anchors"`), and a normative block of `valid: false` alone would have let that pass.

**Measured 2026-10-11.** Differential oracle 169 cases, 0 disagreements, 6 declared (the two new ones: `anchors_two_valid`
under `--tsa-cert`, which only the reference checks); it now also compares `anchors_verified`, each anchor's facts and the
refusal text where §9.1/§3.3 fix it (elsewhere the two verifiers word parse refusals differently, same verdict — 9 files).
`schema_mutants.py --full`: 16 503 mutations from 37 sources, each with its SPEC class in both verifiers, 0 disagreements on
16 540 files; against the 1.4.1 verifiers the same corpus leaves 788 (Python) and 689 (JS) mutations without their class —
all from `anchors_only` and `anchors_two_valid`: 1.4.1 refuses the `anchors` key, and 444 Python runs stop at a `TypeError`
(no `min_anchors` in the 1.4.1 API); that shows the bench reaches the new sources, not that it judges the §3.3 rules.
Nine mutants of the new code (a copied token counted twice, a failing anchor ignored, an unknown mechanism skipped,
`anchors` inside the digest, `min_anchors` ignored, an empty list accepted, an unknown entry key accepted, the block's token
not counted, `--tsa-cert` ignored in the count): 9/9 killed. `sdk_crosscheck.py --hostile` against the AP2 SDK at
`e1ea56db72a6`: 154 artifacts, 0 disagreements. `test_ap2_anchors.py` runs `stamp` and `build --tsa` against a
real local TSA (openssl `ts -reply`) and the `--min-anchors` grammar in both verifiers.

**Review (before release).** A copied token re-wrapped — a byte after the TimeStampResp, a status string, a longer length —
still verified under `--tsa-cert` (openssl accepts the wrapper) and counted as a SECOND anchor: `--min-anchors 2 --tsa-cert`
passed on one timestamp. The identity of an anchor is now the TSTInfo the TSA signed (SPEC §3.3), in both verifiers.
`stamp` wrote through a fixed temporary name (a symlink planted there was written through), reset the pack's mode to
the umask (0600 became 0644), lost anchors under concurrent stamps while reporting success, and dropped the first of two
`--tsa` in silence; `min_anchors` at the API accepted 0, NaN or a string. Tests pin each one, and the cases the suite
did not reach: an aggregate with a failing entry beside a good one, the earliest-`gen_time` rule (a leaf that expires
between two real tokens), the exact texts of the entry refusals. `test_ap2_anchors.py`: 25 tests.

**Fixed on the way.** `schema_mutants.py` and the oracle recomputed the digest over a hard-coded list of three excluded keys
(now the SPEC's four); the JS conformance test passed its options through `**_`, which would have swallowed `min_anchors`
silently (now explicit); `run_ap2_conformance.py` read `report.ignored` without checking that it was there.

**Not covered.** Only `rfc3161` is defined: an OpenTimestamps proof or an RFC 4998 renewal chain would be a new revision.
The "earliest TSA-verified `gen_time`" rule for x5c validation is not pinned by a vector (it needs a chained x5c and two
TSAs); `test_ap2_anchors.py` pins it with two local TSAs. A pack that carries `anchors` is refused by every 1.4.x verifier.

## 1.4.1 — 2026-10-11 — a signature entry's FAIL names the key; the same key named in both verifiers

**What 1.4.0 said and did not do (measured 2026-10-11 on the 1.4.0 release).** The 1.4.0 entry below said that a key
outside a closed object is "a refusal, an artifact error or a FAIL entry that names the key". For a `signatures[i]` entry
that was not true: the entry was `status: FAIL` and the pack not valid, but its `note` read only "entry is not the closed
shape of SPEC §9.1", in both verifiers, without the key. The key was named in the anchor block, the producer block, the
binding entries, the top level and the artifact objects. And with several unknown keys in one object, one of them an
array index such as `"1"`, the two verifiers could name different keys: Python the first in file order, JS the first of
`Object.keys`, which puts array-index keys first. An entry whose `sig_alg` was absent or not a string was a FAIL entry
with no note at all, in both.

**Now, identically in `pqcrypto/sigsuite.py` and `verifiers/js/ap2-verify.mjs`:** the FAIL entry's `note` names the
unknown keys and the missing keys, each list sorted by Unicode code point (`…; unknown key(s) ["x"]; missing ["y"]`),
also when `sig_alg` is absent or not a string (an entry that is not an object has no keys and no note); and every
closed-object refusal names the first unknown key by code point (`ap2_evidence.py` and the JS verifier). SPEC §9.1 says
both (revision 1.4.1). Tests (`test_ap2_conformance.py`, class `TestSignatureEntryNamesTheKey`, four tests, all failing
on 1.4.0): a FAIL entry with an integer-like key, a non-BMP and a BMP key and a missing key gets the same note in both;
three missing keys are listed by code point in both, and in Python under six hash seeds; an entry without a string
`sig_alg` names its keys in both; an anchor block with several unknown keys is refused naming the same key in both, on
three key sets that together tell code-point order apart from file order, `Object.keys` order and UTF-16 order. Verdicts do not change:
every pack 1.4.0 refused or accepted, 1.4.1 refuses or accepts; only the text that names the key changes.

**Completing the 1.4.0 list of behaviour that moves for packs already in the field** (measured 2026-10-11 by building packs
with the 1.0.0–1.3.0 builders across their branches): besides what that entry lists, a KB-JWT whose `typ` is present
but not exactly `kb+jwt` (`"JWT"`, `"KB+JWT"`), a KB-JWT whose `iat`, `aud`, `nonce` or `sd_hash` has the wrong type
(`sd_hash` only without `cnf`: with `cnf` the builders already refused it), and a mandate or KB-JWT header carrying
`crit`, well-formed or not (RFC 7515 §4.1.11), make the artifact fail under 1.4.x. Packs built with 1.0.x stopped verifying already in 1.1.0, when `honest_scope` was pinned to the
canonical scope of the format (`honest_scope does not match`).

## 1.4.0 — 2026-10-11 — closed schema: a key the verifier does not understand is never silent

**The finding (2026-10-10, measured on 1.3.0 = `6b2c7cf`).** Following an outside reader's remark on the anchor block
(AP2 discussion #338), the two verifiers were given `valid_signed.json` with one key nobody had defined,
`additional_anchors`, written inside `rfc3161_timestamp`: both answered `valid: true` with nothing in the receipt. The
same silence held for a key inside `producer_signatures`, inside every `signatures[i]` entry, and — once sealed into the
digest — at the top level and inside an artifact entry; a KB-JWT without `typ: kb+jwt` and a signed header with a `crit`
naming an extension nobody understands were `valid: true` too (the six 1.4.0 REJECT vectors below, each `valid: true`
on 1.3.0, re-measured on the release commit). Every fuzzer of this repository varied the TYPES of known fields; none
ever added a key. Nothing in the specification said what to do with the unknown, so both implementations did the same
thing: nothing — and the differential oracle, which compares them with each other, had no way to see it.

**The rule, written first (SPEC §9).** Every object this format defines is a CLOSED schema — an exhaustive key list with
types — and a key outside it is a refusal, an artifact error or a FAIL entry that names the key (§9.1) [corrected in 1.4.1: in 1.4.0 a
signature entry's FAIL did not name the key; see 1.4.1]. Every object a
standard defines follows that standard's rule for the unknown and REPORTS what it ignored (§9.2): JOSE header parameters
(RFC 7515 §4, ignored; `crit`, RFC 7515 §4.1.11, the JWS is invalid — this format understands no extension), JWK members
(RFC 7517 §4), `cnf` members (RFC 7800 §3.1), KB-JWT claims (RFC 7519 §4; `typ: kb+jwt` and `iat`/`aud`/`nonce`/`sd_hash`
REQUIRED, RFC 9901 §4.3). The report is `artifacts[i].ignored`, one sorted list per slot, present only when non-empty.
The `evidence_format` string, the digest and the sealed scope are unchanged: 1.4.0 narrows what is accepted; every 1.0–1.3
conformance vector still verifies with the same normative block.

**What changed in both verifiers, identically** (`ap2_evidence.py`, `pqcrypto/sigsuite.py`, `verifiers/js/ap2-verify.mjs`):
- closed objects with the same three messages (`<object>: unknown key "x" (SPEC §9.1)`, `… must be <type> (SPEC §9.1)`,
  `…: missing <key> (SPEC §9.1)`): top level, `rfc3161_timestamp`, `producer_signatures`, `bindings[i]` (refusals);
  artifact entry, `key`, `kb_jwt`, `verified_at_build` (artifact error); `signatures[i]` (FAIL entry);
- the artifact's `header` copy must canonically equal the decoded protected header; `kb_jwt.present` must agree with the
  compact serialization; `verified_at_build` is exactly `{signature_ok: true, disclosures_ok: true}`;
- (review of 2026-10-11) the recorded KB values `verified`, `signature_ok`, `sd_hash_ok` and `claims_recorded_not_validated`,
  when present, must canonically equal what the verifier recomputes from the KB-JWT: on the first 1.4.0 build a key nobody
  defined inside `claims_recorded_not_validated`, or a recorded `aud`/`verified` the KB-JWT contradicts, still verified
  `valid: true` in both verifiers with nothing in the receipt (`test_ap2_closed_schema_gaps.py`);
- producer entries: `post_quantum` must be `true` iff `sig_alg` is `ml-dsa-65`; `scheme` is reconciled with the entries
  (`hybrid` = a classical AND an `ml-dsa-65` entry, `classical-only` = no `ml-dsa-65`) — measured on 1.3.0: `scheme:
  "hybrid"` over a lone Ed25519 signature was `producer_ok: true`; the receipt gains `producer_signatures.scheme_ok`;
- `crit` handling and the ignored-name report for the issuer header, its `jwk`, the snapshotted `key.jwk`, `cnf`,
  `cnf.jwk`, the KB-JWT header and payload; KB-JWT `typ` and the four REQUIRED claims checked (presence and type — the
  values stay recorded, not validated, as the sealed scope says);
- `build` refuses a header whose `crit` it does not understand (at the source, like a bad signature) and writes the
  anchor block's TSA as `tsa_url` (the vectors' spelling; `tsa` stays accepted as the 1.0–1.3 spelling, §9.1).
Behaviour that moves for packs already in the field: an anchor block, producer block or binding entry with a key outside
§9.1 is now refused; an empty producer block `{}` or one without `scheme`/`over`/`signatures` is a refusal (1.1.0 r1 made
it "present, not ok"); a KB-JWT without `typ`/`iat`/`aud`/`nonce`/`sd_hash` makes its artifact fail (the three KB-JWT test
fixtures of this repository lacked `iat` and were completed) [completed in 1.4.1: also a KB-JWT whose `typ` is not exactly
`kb+jwt` or whose `iat`, `aud`, `nonce` or `sd_hash` has the wrong type, and a mandate or KB-JWT header carrying `crit`; see
1.4.1].

**Conformance vectors 8 → 17** (`spec/vectors/ap2/`, generator `make_vectors_closed_schema.py`; the five derived from
`valid_signed` regenerate byte for byte, the four signed with fresh keys are frozen). ACCEPT: `header_param_ignored`,
`kb_jwt_valid` (the first KB-JWT vector of the set), `key_jwk_member_ignored` — each with a `report` block the runner
now compares. REJECT: `unknown_key_top_level`, `unknown_key_anchor_block` (the measured mutation), `unknown_key_producer_entry`,
`unknown_key_artifact`, `header_crit_unknown`, `kb_jwt_typ_missing`. Positive control on the 1.3.0 reference: exactly
those six are `valid: true` there; the eleven others give the same `valid` on both versions. Both verifiers: 17/17.

**Generative proof (`verifiers/schema_mutants.py`, CI: `test_ap2_schema_mutants.py`).** From every vector and from
freshly signed packs, every object of §9.1 and §9.2 is mutated at every level — unknown keys in eight spellings (ASCII,
non-ASCII, `__proto__`, `constructor`, empty, a control character, a case variant of a known key, a dotted name) with
values of every JSON type, every known key replaced by each hostile type and deleted, duplicate keys (textual), reversed
key order, `\u`-escaped key spellings, `crit` in eight shapes, KB-JWT `typ`/required claims, duplicate keys inside the
signed segments, eighteen out-of-grammar files — and each mutation's EXPECTED class is computed from the SPEC tables, never
from a verifier. Measured 2026-10-10: full corpus 12 818 mutations from 28 sources (quick subset in CI: 3 085) — on 1.4.0
every mutation got its class in both verifiers, 0 differential disagreements on 12 846 files; on the 1.3.0 verifiers, same
corpus, 9 825 (Python) / 9 827 (JS) mutations did NOT get their class and **8 186 passed silently in both** (`valid`
unchanged, nothing in the receipt), with 0 disagreements between the two — they agreed on every silent acceptance. The CI
test also keeps a built-in control: a copy of the reference with the top-level closure removed turns the bench red.
Positive control of the bench kept apart by design: one process loads one reference (`--py-root`/`--js`).

**Tests on the release commit** (Python 3.11.2, Node 22.23.2 / OpenSSL 3.5.7): `test_ap2_evidence.py` 30, `test_ap2_conformance.py`
27, `test_ap2_schema_mutants.py` 2 (new), `test_packaging.py` 6, `test_stamp_tsa_locale.py` 2, `pqcrypto/test_pqsig.py` 13
(one extended: scheme reconciliation and the closed entry), `pqcrypto/test_acvp_mldsa65.py` 1, `test_ap2_closed_schema_gaps.py` 5 (new on review:
listed optional keys with valid values change nothing, `present` flipped, a non-string in a list of strings, recorded KB values,
report order by code point — the cases the generative bench does not derive) — all OK; differential
oracle, ablation and type-fuzz figures in the README. The new tests remove their own temporary directories.

**Third-verifier bench (`verifiers/sdk_crosscheck.py`), adjusted to the closed schema.** Its interop control builds a
pack by hand around tokens the third stack issues; without the `header` copy §9.1 now requires, both interop cases were
refused (`artifact: missing header`), so the bench was red for a reason in the bench. It now writes the decoded protected
header, as `build` does. A refusal marked `(SPEC §9.1)` is not the end of the comparison: those checks run before the
token's own, so the bench rebuilds the artifact's closed objects as `build` writes them (`header` decoded from the token,
`kb_jwt` reduced to `present`, `verified_at_build` the two `true`s, undefined keys dropped) and verifies again. The refusal
is counted with the layers the third stack has no notion of only when the verdict underneath is the third stack's, or the
key block itself is malformed; otherwise the reason underneath is judged like any other refusal, and "we accept
underneath, the third stack refuses" is a disagreement. Without the first part, the new `unknown_key_artifact` vector was
reported as a disagreement about RFC 9901; a plain `(SPEC §9.1)` bucket, tried first, would have hidden behind the KB
copy `build` records a third stack that skips the KB-JWT signature (measured on a copy of the bench). Positive controls:
the seeded divergence still turns the bench red, so does a copy without the §9.1 handling, and four built-in controls
(4–7) hold the rebuilt view and its three outcomes (4 asks the third stack for real; 5 and 7 supply its verdict). Re-measured 2026-10-11: 142 artifacts compared, 90 claim-sets,
0 undeclared disagreements (README).

**Not changed, declared.** The issuer JWT payload is not "closed": every claim is the pack's content and is recorded in
`resolved_claims` in full (RFC 7519 §4). The §9.2 report never changes `valid`. `sig_alg` values outside the three
algorithms stay a SKIP (verification gap), as before.

## 1.3.0 — 2026-10-05 — the wheel no longer shares a directory with PyPI's pqcrypto; cryptography >= 48

- **The wheel installs the signature suite as `ap2_pqcrypto/`, not `pqcrypto/`.** PyPI's `pqcrypto` (1.0.0, a PQClean
  binding) owns `pqcrypto/` in site-packages. Measured 2026-10-05: installing 1.2.2 on top of it replaced its
  `__init__.py` with our empty one (the public names `dir(pqcrypto)` lists went from 42 to 0; `pip check` said nothing)
  and uninstalling 1.2.2 removed that file for good. The clone keeps `pqcrypto/` (every documented `python3 <file>.py`
  command is unchanged); setuptools maps it to `ap2_pqcrypto` in the wheel, and `ap2_evidence` looks for `sigsuite.py`
  in `pqcrypto/` first, then `ap2_pqcrypto/` — the file, not the directory, because PyPI's `pqcrypto/` may sit beside
  the installed module. `test_packaging.py` (6 tests) checks the pyproject mapping and the import hook beside a foreign
  `pqcrypto/`, each with its positive control (the 1.2.2 layout fails the first; a foreign `pqcrypto/` without
  `ap2_pqcrypto/` fails to import), the declared floor, and that a wheel built from a clean copy carries
  `ap2_pqcrypto/sigsuite.py` and no `pqcrypto/` entry; the CI checks the built wheel the same way, and its install step
  now imports from the venv with `-I` and asserts the origin (until now it imported the checkout, not the wheel). Measured with 1.3.0 installed beside pqcrypto
  1.0.0: 42 names before, with it installed and after `pip uninstall ap2-evidence-pack`; `ap2-evidence build` and
  `verify` work from the install; a tampered pack is refused (exit 1).
- **`cryptography >= 48`** (was >= 42). ML-DSA-65 (the hybrid producer signature) works from 48.0.0; 47.0.0 ships the
  `mldsa` module but raises `UnsupportedAlgorithm`. A new CI job runs every suite with 48.0.0.
- The next cryptovalid-opencore (0.18.0, prepared beside this release) is to depend on this package (its `ap2` extra)
  instead of shipping its own copy of `ap2_evidence.py` and `pqcrypto/` (the two wheels installed the same paths and
  overwrote each other).

Measured before the tag: every `test_*.py` and `pqcrypto/test_*.py` (6 files, 79 tests) on Python 3.9.25, 3.11.2 and
3.13.15, each with cryptography 48.0.0 and 50.0.2.

## 1.2.2 — 2026-10-04 — an RFC 3161 mark only for a granted token for this digest

- **`_rfc3161_stamp` recorded any HTTP body as `anchored: true`** — an error page, a rejection, a genuine token for
  another digest — with those bytes as `tsr_b64`. It now reads the reply with `parse_timestamp_resp` (the DER walk the
  verifier already uses) and requires both: a granted status (0 or 1, both carry a token) and the token's imprint equal
  to the digest. The granted check is needed: the DER walk reads an imprint even from a rejection that carries a token.
  `verify` was not affected: it reads the token itself (measured: a pack whose `rfc3161_timestamp` says `anchored: true`
  over an HTML page is `valid: false`, exit 1).
  `test_stamp_tsa_locale.py` builds a local TSA with openssl behind a local HTTP server; on 1.2.1 its four wrong replies
  (another digest, a rejection, an HTML page, a rejection carrying a valid token) are anchored, here none is, while the
  genuine token and a status-1 token are. Without openssl the test is skipped and says that the stamp is not measured.
- The HTTP response of the stamp, and the files the example builder, the Elara reader and three tools under `verifiers/`
  read or write, are closed (`with`).
- `dist/` held the 1.0.2 wheel and sdist; it is no longer tracked (the packages are the release assets).

Measured: every `test_*.py` and `pqcrypto/test_*.py` on Python 3.9.25, 3.11.2 and 3.13.15 (73 tests, the same count as
script and as module); the sample gate (tampered pack refused); `differential_oracle.py` 0 disagreements of 149 (4
declared); the strict-layer ablation; `type_fuzz.py` 1390 of 1390 inputs answered with a verdict; the wheel installs and
verifies on its own; the third stack (AP2 SDK at `e1ea56d`) 0 disagreements of 138, and a seeded one is reported.

## Corrections (2026-09-26)

- Small-order keys allow a forgery on any message, not on "a share of messages" (correction to the 1.2.1 notes). The
  1.2.1 note said that, for the small-order points other than the identity, a forgery holds only "on a share of
  messages". By the verification equation, that is true of one fixed construction (R = identity, S = 0), but it
  understated the risk: with any small-order public key A, of order n = 2, 4 or 8, anyone can produce a signature on any
  message. Pick S and a guess g for k mod n, set R = [S]B − [g]A, compute k = H(R ‖ A ‖ M) mod L as the verifier does,
  and retry until k ≡ g (mod n); each try succeeds with probability about 1/n. Measured on 2026-09-26 with curve
  arithmetic written for the measurement, not this repository's code: for each of the 8 small-order public keys, a
  signature on one message chosen in advance verified under OpenSSL, through Python `cryptography` (1 to 16 tries) and
  through Node 22 `crypto` (1 to 17 tries) — the same backend, so one measurement, not two independent ones. In the
  Python probe, the same construction against an ordinary key verified 0 times in 2000 (null control). The refusal of
  these keys added in 1.2.1 is unchanged; this corrects only the description of what it prevents. The source comments
  that repeated the wording are corrected too.

## 1.2.1 — 2026-09-26 — small-order keys refused; the evidence file must be a regular file

Numbers dated 25/09 in this note come from the author's measurement records, which are not part of this repository,
and were not re-measured for 1.2.1 except where a 26/09 figure is given; the tests and oracle cases for each rule are
in the repository. Found by the 25/09/2026 malformed-input review (four independent reviewers).

- **Small-order Ed25519 keys refused (25/09/2026).** With the identity key as public key, R=identity, S=0 is a valid
  signature on every message. For the other small-order points, under the cofactorless equation that both verifiers
  use, such a forgery holds on a share of messages (the hash depends on R, so not on every one; not measured here);
  under cofactored verification it would hold on every message. A non-canonical encoding (y >= p) is refused because
  the key has no unique encoding. Measured with the identity key in both verifiers, the Python reference
  (`cryptography`) and the JS verifier (Node) — both OpenSSL-backed, so this is one measurement of one backend, not
  two independent ones: a forged producer signature made that way, with that key pinned by the relying party, was
  PASS; after the change both refuse it. Both verifiers now refuse those keys with the same list (8 small-order
  encodings, 2 with the sign bit on x = 0, every y >= p; checked against curve arithmetic on 25/09: 0 disagreements
  on 48 special and 200 000 random keys).
- **The evidence file must be a regular file.** Re-measured on 25/09 on 1.2.0 (`040a1fa`) before any change, under
  an RLIMIT_DATA of 1500 MiB: a FIFO in place of the evidence file blocked both verifiers (no receipt after 30 s); a
  symlink to `/dev/zero` passed the 64 MiB check — a device reports size 0 — and was read until memory ran out
  (Python `MemoryError` traceback exit 1, Node abort `std::bad_alloc`); a directory was refused with an OS error name
  (`IsADirectoryError` / `EISDIR`). Both verifiers now open the file without blocking (`O_NONBLOCK | O_NOCTTY`), keep
  it only if the OPEN descriptor is a regular file (`fstat`), and read at most 64 MiB + 1 byte: a FIFO, a device or a
  directory is the refusal `unreadable evidence file: not a regular file`; a file above the bound stays `exceeds`, and
  by construction also when it grows while being read (no oracle case exercises a growing file). SPEC §3.1 states
  the rule. Measured 26/09 on the release commit (peak RSS of the child, `getrusage`): a file of 64 MiB + 1 byte and
  a symlink to `/dev/zero` are refused at 37 MiB (Python) / 49 MiB (Node), the same peak as a usage error — the
  interpreter's baseline, not a cost of the refusal.
- **Not fixed: the 64 MiB bound limits what is read, not what parsing costs** (measured 25/09/2026): under an
  RLIMIT_DATA of 1500 MiB a 64 MiB file of tiny values (`[{},…]`, `[[],…]`) ends in a Python `MemoryError` traceback
  with no receipt and a Node abort, and Node aborts on a single 64 MiB string too (its strict parser). Closing it
  needs a smaller size bound or a bound on the number of values: a change to SPEC §3.1, left to the author.
- **Oracle.** Four cases with a FIXED refusal reason that both verifiers must give — `file-fifo`,
  `file-devzero-symlink`, `file-directory`, `file-one-byte-over-the-bound` — run with a 20 s timeout and an
  RLIMIT_DATA of 1500 MiB per child, and a positive control `file-exactly-at-the-bound` (the valid vector padded with
  spaces to exactly 64 MiB, which changes no digest). Positive controls must now PASS: through 1.2.0 the oracle only
  counted them, so two verifiers that refused a positive control alike were an agreement (ablation: both verifiers
  made to refuse a file of exactly 64 MiB → 0 disagreements with that check removed, 1 with it). Measured 25/09: 144
  cases / 0 disagreements on 1.2.0 with its own oracle; the new oracle, 149 cases: 0 disagreements after the change,
  3 on 1.2.0 (`file-fifo` BLOCKED in both, `file-devzero-symlink` no receipt in both, `file-directory` with the OS
  reason). In both oracles, 4 known divergences are declared and matched field by field, except the freshly
  generated x5c leaf (`openssl`-dependent chain and TSA checks, the same four since 1.1.0); they are not counted as
  disagreements.
- **Ablation (25/09),** each control removed alone in each verifier: the regular-file check is deliberately
  redundant — a `stat` before `open` and an `fstat` on the descriptor back each other up, so removing either alone
  turns nothing red, and removing both turns the 3 file-object cases red; `O_NONBLOCK` removed with the `stat` →
  `file-fifo`; the `bound + 1` read cap is covered by the `fstat` size check (it guards only a file that grows while
  read). The separate `lax_python_ablation.sh` ("every strict layer RED alone") covers the parsing layers, not these
  file checks.
- **Tests:** `test_ap2_evidence.py` 27 → 29 on 25/09 (the FIFO/`/dev/zero`/directory test red on 1.2.0; the bound
  test green there too — a valid file at exactly the bound must pass, before and after).

- **The third-verifier bench (`verifiers/sdk_crosscheck.py --hostile`) opened the new file-object cases.** It reuses
  the oracle's hostile corpus and used to read each file with a plain `json.load(open())`. Measured 2026-09-26 locally:
  on the symlink to `/dev/zero` it read until the process was killed (SIGKILL, sender not identified) after 14.1 s at a
  peak of 5165 MiB. The CI runner of the first 1.2.1 push (run 36258094086, commit `bfe6827`) received a shutdown
  signal 10 s into that same step; the runner's own reason is not visible in the log, and the local measurement is
  what ties the two. A FIFO would have blocked the bench (by the semantics of `open()`; not run). The FIFO,
  `/dev/zero` and directory cases are now left out of that bench, counted and printed: they test a refusal before
  reading, and this bench hands the third stack already-parsed objects, so there is nothing on that side to compare.
  After the fix: 7.9 s, peak 237 MiB; 138 artifacts compared (16 from the vectors, 122 hostile), 89 claim-sets,
  0 undeclared disagreements. 1.2.0 had 136 and 87: the two added artifacts and claim-sets are the valid pack padded
  to exactly the bound (removing that case reproduces 136 / 87).
- **Release assets: the SBOM license was wrong.** The CycloneDX SBOM attached to the 1.1.0, 1.1.1 and 1.2.0
  releases declares `AGPL-3.0-or-later`; the package is `Apache-2.0` (LICENSE, `pyproject.toml`). The release script
  had the license hard-coded; from 1.2.1 it reads it from `pyproject.toml`, and fails (exit 2) if `pyproject.toml`
  carries no license. The earlier assets are left as published: replacing a published asset would silently change
  what users already downloaded. This entry is the correction. `SHA256SUMS` now lists every file in the release
  directory (itself excluded), not only the wheel and the sdist.

Re-run on 26/09/2026 on the release commit: `test_ap2_evidence.py` 30 tests (the 29 above plus the small-order key
test), oracle 149 cases / 0 disagreements (4 declared divergences), `type_fuzz.py` 1390/1390 inputs answered with a
verdict instead of a crash (695 mutations × 2 verifiers; it substitutes field types, not files).

## 1.2.0 — 2026-09-23 — a third verifier, written by other people

Every measurement in this repository until now came from two verifiers written by one author. Both reviewers of 1.1.2
named the same limit independently — a misreading of the specification lands identically in Python and in Node, and the
oracle records it as perfect agreement. `verifiers/sdk_crosscheck.py` closes it for the layer it can reach: it runs
Google's AP2 SDK (commit `e1ea56db72a6`, the head of its `main` on 23/09/2026) over `sd-jwt` 0.10.4, the reference
implementation whose PyPI metadata names Daniel Fett — one of RFC 9901's three authors — and the latest release on PyPI, against the same tokens, and
compares the verdict AND the claims each stack resolves.

- **Measured 23/09/2026:** eight vectors alone, 16 artifacts, same verdict and same claim names and values on all of
  them. Vectors plus hostile corpus: 136 artifacts compared (16 of them from the vectors), 87 claim-sets compared,
  **0 undeclared disagreements**, and none in the direction that would signal a hole here — nothing this repository
  accepts and the third stack refuses.
- **The third stack also ISSUES.** Comparing opinions about tokens produced here cannot see a reading shared by both
  local verifiers, because the corpus comes from that same reading. So the SDK mints tokens — with and without decoy
  digests — and this repository's PYTHON reference verifies them and resolves the same claims (the Node verifier is
  not run on them). Both pass, and the bench asserts the emitted shape instead of describing it: one
  `{"...": <digest>}` array-element placeholder per issued token, a shape no hostile file exercises. Nested and recursive disclosures and delegation
  chains are still not cross-checked, and the README says so.
- **One declared divergence, with its clause.** A presentation carrying a disclosure that matches no digest: this
  repository refuses it, the third stack accepts it and returns the payload with that claim dropped. RFC 9901 §7.1
  step 5 requires rejection. No forged claim passes either way; the divergence is the verdict, not the content.
- **Three cases that are nobody's defect,** and an earlier draft of this entry got the reason wrong by calling the RFC
  "silent". It is not: `_sd` that is not an array of digest strings and an array placeholder whose value is not a
  digest string are MUSTs of §4.2.4.1 and §4.2.4.2 addressed to the Issuer, and §7.1 step 3.b collects only well-formed
  shapes while step 3.e removes every `_sd` key — so ignoring the malformed part is what the RFC's verification
  algorithm prescribes. This format rejects instead, a stricter choice. The bench now prints the payload the third
  stack returns, so that sentence is copied from a measurement: `{"...": [1]}` comes back as an ordinary array element
  inside the verified payload, a malformed `_sd` simply disappears, and `_sd: null` is refused by BOTH. SPEC §6 step 2
  says which of these rules come from the RFC and which are this format's choice.
- **Positive controls and their own ablation,** because a bench that cannot go red measures nothing: a flipped
  signature must be refused, a rewritten disclosure's forged value must never be disclosed, a wrong key must flip the
  third stack's verdict — and `AP2_XCHECK_SEED_DIVERGENCE=1` corrupts the key handed to the third stack so that a
  disagreement is actually reported and the run exits 1.
- **Six defects in this bench, found by two review passes and re-measured before fixing.** Its verdict for our side
  read `signature_ok` alone, a proxy for the artifact's verdict: on `claims-mismatch` it printed "both accept" over an
  artifact this verifier rejects. Three hostile files it cannot even read (a BOM, a 100000-deep nesting, a raw
  non-UTF-8 byte) were skipped in silence, quietly shrinking the denominator. The wrong-key control passed when the
  key could not be loaded at all, testing nothing. The seeded-divergence run printed "none in the direction 'we accept,
  a third implementation refuses'" while the seeded divergence was in precisely that direction. The CI ablation checked
  only a non-zero exit, which a crash also produces, and now requires the seeded `[DIFF]` in the output. And the
  citation for `_sd_alg` said §7.1 step 3.d; it is step 2.d.
- **A false sentence shipped in 1.1.2 and earlier,** found by the same review: the README named the oracle's three
  positive controls as non-ASCII, a fresh-key pack and "the CA-issued `x5c` leaf under `--trust-anchor`". Measured
  against `POSITIVE_CONTROLS` in the oracle, the third is `must-created_utc-ok`; the `x5c` leaf is one of the 113
  hostile files. The README now names them from that set and says the sentence was wrong.
- **What it does not cover, with the counts:** 32 packs refused here at the file level and 15 artifacts refused at a
  layer the third stack has no notion of (key provenance, and the `resolved_claims` the file records) get no
  third-stack opinion; 2 more carry a key block that is not a key, so nothing could be handed over; 6 artifacts are refused under the §3.1 profile this format declares
  stricter; on 7 packs the KB-JWT's `aud`/`nonce` cannot be read, so its binding could not be compared (where they can
  be read they are passed through, so the key-binding signature and its `sd_hash` are checked too); 3 hostile files are
  unreadable by the bench. Of the six verification steps of SPEC §6 it covers the signature and the disclosure
  resolution inside step 2, nothing else.
- **`verifiers/type_fuzz.py`, which the cross-check's own result asked for.** Finding that 10 of the third stack's 17
  refusals are uncaught internal errors raises the same question here, and that one is this repository's to answer:
  every field of a valid pack (88) replaced by each of eight hostile types is 695 hostile mutations, answered with a
  verdict 1390/1390 times by the two verifiers (nine substitutions leave the pack identical to the valid one and are
  counted apart), where an answer means an object with a boolean `valid` on stdout and nothing on stderr.
  `test_hostile_files_…_never_tracebacks` already covered ten hand-picked file-level shapes against the Python
  reference as a library, and the differential oracle already ran both verifiers as subprocesses on the 113 hostile
  files with a non-JSON answer as a crash marker; what this adds is the fields one at a time and a positive control
  for the crash detector itself, gated on the exact number of crashes that control must produce. The harness ships a deliberately
  crashing verifier and refuses to measure anything unless it catches it first.
- **Two more defects of the same shrinking-denominator shape, found by the third review pass.** Two artifacts whose
  key block is not a key were skipped with no counter at all — in no total, while a bucket label named their case —
  and the declared divergence printed the `sd-jwt` version as a hand-written `0.10.4` inside a line the bench emits as
  a measurement, which would have printed that string whatever version CI resolved. The version is now read from the
  installed package, and those two artifacts have their own line.
- The workflow gains a job for the cross-check and a step that ablates it, plus a step for the no-crash property. The outcome of the run belongs in the
  release notes, measured, not here.

## 1.1.2 — 2026-09-22 — the vocabulary matches the specification (committed, never tagged: it ships inside 1.2.0)

**Independent competitive analysis by two separate AI reviewers, run in parallel after publication.** One of them went
outside the repository, read the current AP2 specification and the projects competing with this one, and found the thing
eleven review rounds could not: the public vocabulary was a version behind. Measured in `google-agentic-commerce/AP2` on
2026-09-22: "Intent Mandate" and "Cart Mandate" occur **zero** times in `docs/ap2/`, while Checkout Mandate occurs 63
times and Payment Mandate 84. The README opened with "AP2-style Intent / Cart / Payment mandate chains", the sample
generator wrote `intent.sdjwt` and `cart.sdjwt`, and the CI gate built from them.

- README, samples, CLI help, tests and the CI gate now use **Checkout** and **Payment** mandates, with the `vct` values
  of the current spec (`mandate.checkout.open.1`, `mandate.payment.1`).
- The README states what was measured against that spec today: a delegation chain from `docs/ap2/checkout_mandate.md` —
  `delegate_payload` carrying an array disclosure — parses and resolves here unchanged, returning the delegate with its
  `vct`, `constraints` and `cnf`; and it states what this package does NOT do, which the reference SDK does: validate
  the `vct` against the mandate type.

Both analyses also listed what no competitor has (measured by them as zero occurrences in the repositories of
MandateBound, Verifiable Intent and the AP2 SDK): the hybrid ML-DSA-65 producer signature, the offline-verified RFC 3161
anchor, a second independent verifier with a differential oracle and declared divergences, and normative vectors with
expected verdicts. Those claims are recorded here, not in the README, until they are measured in this repository by a
script anyone can run.

## 1.1.1 — 2026-09-22 — the dependency is declared, and CI tests the distributed package

**Independent AI review, after publication** (the review attacked the framing, not the code, which is what
three passes of a same-family reviewer could not do). Two findings were measured and acted on here; a third is recorded
below because it cannot be fixed without changing the sealed scope.

- **CI tested the repository, never the package.** Every step ran `python test_*.py` inside the checkout with
  `cryptography` installed by the workflow — which is exactly why a missing dependency declaration survived four releases.
  CI now builds the wheel, installs it ALONE in a clean venv, imports it and verifies a vector from there.
- **The README did not name the standards that solve the neighbouring problem.** ASiC (ETSI EN 319 162) and PAdES/XAdES
  LTV already embed certificates, revocation data and timestamps for long-term preservation of signed documents, and any
  eIDAS validator reads them. The README now says so, says when to use those instead, and states the cost of not being a
  standardised container.
- **Recorded, not fixed:** the sealed scope says that for the "existed before a quantum adversary" claim you still need a
  trusted time anchor. Measured: the probe TSA — like essentially every TSA in service — signs with `ecdsa-with-SHA256`.
  An adversary able to forge the ES256 mandate signature can forge that timestamp too, so the anchor does not carry the
  claim unless the TSA itself is post-quantum or the token is renewed under RFC 4998 before the algorithm falls. The
  sentence is not false as written ("you still need") but it is incomplete, and correcting it changes the pinned scope
  hash and therefore rejects every existing pack: it belongs to the next format version, not to a patch release.



`cryptography` was never listed in `[project].dependencies`, in any release: installing from the index produced a package
whose first import failed with `ModuleNotFoundError: No module named 'cryptography'`. The README said to install it by
hand, which is a documented workaround, not a working install — measured in a clean venv right after publishing 1.1.0,
which is what the clean-install step of the release procedure is for. No change to the format, the verifiers, the vectors
or the sealed scope: `ap2-evidence-pack/1.0` packs verify exactly as under 1.1.0.

## 1.1.0 — 2026-09-22 — acceptance profile, one CLI grammar, an independent verifier and a differential oracle

Propagation of the verifier-hygiene classes found in the cra-evidence / omega-evidence / cryptovalid reviews (21/09/2026),
the hygiene classes of the first four bullets were measured on the 1.0.2 verifier first: that day's oracle was red on 97
of its 124 cases there. Later rounds found defects 1.0.2 could not exhibit at all, having neither a second verifier nor
the policy flags.

- **Acceptance profile of the evidence file** (SPEC §3.1): non-UTF-8, BOM, >64 MiB, non-object, duplicate keys, floats,
  integers beyond ±(2^53−1), `NaN`/`Infinity`, nesting >512, lone surrogate escapes are refused with a receipt
  (`valid: false`, `refused: <reason>`) — never a traceback. 1.0.2 crashed on non-UTF-8 (`UnicodeDecodeError`),
  100000-deep (`RecursionError`), a missing path or a directory, and accepted a float, 2^53+1 or a lone surrogate with a
  recomputed digest.
- **Strict base64url / base64**: SD-JWT segments and producer-block values must be canonical (alphabet, length, padding,
  trailing bits). 1.0.2 stripped whitespace and added padding silently, and a space inside a producer signature still
  verified (`sigsuite._unb64` was `b64decode`).
- **One CLI grammar** with the sibling verifiers: `--help`/`-h` (exit 0 before), `--`, an empty or flag-like value at any
  occurrence, an abbreviated flag, a value on a boolean flag, a second positional = usage (exit 2, no verdict); `--flag=value`
  accepted. The relying-party policy is now on the CLI: `--trusted-producer-key ALG=B64` (repeatable), `--require-producer`,
  `--require-pq`, `--require-anchor` (they existed in the API only).
- **Independent verifier** `verifiers/js/ap2-verify.mjs` (Node, `node:crypto` only): ES256, SD-JWT disclosures, KB-JWT,
  bindings, producer Ed25519 / ECDSA P-256 / ML-DSA-65 (OpenSSL ≥ 3.5, else SKIP = incomplete), RFC 3161 status +
  messageImprint (SPEC §3.2), the same profile and CLI grammar.
- **Differential oracle** `verifiers/differential_oracle.py`: 8 vectors (+1 under `--tsa-cert`) + 39 hostile files + 15 CLI cases
  + 1 positive control = 64, 0 disagreements, 1 declared (TSA proof is openssl-only); 43 red against 1.0.2; a crash counts as
  a disagreement. Review round 1 added the wrong-JSON-shape class (tracebacks in the reference), the
  empty producer block, lenient `tsr_b64` and JWK coordinates, the binder-side base64url mutations and the forged TimeStampResp. Two new vectors with a **real RFC 3161 token** from a probe TSA (certificate shipped):
  `anchor_valid` (ACCEPT) and `anchor_wrong_digest` (a real token for another digest: REJECT) — before, the only anchor
  vector was garbage bytes, so a verifier that never parsed the token passed it.
- RFC 3161: `verified` = status granted + messageImprint equals the digest (BINDING), in both verifiers by a DER walk — a
  self-forged TimeStampResp with the right imprint satisfies it, so it never meant TSA authenticity (1.0.x said
  "cryptographically verify": it ran `openssl ts -reply -text`, which verifies nothing). New `--tsa-cert <PEM>`: the
  reference verifies the token's signature and chain with `openssl ts -verify -CAfile` (`tsa_verified`), required by
  `--require-anchor --tsa-cert`; the JS verifier cannot and does not pass that policy (declared).

- **Review round 2** (22/09/2026): the §3.1 profile now applies INSIDE the SD-JWT (issuer header/payload,
  disclosures, KB-JWT) — the reference read the signed payload with `json.loads` (a duplicate key read last-wins, a BOM
  skipped) while the JS parser refused, so one verifier certified `{"amount":"1","amount":"999"}` as `"999"` and the other
  refused it; present-with-`null` is not absent (`dict.get` vs `??`): `_sd`, `_sd_alg`, `{"...": d}`, disclosure names,
  `cnf`, `cnf.jwk` have imposed shapes; JWK `x`/`y` must be 32 bytes (RFC 7518 §6.2.1 — 31/33 bytes verified in the
  reference, refused in JS); `provenance_class` a string (a list was a `TypeError` in `sorted`); `anchored` a boolean
  (`[]` was "not anchored" in the reference and "anchored, unverified" in JS); `sig_alg` a string (`"constructor"` under a
  pinned key crashed the JS verifier on its prototype-bearing table, now `Object.create(null)`; a list was a `TypeError`
  in the reference); an empty EXPLICIT `[0]` in the TimeStampResp was an `IndexError` traceback. Oracle: 90 cases,
  0 disagreements, 1 declared; `proto-key` case rehashed so that it
  can fail; a declared divergence that stops appearing is reported. README: the Node requirement is OpenSSL ≥ 3.5 for
  ML-DSA-65 (not "Node ≥ 20"); the JS conformance test SKIPS on a build without ML-DSA instead of failing.
- **Review round 3** (22/09/2026): `artifacts[].name` must be a non-empty unique string (refusal) — the
  JS binding table was a prototype-bearing object: an absent name was a `TypeError` crash, an int name was stringified
  (`bindings_ok` false against the reference's `true`), `"__proto__"` set the prototype and vanished (valid in the
  reference, not in JS); the JS DER length used `<<` (int32): a 4-byte length `84 80 00 00 00` went negative, passed the
  overrun check and a TimeStampResp the reference refuses verified in JS; the bare invocation of the reference printed its
  help on stdout with exit 2 (now stderr, like every usage path and the JS verifier); the oracle's usage rule is exit 2 AND
  nothing on stdout. Oracle: 97 cases, 0 disagreements, 1 declared; positive controls 5 red on the round-2 state, 26 on the
  round-1 state, 71 on 1.0.2.
- **Review round 4** (22/09/2026): `bindings` is compared as a SET in both verifiers (SPEC §4 now defines
  the entry schema, the claim-path grammar and both encodings) — JavaScript's `Object.keys` enumerates array-index keys
  (`"0"`, `"2"`) before the others, so a cart committing under `intent_hash` and `"0"` was scanned in a different order and
  the ORDERED comparison gave `valid: true` in the reference and `false` in the JS verifier on a pack `build` had produced.
  The ablation is now one layer at a time (ablating strict base64url alone had left the unit suite green — that layer was
  not measured; three base64url cases added). The probe TSA certificate is re-issued for 20 years and the two anchor tokens
  with it (it expired in 2 days, so `tsa_verified` would have gone false in 48 hours); the reference validates the chain at
  the token's own `genTime` (`openssl ts -verify -attime`), both verifiers report `rfc3161.gen_time`; the stale
  `requires: ["openssl"]` is off the anchor vectors (the binding check needs no openssl). Oracle: 102 cases,
  0 disagreements, 1 declared; positive control 2 red on the round-3 state.
- **Review round 5** (22/09/2026): `provenance_class` is RECONCILED with the signed header instead of
  believed — relabelling `jwk_header` as `x5c_header` made `self_asserted_only` false with no `x5c` anywhere (the one
  field the honest scope sends the auditor to), and out-of-enum values passed as strong classes; the enum is closed in
  both verifiers. `evidence_format` and the §1 MUSTs (`subject`, `created_utc`, `honest_scope`) are checked: a
  `ap2-evidence-pack/2.0` pack used to be verified under the 1.0 rules (version confusion) and a pack with no
  `honest_scope` produced a receipt with `honest_scope: null`. The binding scan uses an inverse index instead of a
  per-leaf loop over the artifacts — the cost was quadratic (measured: 0.70 s at 2 000 artifacts, 5.04 s at 4 000;
  after: 0.009 s and 0.015 s, 0.071 s at 16 000); the set of bindings is unchanged. `build` refuses an empty artifact
  name (it used to write a pack, exit 0, that both verifiers then refused) and its CLI validates `name=path` pairs and
  reports unreadable files as usage (exit 2) instead of a `FileNotFoundError` traceback. The oracle now compares the
  eleven normative fields of SPEC §6 plus `provenance_classes` (it compared seven; `provenance_classes` really did diverge, sorted by code point
  in the reference and by UTF-16 code unit in JS — the JS side now uses the same comparator) and runs 113 cases,
  0 disagreements, 1 declared; the file-level ablation is applied at its use site (patching `loads_strict` also ablated
  the JWT level, since `_loads_segment` delegates to it); two tests that claimed "in both verifiers" now skip instead of
  passing when node is absent, and the bare-invocation loop really runs the JS CLI. Three vector descriptions realigned
  with the code (they still said "neither verifier validates the TSA chain", "cryptographic token verification" and
  "the one ACCEPT of the set").
- **Review round 6** (22/09/2026): the JS "JWT header and payload must be objects" check had ended up
  INSIDE an unterminated line comment in round 5 — a signed payload that is a JSON array verified there and failed in the
  reference; it is code again, and the oracle case that was supposed to cover it (`payload-list-rehashed`) turned out to
  swap the segment without re-signing, so both verifiers failed on the signature and the shape rule was never reached:
  the payload/header shape cases are now built as freshly SIGNED packs. The `x5c` leaf is decoded with the strict base64
  decoder in the reference (`base64.b64decode` dropped a space or newline, the JS verifier refused the same bytes) and the
  `x5c_header` branch, which had no coverage at all, gets four oracle cases with a real self-signed leaf. A stray
  `unittest.main()` in the middle of `test_ap2_evidence.py` meant 13 of its 27 tests never ran in CI (holder binding,
  producer content binding, x5c chain limits): removed, and CI now fails if a module collects fewer tests as a script than
  as a module. `created_utc` is imposed as ISO-8601 UTC in both verifiers (SPEC §1 said MUST, only the type was checked).
  Oracle: 121 cases, 0 disagreements, 1 declared; positive control 3 red on the round-5 state.
- **Review round 7** (22/09/2026): `self_asserted_only` is FAIL-CLOSED (SPEC §6.7). Round 5 reconciled
  two of the six spellings of `provenance_class`; the other four still cleared the flag with no evidence at all —
  measured: `"supplied"` and `"jwks_fetched"` cleared it on the strength of the label, and `null` or a DELETED field
  cleared it by making the class set empty. Since `producer_signatures` sits outside the digest, an unsigned pack is
  freely editable, so the one field the honest scope sends the auditor to was the pack author's to choose. Now the class
  is REQUIRED and in the enum (absent/null/other = refusal of that artifact), and the flag is true unless every key was
  reconciled to a certificate leaf that someone else issued — a self-signed `x5c` leaf is still self-asserted. `build`
  no longer tracebacks on an `x5c` leaf wrapped at 76 columns, a non-certificate, a non-string entry or an unreachable
  JWKS (bare `ValueError`/`URLError` escaped `except Ap2EvidenceError`): they are `{"error": …}` receipts, exit 1. The
  oracle compares `rfc3161.gen_time` too and gets a CA-issued `x5c` leaf as the positive control of the honesty flag
  (122 cases, 0 disagreements, 1 declared); an unparseable token returns the same receipt shape in both verifiers; the
  ablation checks the patched module still imports, so a botched patch cannot masquerade as a red ablation.
- **Review round 8** (22/09/2026): round 7 had moved the author's freedom one field along — it cleared
  `self_asserted_only` when the leaf's issuer DN differed from its subject DN, and **measured**: a certificate SELF-SIGNED
  with its own key, declaring `CN=DigiCert Global Root CA` as issuer, cleared the flag in both verifiers on a `valid` pack.
  Offline, "issued by someone else" is not establishable, so nothing clears the flag any more except an `x5c` chain that
  validates to a trust anchor the relying party supplies: new `--trust-anchor <PEM>` (`openssl verify` in the reference,
  `chain_verified` true/false; the JS verifier cannot validate chains and reports `null` — the second declared divergence,
  like `--tsa-cert`). A refusal receipt now carries `self_asserted_only: true` as well (it printed the green value, `false`,
  on a file the verifier had refused to read). `honest_scope` is pinned by SHA-256 to the canonical scope of the declared
  `evidence_format` in both verifiers: the receipt used to REPRINT whatever scope the file carried, so an author could write
  "anchored by a QTSP under eIDAS art. 45j" and see it beside `valid: true`. Oracle: 124 cases, 0 disagreements,
  2 declared.
- **Review round 9** (22/09/2026): `created_utc` was validated with `\d`, which in Python matches every
  Unicode Nd digit and in JavaScript only `[0-9]` — measured: `"٢٠٢٦-٠٩-٢٢T٠٠:٠٠:٠٠Z"` verified in the reference and was
  refused by the JS verifier, opposite verdicts on a pack in profile (non-ASCII text is in profile by §3.1). `--trust-anchor`,
  added in r8, was outside the reference's CLI grammar: `--trust-anchor ""` gave a verdict on stdout there and usage exit 2
  in JS. The x5c chain was validated at the CURRENT clock, so a leaf valid 2020-2021 — the ordinary case for a format whose
  claim is "verifies offline years later" — could never clear `self_asserted_only`; it is now validated at the `genTime` of a
  TSA-verified token when the pack carries one, like the TSA chain since r4. `chain_verified` is tri-state (`null` when
  openssl is absent: unmeasurable is not failed) and present in refusal receipts, which lacked it while the JS ones had it.
  Both verifiers now report `artifacts[].x5c_leaf` (subject and issuer DN, serial, validity, SHA-256): a cleared flag means
  a CA under the relying party's anchor certified that key, never that the key belongs to the mandate's issuer — without the
  DN an auditor cannot tell `CN=the-bank` from `CN=attacker`. Oracle: 129 cases, 0 disagreements, 2 declared; positive
  control 4 red on the round-8 state, plus a unit test for the expired leaf measured red there.
- **Review round 10** (22/09/2026): `self_asserted_only` was computed with `all()` over the per-artifact
  flags, so ONE reconciled artifact cleared it for the whole pack — measured: a pack whose mandate carried a self-asserted
  `jwk_header` key and whose second artifact chained to the relying party's anchor reported `self_asserted_only: false`,
  i.e. "no self-asserted key here", while the mandate-signing key had never been reconciled at all (and the JS verifier
  said `true`: an undeclared divergence the oracle could not see). It is `any()` in both now. The reference asserted
  `granted: false` on a truncated token whose PKIStatus it had already read as granted; both verifiers now carry the status
  that was actually read into the failure path, or `null`. The JS receipt did not carry the leaf validity that SPEC §6.7
  requires, and rendered DNs in OpenSSL multi-line form while the reference used RFC 4514 — the same certificate produced
  two different receipts in the field §6.7 asks for precisely to tell `CN=the-bank` from `CN=attacker`; RFC 4514 in both.
  The oracle now compares `rfc3161.granted`, `rfc3161.imprint_ok`, `chain_verified` and the `x5c_leaf` identity: 130 cases,
  0 disagreements, 3 declared, and **10 red** against the round-9 state. README: 19 CLI cases, not 16.
- **Self-audit before release** (22/09/2026, on the error classes committed during these rounds): the README's "hostile
  files" count had gone stale a third time (97 against 99 measured), so the oracle now PRINTS its own decomposition
  (`9 vector runs + 99 hostile files + 3 positive controls + 19 CLI cases = 130`) and the public numbers are copied from a
  measurement instead of counted by hand. A trailing `//` comment swallowed the rest of its line twice in one day — a shape
  check, then `policy_ok` — so `test_both_receipts_carry_the_same_field_names` now compares the KEY SETS of the two
  receipts (top level, per artifact, `rfc3161`, and on a refusal), measured red against the previous commit; it caught
  `mldsa_backend`, emitted by the JS verifier alone and documented nowhere, which is now in both receipts and in SPEC §6.
  Last of the "asserted but not measured" class: `granted` is `null`, not `false`, when `tsr_b64` never decoded and no
  PKIStatus was ever read. Checked and clean: no hostile oracle case shares the intact vector's verdict tuple.
- **Review round 11** (22/09/2026), the last before the release: the sealed `honest_scope` said the
  format "does NOT validate x5c chains to a trust anchor", which round 8 had made false — so a `verify --trust-anchor`
  printed `chain_verified: true` in the same JSON object as a scope denying that chains are ever validated. The scope is
  pinned by SHA-256, so correcting it invalidates every existing pack: it was done now, before the tag, and the whole
  vector set was regenerated with fresh keys and two re-issued RFC 3161 tokens (the declared genTime in the oracle moved
  with them — the run reported the mismatch instead of passing silently, which is what that guard is for).
  `chain_verified` no longer collapses to `null` because a pack also contains a non-x5c artifact: only artifacts that
  attempted a chain count, so a mandate/cart pack mixing `jwk_header` and `x5c_header` now reports what was measured —
  the round-10 `all()` defect one field over, and invisible to the oracle because the JS verifier always answers `null`.
  `imprint_ok` is `null` wherever no messageImprint was read (it asserted `false`, the same accusation round 10 made of
  `granted`, applied to half the object), and the two early `return`s of the JS token walk carry the same fields as every
  other branch. The reference emits `x5c_leaf.chain_verified` always, as the JS receipt did: the same certificate was
  producing a six-field receipt on one side and a seven-field one on the other. Oracle: 130 cases, 0 disagreements,
  4 declared.

- **Final check before the tag** (22/09/2026): three public sentences were false of the measurements and one
  rule the verifiers enforce was missing from the SPEC. `self_asserted_only` printed its GREEN value on a pack with zero
  artifacts (`any()` over an empty list) — the honesty flag is fail-closed there too now, in both verifiers, held by
  `test_honesty_flag_and_scope_are_fail_closed` measured red against the previous commit. Both verifiers refused a
  rewritten `honest_scope` citing "SPEC §1", but the SPEC carried neither the canonical text nor its hash: §1 now pins it
  by SHA-256 and §8 reproduces it verbatim, so an independent implementation can enforce the rule from the text alone.
  The sealed scope itself said "nothing about a chain is sealed in this file" (the x5c bytes are sealed; the validation
  RESULT is not) and that an RFC 3161 token attests the TSA's clock without adding that this holds only once the relying
  party verifies the TSA signature — both corrected, which changed the pinned hash a second time and regenerated the
  vectors again. Stale numbers fixed: the ablation is 1 error + 1 failure on the first layer, the declared divergences are
  three `--trust-anchor` packs plus the `--tsa-cert` one, and the hostile-file list named three cases that do not exist.

- **After the second final pass** (22/09/2026): the sealed scope promises the KB-JWT `aud`/`nonce`/`iat` are RECORDED
  whenever a KB-JWT is present. Measured: neither verifier recorded them on the branch where the KB-JWT carries no
  `cnf.jwk` — the reference returned early with a `note`, the JS verifier without one, so the two receipts differed in
  shape there as well. Both record them on every branch now, with identical fields, and the receipt-shape test covers a
  pack that carries a KB-JWT (red against the previous commit). Found by checking the branch the tests did not reach.
  That prompted a coverage measurement of the whole reference under the tests AND the oracle — 79% of its lines — which
  named `verify_kb_jwt` as the least exercised path. Probing its six uncovered branches found another defect, shared by
  both verifiers: a KB-JWT whose signature segment is non-canonical base64url verified with `valid: true`, because the
  branch for an unknown holder key returns before the signature is ever decoded, so the §3.1 profile never reached it.
  Both verifiers now apply the profile to all three KB-JWT segments; measured on the previous commit, that pack was
  `valid: true` in both. The same measurement was then redone counting the subprocesses the oracle spawns (85%, not 79%:
  the first figure missed every case the oracle runs out of process — a measuring instrument reading the wrong quantity,
  which is the class this release kept finding). The next largest uncovered region, the seven `resolve_disclosures`
  branches, was probed the same way and found CONCORDANT and correct in both verifiers — no defect there. Both sets are
  oracle cases now: 144 cases, 0 disagreements, 4 declared.

**Breaking: 1.1.0 refuses every pack built by 1.0.x.** The scope statement is sealed and pinned by SHA-256 (SPEC §1/§8),
and it was corrected during the review rounds, so a 1.0.x pack is refused with `honest_scope does not match the canonical
scope of this evidence_format` — measured on a pack built with the `v1.0.2` tree and verified with this one, in both
verifiers. Re-build with 1.1.0: a pack built by this tree is ACCEPT in both verifiers and the
conformance runner exits 0 on all eight vectors.
