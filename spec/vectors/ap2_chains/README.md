# AP2 delegation chains and receipts (SPEC §2.1, §4, §6.9; 1.9.0)

Test vectors for `test_ap2_chains.py`. Nothing here is executed; the files are read as data.

| file | sha256 | source |
|---|---|---|
| `goodmeta_chain.json` | `a4b19caf166c63bc9a4d60d59074708ca445aa80b2957b1d70ceadfe61c2fe4c` | goodmeta/ap2-conformance, `vectors/chain.json` at commit `41dff653dea4a3025ca6e1d5339121cd8a1623a5` (Apache-2.0, read on 2026-11-18), verbatim |
| `goodmeta_receipts.json` | `fb86bc52a3e7ab9a3d69726069671a77db9a8f1a1f985490f87789573cb992da` | same repository and commit, `vectors/receipts.json`, verbatim |
| `GOODMETA-NOTICE.txt` | `8f59d0d52c2efff8b49e67a34919961eb3d77b167c8d1b2e2c975fe02e7d6884` | the NOTICE of that repository at that commit, verbatim (Apache-2.0 §4(d)) |
| `sdk_chainA.txt`, `sdk_chainB.txt`, `sdk_chain_mixed.txt`, `sdk_receiptA.jwt`, `sdk_issuer_pub.json`, `sdk_mpp_pub.json` | in `SHA256SUMS` beside this file | emitted on 2026-11-18 by the AP2 SDK (google-agentic-commerce/AP2 `code/sdk/python` at `e1ea56db72a6385bce3e5c1112b3a56ce60acb43`, Apache-2.0), run in a sandbox with keys generated there for this purpose; only public keys are kept. `chain_mixed` is the open mandate of chain A followed by the closed mandate of chain B (the AP2 SDK refuses it: sd_hash mismatch) |
| `sdk_transaction.json` | in `SHA256SUMS` beside this file | one whole transaction, emitted on 2026-12-25 by the same SDK at `b4587ac1d055888a73b4b21750973cffba961793` with `make_sdk_transaction.py` (beside this file; sd-jwt 0.10.4, jwcrypto 1.6.4); invented parties, only public keys are kept |

`sdk_transaction.json` holds what chain A and chain B lack: the checkout chain and the payment chain (open and closed),
the merchant's signed `checkout_jwt` inside the closed checkout, both receipts, the three public keys, and the answers of
the SDK (`sdk_verdicts`): no violation, both receipts verified; with 2 earlier uses and 50.02 EUR stated the budget of
100 EUR is exceeded, with 3 earlier uses the 3 occurrences are. `test_ap2_payments.py` asks this verifier the same
(`payments --prior`, SPEC §14.7). The open mandates have no `exp`. The frequency is written as the string `ON_DEMAND`: the
SDK at that commit raises a TypeError on its own `Frequency` enum.

`pack_built_by_1.8.0.json` (sha256 in `SHA256SUMS`) is a pack written on 2026-11-18 by `build` of the tag v1.8.0
(d5601e4) from `sdk_chainA.txt` split by hand (`open`, `closed`, the key of `closed` supplied from the open mandate's
`cnf.jwk`) and `sdk_receiptA.jwt`: `valid: true` under 1.8.0, it records one binding, and none over the issuer JWT, which
1.8.0 did not look for. SPEC §4 (1.9.0) keeps it valid; the test reads it.

The goodmeta vectors are, per their NOTICE, "minted from the AP2 (Agent Payments Protocol) reference SDK at commit
e1ea56db72a6385bce3e5c1112b3a56ce60acb43". Their `x5c` vectors encode certificates in base64url, which RFC 7515 §4.1.6
does not allow ("base64-encoded ... -- not base64url-encoded"); this format refuses them for that reason, and the test
says so. Their receipt `reference` is the hash of the closed hop's compact form; the AP2 SDK's `get_closed_mandate_jwt`
(`mandate.py` lines 402-417 at e1ea56d) hashes the closed hop's issuer JWT alone (`sdk_receiptA.jwt`): both are bindings
here (SPEC §4, `over`).
