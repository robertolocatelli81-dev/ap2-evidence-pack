# UCP nested binding (SPEC §16, 1.15.0): third-party vectors

Read as data by `test_ap2_ucp_binding.py` and `../ap2/make_vectors_1150.py`; nothing here is executed.

Source: vishkaty/ucp-conformance, commit `b9de3f755c0bbd4d6707e01a4c24b9170cf45186` (2026-12-23), MIT (`LICENSE`, read on
2026-12-25), directory `conformance/selfcheck/fixtures/ap2/golden/`: six chains (the four `nested_ucp.*` from its
`nested/`), copied verbatim; the six files are the same at its latest tag, v0.4.0 (`0079738`). Their document
`docs/ap2-vectors.md` describes how they are made, with the AP2 SDK at `e1ea56d` and test keys.

`merchant_public_jwk.json` is not a file of that repository: it is the public half of the test key its fixtures derive from
the published seed `ap2-merchant-fixture` (`conformance/common/crypto.py`, `keypair`), computed here; both signatures of
`nested_ucp.valid.json` verify under it.

| file | sha256 |
|---|---|
| `checkout_chain.json` | `c20dda57b59fe7c662b48ff3b7dbd57a8a9af269320737e466305cb74787629a` |
| `payment_chain.json` | `54115e513cf155b8105f5b479b26bef5b5ebfa6f96856f45757a2bbaa5996c2a` |
| `nested_ucp.valid.json` | `894b16e1c274bce7963cd721e02a9bae6ffe203a9bee84690ae8d3d3c70921a9` |
| `nested_ucp.hash_mismatch.json` | `0392939fab70faea34014a40f83eb4aa883aed827626d9b56d39dbe79d83e963` |
| `nested_ucp.missing_mauth.json` | `9e59b741d74d64d9f27a51351ede7605bb25fe896a02db2444253e674c97490f` |
| `nested_ucp.tampered_terms.json` | `a858d2e632dca9db469b304d1b5f8a4910a16a1d133e42b5ac7a63eac7dfc7f4` |
| `LICENSE` | `ca28dc6943d153e5b8cc188eddb342f982bdac2e8f470b7e1da64d84cd698aaf` |
| `merchant_public_jwk.json` | `f8edf1c3783ddd16205e631d303f7ddea090d2f76f4812ae5ab64f18581b4f1d` |
