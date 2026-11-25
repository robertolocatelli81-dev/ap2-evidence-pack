# RFC 9964 vector (1.12.0, SPEC §2.4)

`a1_mldsa65.json`: the ML-DSA-65 example of RFC 9964 Appendix A.1 (JOSE) — the public JWK (`kid`, `kty`, `alg`, `pub`)
and the JWS — copied unmodified from https://www.rfc-editor.org/rfc/rfc9964.txt (read on 2026-11-25, sha256
`8c42035b948301b197d431de8b3f40019bdaa3bb40150dc523306923948f34cf`), under the IETF Trust Legal Provisions, which allow
the redistribution of unmodified parts of an RFC with attribution. The private seed of the example is not copied. Checked
when extracted: the JWS verifies with `cryptography` 50.0.1, and the JWK thumbprint over `alg`, `kty`, `pub` (RFC 9964
§6) is the example's `kid`. Read by `test_ap2_issuer_mldsa.py` in both verifiers.
