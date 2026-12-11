# Token Status List vectors (1.12.0, SPEC §2.3)

`draft21_appendix_c.json`: the four JSON encodings of Appendix C of draft-ietf-oauth-status-list-21 (IETF, 2026-06-21;
in the RFC Editor queue on 2026-11-25), 1, 2, 4 and 8 bits per entry, 2^20 entries each, with the entries the appendix
lists (every other entry is 0, VALID, as the appendix says). The `lst` strings and the entries are copied unmodified from
the draft (text read from https://www.ietf.org/archive/id/draft-ietf-oauth-status-list-21.txt on 2026-11-25, sha256
`21e4867a01f73cee2ebc1408d150c87f77898c3d1549ebc25c80fa352221f846`), under the IETF Trust Legal Provisions, which allow
the redistribution of unmodified parts of an IETF document with attribution. Checked when extracted: every entry listed
decodes to its value, and no other entry is non-zero. Read by `test_ap2_status_list.py` in both verifiers.
