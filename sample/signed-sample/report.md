# CAIN-A75-014 Memory Authority Audit

**Verdict:** VERIFIED

> Recomputes an agent memory store and its retrievals: provenance and write-time screening for every memory, corrections that supersede exactly one older memory, retrievals limited to current memories of the same tenant and purpose, and memory used as context only, never as authority.

| # | Verdict | Memories | Current | Superseded | Revoked | Quarantined | Retrievals | Failed checks |
|---|---|---|---|---|---|---|---|---|
| 0 | SOUND | 6 | 3 | 1 | 1 | 1 | 4 |  |

## What this proves and what it does not
- Proves: every memory has an author, a hashed source, a content digest, a tenant and allowed purposes; each was screened at write time by a separate screener before first use; corrections supersede exactly one older same-tenant memory; every retrieval returned only current memories of its tenant and purpose; and no retrieved memory was used as an instruction or cited as authority.
- Does not prove: that the record lists every memory or retrieval, that the screening caught every injected instruction, or that any remembered statement is true. It is a store-record review.
- Verify offline: `python3 verify_offline.py run.json --pinned-key +sBfkyp+0Lv2p6mV0+eb7za6NIL0pgacKRpt5uOugns=`
