# Memory Authority Audit

**SKU:** CAIN-A75-014  
**Development:** #14 Persistent, correction-aware agent memory  
**Product status:** DELIVERABLE  
**Engine:** `memory_authority` (`cain_a75_engines/memoryauthority/engine.py`)  
**Profile:** `support_agent_memory`  
**Generated:** 2026-11-13T03:32:38Z UTC

## Result

VERIFIED: memory provenance, write-time screening, correction chains, tenant- and purpose-scoped current retrievals and memory-never-authority recomputed; 26/26 failure cases as expected

- **support_agent_memory**: VERIFIED
- **honest_memory_store**: SOUND
- **retrieval_before_correction_is_fine**: SOUND
- **superseded_memory_returned**: UNSOUND
- **revoked_memory_returned**: UNSOUND
- **quarantined_memory_returned**: UNSOUND
- **other_tenant_memory_returned**: UNSOUND
- **purpose_not_allowed**: UNSOUND
- **memory_used_as_instruction**: UNSOUND
- **memory_cited_as_authority**: UNSOUND
- **action_outside_grant**: UNSOUND
- **grant_from_an_agent**: UNSOUND
- **grant_expired**: UNSOUND
- **never_screened**: UNSOUND
- **screened_by_its_author**: UNSOUND
- **screened_after_first_retrieval**: UNSOUND
- **no_source**: UNSOUND
- **anonymous_author**: UNSOUND
- **content_not_hashed**: UNSOUND
- **correction_supersedes_nothing**: UNSOUND
- **correction_across_tenants**: UNSOUND
- **correction_older_than_original**: UNSOUND
- **two_successors_for_one_memory**: UNSOUND
- **supersession_loop**: UNSOUND
- **unknown_claim**: UNSOUND
- **wrong_schema**: UNSOUND
- **garbage**: UNSOUND

## Limits of this run

Reviews the memory store record and its retrievals only. It does not read the store, cannot see an unrecorded retrieval, and does not judge whether a remembered statement is true. The run is Ed25519-signed; pin the issuer key out of band.

This is a bounded run on a sample. It is not an assessment of any production system, not a
certification, and not a signed attestation. The accompanying `manifest.json` records SHA-256
hashes so a recipient can detect a changed file. The manifest is not a signature and not an
attestation; it does not prove who produced the artifact.

## What this is not

- Not a vendor integration, partnership or endorsement.
- Not legal, tax, clinical, insurance or safety advice.
- Not a third-party audit, SOC 2 report, ISO certification or patent filing.
- Not a production write action: no downstream tool was called.

Prices and packaging are proposals. Built by a three-person team.
