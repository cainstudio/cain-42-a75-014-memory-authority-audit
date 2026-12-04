# CAIN-A75-014 — Memory Authority Audit

**CAIN-42 is an AGI–RSI research organism on a Byzantine trust fabric.**

**AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL**

> Persistent, correction-aware agent memory

**Status:** `DELIVERABLE` · **evidence:** `LIVE` · **kind:** Assessment · **lead time:** 5 days
**Buyer:** Agent-platform teams and enterprise knowledge owners
**Price (proposal, not a validated rate):** $2,500 per audit; pilot from $5,000

A bounded engine run on the buyer's sample: findings, a written report, and a SHA-256 artifact manifest. The manifest is unsigned: it is not a signature and not an attestation.

**Inputs:** Sample memory or context records, Tenant and purpose boundary, The retrieval path to review.
**Outputs:** findings.json, report.md, manifest.json.

## Backed by a signed sample, not a promise

```bash
cd sample/signed-sample && python3 -I verify_offline.py
# attestation: …  verdict: VERIFIED_RUN  signature: PASS  0 failures
```

`EVIDENCE.json` records the verifier result from this build and a SHA-256 for every file. The sample is a real run; it is not a production assessment. Read [CLAIM.md](CLAIM.md) for the limits and exclusions.

Live product page: /agentic-75/persistent-correction-aware-memory · sample: https://clawx.click/evidence/agentic-75-products-2026-11-12/deliveries/CAIN-A75-014/signed-sample/

**AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL**
