# ADR-003: Truth vs Admission

**Status:** Accepted
**Decided:** via adversarial architecture review (category-level)

## Context

A naive design conflates two very different claims:

- **Truth** — "the claim was checked and this is the proven outcome."
- **Admission** — "this artifact is safe/permitted to run or ship."

Conflating them produces dangerous outcomes: treating `VERIFIED` as "safe to
execute" admits unsafe code, and treating "unsafe" as "not verified" hides the fact
that the danger was *proven*.

## Decision

> **`VERIFIED` is a *truth* guarantee, not an *admission* guarantee.**
>
> **Admission is a separate decision.**

- `VERIFIED` means *"the object was checked and this is the proven result."* It says
  nothing about whether the artifact should be run or shipped.
- **Admission** is computed separately from the verdict plus policy. It is the
  safe-to-run / safe-to-ship decision.

## VERIFIED-as-unsafe

A proven-unsafe artifact is **`VERIFIED`** (we *proved* it is unsafe) with
**admission DENIED**. This is the critical case that a conflated model gets wrong:

- Truth: `VERIFIED` — the analysis is complete and proven; `is_valid = false`.
- Admission: `DENIED` — do not execute/ship.

Consumers that admit on `status == "VERIFIED"` alone would admit unsafe code; they
must gate on `admission == "ADMIT"`. `is_valid` contributes to the admission
decision but is **not** an alternative authorization gate — a valid statement can
still be denied by policy, so execution and shipping gate exclusively on admission.

## Pattern and scan engines

Some engines match text or syntax against a list of rules: `CodeVerifier`
(`/verify/code`), and the GitHub Action's `scan-code`, `scan-secrets` and
`verify-shell`. For these, what is proven is that a rule matched, or that none
did, in the input that was read. It is not that the code can be exploited, or that
a matched string is a live secret.

- A completed scan with a finding is **`VERIFIED`**, `is_valid = false`, admission
  **DENIED**, with a `proof_ref` over what was found and where. This includes a rule
  of the form "only names on this list are admitted": the proven fact is that the
  input uses a name that is not on it.
- A completed scan with no finding proves that no rule matched, and that is all the
  Action's scan modes claim: `VERIFIED`, admission ADMIT. `/verify/code` claims more,
  that the code may run, so it is `VERIFIED` only where its rules can show that:
  Python and SQL. Its pattern lists for JavaScript, TypeScript, Java and Go can show
  code unsafe but never safe, so with no match the result is `UNVERIFIABLE`.
- A scan that did not complete (nothing to scan, a file that could not be read or
  parsed) is `UNVERIFIABLE` or `BLOCKED`, with no `proof_ref`, even if it found
  something before it stopped.
- The formal statement of a completed scan says how much input was read and what was
  reported. One of a scan that did not complete says only that, and why in general
  terms. Neither says "safe", "unsafe" or "exploitable".

An engine that matches keywords to judge something else, such as `verify-process`
looking for the steps of an argument, proves nothing about what it judges and stays
`UNVERIFIABLE`.

## Mapping

| Verdict | Truth | Admission (typical) |
|---------|-------|---------------------|
| `VERIFIED`, valid | proven safe | ADMIT |
| `VERIFIED`, unsafe | proven unsafe | **DENY** |
| `UNVERIFIABLE` | not proven | DENY (fail-closed) |
| `BLOCKED` | verification failed | DENY (fail-closed) |

## Rejected alternatives

- **`VERIFIED` ⇒ safe to run.** Admits proven-unsafe code.
- **"unsafe" ⇒ `BLOCKED` / not verified.** Hides that the danger was proven; loses
  the truth guarantee.
- **"a pattern matched" ⇒ `UNVERIFIABLE`.** The Action's scan modes did this until
  #841, while `/verify/code` gave the same finding `VERIFIED`. `UNVERIFIABLE` then
  meant both "we found it" and "we could not look".

## Consequences

- Truth and admission are independently legible.
- Proven-unsafe code is both *known* (VERIFIED) and *stopped* (admission DENIED).
- Fail-closed: `UNVERIFIABLE` and `BLOCKED` never admit.
