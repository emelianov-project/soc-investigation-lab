# v0.5.0 — Investigation Workflow contract

**Status — Planned.** This document defines the implementation and acceptance
criteria for v0.5.0. The released pipeline ends at the v0.4.0 in-process
Alert queue. The operations below are proposed domain interfaces. They have
no runtime implementation yet.

## Purpose and entry point

A Level 1 analyst needs to explain what triggered an Alert, what additional
facts support or contradict it, and why the analyst reached a conclusion or
requested Level 2 review.

```text
Released   Windows Event XML → NormalizedEvent → DetectionMatch → Alert
Planned    Acknowledged Alert → Investigation → evidence and observations
                                         → decision and closure, or L2 handoff
```

[Event Processing](../architecture/event-processing.md) supplies a typed event.
The [Detection Engine](../architecture/detection-engine.md) explains why one
rule matched that event. [Alert Management](../architecture/alert-management.md)
owns the match and handles queue work. Investigation consumes an existing Alert
directly. It never runs parsers, loads or reevaluates rules, reconstructs a
trace, or interprets a match as proof of malicious activity.

## Primary Alert and identity

`start_investigation(alert, investigation_id, analyst_id, started_at)` requires
one fully validated `Alert` in `AlertState.ACKNOWLEDGED`. Acknowledgement makes
the choice to take up queue work explicit. A `NEW` Alert must first be
acknowledged through the existing Alert operation. Reject a `CLOSED` Alert
without reopening it. Acknowledgement alone starts no Investigation.

Each Investigation has exactly one fixed primary Alert. An analyst can start
separate reviews of the same eligible Alert with distinct Investigation IDs.
This allows independent assessments without a registry or a global uniqueness
check. The caller must keep Investigation IDs unique in its own collection.
Repeating a start with identical inputs yields equal values and registers
nothing. There is no automatic linking, deduplication, or multi-Alert case.

Capture the Alert as supplied at start. Later changes to a separately held
Alert, including closure, have no effect on work already started. Eligibility
is checked against the supplied snapshot, with no lookup of a newer version.
No Investigation operation changes Alert state, timestamps, severity, priority,
or queue membership. The [released Alert contract](../alert-management-scope.md)
continues to govern those operations.

## Minimum domain values

All rows below are required capabilities for v0.5.0. Keep one frozen
`Investigation` value and derive the read views from its owned records.

| Value | Required contents and invariants |
| --- | --- |
| Identity and origin | Stable `investigation_id`, opening `analyst_id`, `started_at`, and one detached `source_alert`. Derive the Alert ID, severity and priority from this snapshot. |
| Work history | An initially empty, ordered tuple of typed evidence, note, decision, closure or handoff records. Each record has an explicit `record_id`, `analyst_id` and `recorded_at`. Only the operations below may append. |
| Status and time | Derive `status` from the terminal record, otherwise `open`. Derive `updated_at` from the last record, otherwise `started_at`. |
| Evidence and notes | The primary evidence is always available. Additional events and analyst notes are optional, each exposed in recording order. |
| Verdict and handoff | Derive the verdict from at most one decision, initially `undecided`. A single optional handoff is present exactly when status is `escalated`. |
| Timeline | A deterministic read-only tuple derived from the source and history. No second editable copy of facts or conclusions. |

A single append order preserves the sequence of equal-time actions. Derived
fields cannot disagree with the records. Callers must retain the returned value
for the next operation. The domain provides no shared session or durable log.

### IDs, clocks and bounds

- All new IDs are explicit strict strings of 1–128 ASCII characters matching
  `[a-z0-9]+(?:-[a-z0-9]+)*` in full. Analyst IDs are opaque, public-safe
  attribution labels. They confer no permissions. Never derive IDs from event
  text or personal identifiers.
- Use the source `alert_id` as the primary evidence key. Other evidence keys
  are their record IDs. Within one Investigation all record IDs must be unique
  across kinds and distinct from the primary key. Investigation IDs and
  analyst IDs have separate roles. The same analyst can record many actions.
  These keys are independent of Windows event IDs and optional record numbers.
- Supply timezone-aware `datetime` values. Normalize workflow instants to UTC
  before comparison and storage. Reject strings, naive times, invalid offsets,
  conversion errors and out-of-range instants. Require
  `started_at >= source_alert.updated_at` and each new
  `recorded_at >= updated_at`. Equality is legal. No clock, UUID, random
  source, filesystem, environment lookup or global state supplies defaults.
- Accept up to 256 additional evidence records and 256 notes per Investigation.
  A citation list is an ordered tuple of at most 32 distinct evidence keys.
  These limits bound a single in-memory review and leave room for a decision
  and terminal action even when the evidence and note limits are reached.
  Reject excess input atomically.

## Operations and lifecycle

Except for start and reads, each operation takes the current Investigation,
the three common record fields and the operation-specific fields below. A
successful change returns a new validated Investigation. Direct field
assignment and arbitrary history replacement are forbidden.

| Operation | Open, undecided | Open, FP or TP recorded | Closed | Escalated |
| --- | --- | --- | --- | --- |
| `add_evidence`, `add_note` | Append, stay open | Reject | Reject | Reject |
| `record_verdict` | Record FP or TP, stay open | Reject | Reject | Reject |
| `close_investigation` | Reject | Append closure, become closed | Replay only | Reject |
| `escalate_investigation` | Append handoff, become escalated | TP only, become escalated | Reject | Replay only |
| `get_timeline` | Read | Read | Read | Read |

The status enum contains exactly `open`, `closed` and `escalated`. Start
produces `open`. A verdict freezes its supporting record while leaving
the analyst an explicit choice of disposition. Closure takes only the common
record fields. Escalation records the handoff and ends L1 work in one step.
Both `closed` and `escalated` are terminal. No reopening, rollback, reassignment
or L2 processing is included. This keeps workflow progress separate from the
Alert lifecycle and from the analyst's assessment.

Only an exact replay of the final closure or handoff on its resulting value is
idempotent. Validate all inputs and compare the entire terminal record,
including ID, analyst, UTC instant and payload. Return an equivalent value
without appending or advancing time. Reject any different terminal request.
All other duplicate record IDs fail, even for identical content. Repeating
an operation on the same original input always yields an equivalent result.

## Evidence, provenance and observations

The primary evidence key resolves to the complete Alert-owned
`source_match`. Preserve the TRUE root outcome, rule ID, version and title,
the typed `NormalizedEvent` and every ordered `ConditionTrace` node, including
locations, operands, actual values, absence and redaction markers. Preserve
the original event context, source fields and optional values losslessly.
Keep the match inside the captured Alert so there is only one source of truth.

`add_evidence` accepts a caller-selected validated `NormalizedEvent` and an
`origin_id` identifying its controlled input, such as a synthetic fixture.
Apply the slug rules to this opaque reference. Never resolve it as a path or
URL. Store a detached event snapshot with the common record fields. The
analyst chooses relevance explicitly. A new key may cite the same event again
with different provenance. The domain performs no similarity search.

A citation resolves within the current Investigation to one exact snapshot.
Preserve event source, provider, channel, event ID, computer, occurrence
timestamp and optional record ID alongside the typed facts through that
snapshot. A Windows event ID identifies an event type and cannot identify
an occurrence alone. The origin, recording analyst, recording instant and
append order document how each item entered this review. They provide no
cryptographic proof of custody or independently verified attribution.

`add_note` requires observation text and an optional citation tuple, empty by
default. A note can explain a specific field, cite a trace location, describe a
hypothesis, contradict an earlier observation, or record a gap. It never
becomes a source fact. All citations in notes, decisions and handoffs must
resolve to the primary key or earlier additional evidence in this history.
Reject duplicate, dangling, forward and note references. Preserve citation
order. Corrections require a new record while the review is still undecided.
Editing, deleting or replacing evidence and notes is unsupported.

## Timeline

`get_timeline(investigation)` validates the complete value and returns an
immutable tuple of entries with `kind`, `key`, `occurred_at` (optional),
`recorded_at` and a recording ordinal. Resolve details through the owned
records. The entry kinds are `primary_event`, `start`, `evidence`, `note`,
`decision`, `closure` and `handoff`. The primary event uses the Alert ID, its event timestamp and
`started_at` as its recording time, with ordinal zero. The start entry uses
the Investigation ID and `started_at`, with ordinal one. Each history record
contributes one entry keyed by its record ID in append order, with ordinals starting at two.
The pair of kind and key identifies an entry.

Only primary and additional event entries have an occurrence time, taken
from their event and projected to UTC. Workflow actions use their recording
time. Sort ascending by occurrence time when available, otherwise recording
time, then by ordinal. The ordinal gives a total tie-breaker even when local
offsets differ. A late observation of an older event therefore appears at
the event's original instant while retaining when it was collected. Source
clock skew never changes the monotonic recording rule. Preserve the source
timestamp and never fabricate an occurrence time for a note.

## Analyst decisions and L2 handoff

The verdict enum contains exactly `undecided`, `false_positive` (FP) and
`true_positive` (TP). Only `record_verdict` can set FP or TP. Require an
explicit enum value, a nonempty citation tuple and a rationale identifying
the supporting facts and explaining the conclusion. FP requires evidence
that the signal has a benign or otherwise incorrect explanation. A lack
of evidence alone leaves the verdict undecided. TP requires evidence
supporting the suspected threat. Validation enforces structure and references.
The analyst is responsible for the quality of the reasoning.

The primary evidence alone may be cited when sufficient. No match, severity,
priority, elapsed time or Alert closure determines a verdict. A decision is
final within this review. No revision, clearing, second verdict, automatic
response or implicit closure is permitted.

`escalate_investigation` requires a summary, nonempty evidence citations,
rationale for L2 review, recommended next action and an explicit uncertainty
statement. The resulting handoff includes these fields, recording metadata,
the Investigation and Alert IDs, captured severity and priority, and the
current verdict with its decision rationale and references if decided.
Derive this context from the validated snapshot. Keep references resolvable
against that Investigation without embedding a second event dump.

- When facts are insufficient, keep the review open and record observations,
  or hand it off as `undecided`. State the missing information and the question
  L2 should resolve. This permits timely review without forcing an unsupported
  classification.
- A TP may be closed locally or handed off for further analysis. For a TP with
  no known gaps, say so explicitly. An FP may only be closed. This limits
  handoffs to unresolved concerns and substantiated threats.
- Handoff is a data-only L1 disposition. It sends nothing, creates no ticket,
  and makes no claim that L2 received or accepted the work.

## Validation, failure atomicity and privacy

Revalidate each input and the complete proposed result, including exact types,
field sets, nested Alert and event evidence, record order, ID uniqueness,
limits, references and every lifecycle edge. Reject extra or missing required
fields, coerced values, wrong enum types and malformed snapshots, including
values built by bypassing validation. Validate an existing history as if
appended in order. Never trust a frozen outer object alone.

Use strict plain text for notes, rationale, summaries, recommendations and
uncertainty. Require 1–2,000 Unicode code points per field, including
whitespace, with at least one non-whitespace character. Reject control
characters other than LF, surrogate code points and bidirectional override
or isolate controls. Never truncate or silently rewrite accepted text.
Treat text as inert and untrusted. Escape it for the output context and
redact sensitive values at presentation time. Preserve original evidence
and existing redactions.

Use a small public `InvestigationError` contract with stable reasons such as
`invalid_snapshot`, `ineligible_alert`, `invalid_id`, `duplicate_id`,
`invalid_time`, `out_of_order_time`, `invalid_text`, `invalid_reference`,
`limit_exceeded`, `invalid_verdict` and `forbidden_transition`. Expose only
the reason and an optional allowlisted field name. Never include supplied
values, analyst text, usernames, hosts, credentials, event contents,
`source_data`, trace operands or raw validator diagnostics in error strings,
representations, attributes, causes, contexts, warnings or logs.

Detach mutable inputs on ingestion and expose immutable values or defensive
copies, including through iteration and read views. Failure leaves every
input and earlier result intact and returns no partial history, timeline,
decision or handoff. Equivalent inputs must produce equivalent results.

Apply [SECURITY.md](../../SECURITY.md). Use synthetic events, fictional
analyst IDs, reserved documentation IP ranges and `example.com` domains.
Exclude secrets, personal data and employer, customer or production telemetry.
Never execute fixture commands, analyst text, attachments or malware. No
external lookup, enrichment request or evidence acquisition occurs.

## Acceptance criteria for implementation

The following tests belong to later implementation Issues. Existing
[XML-to-Alert tests](../../tests/integration/test_alert_management_pipeline.py)
cover the released input boundary only.

- Exercise every matrix cell, all source Alert states, independent reviews,
  exact terminal retries, conflicting retries and rejected history rewrites.
- Test ID grammar, size boundaries, invalid enums, unknown fields, bypassed
  validation, duplicate keys and references, late arrivals, equal instants,
  offset conversion, invalid clocks and UTC conversion overflow.
- Check every operation for input immutability and atomic failure. Mutate
  caller-owned nested data and returned copies. Compare the full original
  match, event and ordered trace. Use synthetic sentinels to check diagnostics,
  exception chains, logs and warnings for leaks.
- Run offline Windows Security and Sysmon XML through the released parser,
  checked-in rules, engine, Alert creation and acknowledgement. Start a review,
  cite evidence, record observations, check the exact timeline and exercise
  FP closure, TP handoff and unresolved escalation. Repeat with identical
  inputs. A non-match supplies no Alert. Invalid upstream or downstream
  inputs must yield controlled failures without partial output.

## Deferred functionality

v0.5.0 covers one review at a time. Defer Investigation listing and a second
queue until a concrete cross-review read requirement exists. The existing
Alert queue remains the entry point for selecting work.

IOC and MITRE ATT&CK runtime enrichment belong to v0.6.0, an Investigation
case library to v0.7.0 and the analyst web UI to v0.8.0. Also excluded are
persistence, databases, ORM, migrations, HTTP APIs, login, RBAC, external
integrations, notifications, streaming, live telemetry and SIEM, EDR or SOAR
functionality. The workflow never automates scoring, cross-event or cross-Alert
correlation, analyst verdicts or response actions.

## Prioritized implementation plan

Each row proposes a separate Issue governed by this contract. Dependencies
refer to row numbers. Each stage requires focused offline checks and the
repository quality gate. Publication requires separate authorization.

| Order | Candidate and boundary | Depends on | Acceptance |
| --- | --- | --- | --- |
| 1 | Typed Investigation and record models, including the primary Alert snapshot | Released v0.4.0 | Strict construction rejects inconsistent histories. Defensive reads preserve the full evidence and types. |
| 2 | Start a review from one eligible Alert | 1 | Only acknowledged snapshots start. Repeated inputs are deterministic and the source stays intact. |
| 3 | Append selected event evidence and resolve local citations | 2 | Preserve origin and both times. Reject duplicate IDs, invalid snapshots and excess records atomically. |
| 4 | Append analyst notes | 3 | Test text limits, optional references and corrections. Notes never replace evidence. |
| 5 | Derive the timeline for supported records | 3, 4 | Late events and equal-time entries have stable order. Reading leaves history intact. |
| 6 | Record a verdict and close a decided review | 4, 5 | Require cited rationale, freeze decisions and cover every closure edge and retry in the timeline. |
| 7 | Record an L2 handoff | 6 | Verify TP and undecided payloads, FP rejection, terminal replay and timeline entries without delivery. |
| 8 | Integrate the offline workflow and failure paths | 2–7 | Exercise both XML sources through terminal outcomes, deterministic replay, evidence isolation and safe errors. |
| 9 | Document implemented architecture and offline examples | 8 | Run examples against checked-in synthetic data and verify scope, links and remaining limitations. |
| 10 | Prepare release artifacts | 8, 9 | Verify version and lock consistency, changelog, notes, safe data and local and PR checks before publication. |
| 11 | Publish the reviewed release | 10 | Verify the exact merged commit, tag target, published Release and prior release integrity. Keep later cleanup separate. |
