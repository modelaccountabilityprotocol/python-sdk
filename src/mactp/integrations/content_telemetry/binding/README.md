# Binding: Content Telemetry 1.0 — schema mapping

*Moved here from the map repository on December 30, 2026: the binding is part of this integration, not of MAP. Section references to the MAP specification ("SPEC §n") are to MAP 0.1 as released, at [`validator-v0.1.0`](https://github.com/modelaccountabilityprotocol/map/blob/validator-v0.1.0/SPEC.md); section 12 covers MAP 0.2.*

*Binding name `ct`. Against Content Telemetry Specification 1.0 (SPUR Coalition `telemetry` repository, `main` @ 7da55f2). "CT §n" refers to a section of its `SPECIFICATION.md`; "section n" refers to this document. Reference tool: `mactp-ct`, in the MAP Python SDK (`mactp.integrations.content_telemetry`; section 10).*

This document maps MAP-Core records and events onto Content Telemetry (CT). It is the only place MAP refers to CT normatively. MAP-Core does not depend on it: remove this binding and every MAP record and event stays valid and means the same thing.

## 1. Relationship

| | MAP | CT 1.0 |
|---|---|---|
| Written for | Agent builders, users, settlement operators | Content owners and their reporting chain |
| Unit | A claim in an output | A content item crossing a lifecycle boundary |
| Lifecycle events | 7 types | 7 types (CT §5.3), 1:1 with MAP's (section 3) |
| Measurement events | 4 types (scored, attributed, contested, citation verified) | None: "detection results belong to verification tooling" (CT §4.4) |
| Citation classification | Stance × usage, measured per unit (segment or claim) | `citation_type`, claimed per citation |
| Evidence | The record | An opaque `data.evidence` reference (CT §6.8) |

MAP is a superset at the event level and the classification level. The projection to CT therefore loses information but never adds any. CT's own design leaves the gap MAP fills: CT §4.4 (third-party detection is verification tooling), CT §6.5 (attributing a paraphrase or translation to its source passage is "verification-layer work"), CT §10 (attribution algorithms are the consumer's choice), CT §12.1 (output-side reuse reporting was withdrawn from v1).

## 2. Projection rules

The SPUR view (`mactp-ct view`) follows three rules:

1. **Claims stay claims.** Only lifecycle events become CT events. Measurement events never do, for two reasons. CT §4.4 puts detection outside its content event types. And although CT §5.3 lets implementations define namespaced extension types, CT's published `EventType` enum is closed and CT §11.1 says new types "require a schema extension", so a CT document carrying `map.*` event types fails CT's core schema. Measurements reach CT consumers as the MAP record referenced from `data.evidence`.
2. **Nothing is invented.** A CT field is set only from a MAP field with the same meaning. When MAP cannot supply something, the CT field is left out and the report says why.
3. **Privacy follows CT.** Turn fields above the CT privacy level are dropped (CT §5.5). A record paired with an `intent` or `minimal` turn is served in redacted form. When neither a turn event nor `bindings.ct.privacy_level` gives a level, the view assumes `minimal`.

## 3. Event types

| MAP | CT | Notes |
|---|---|---|
| `content_retrieved` | `content_retrieved` | `observer` → `source_role`. |
| `content_ingested` | `content_grounded` | Same boundary: entry into the generation context (CT §4.3, §6.4). MAP uses a different name because "grounded" means *supported by sources* to most developers, and that is what MAP measures. |
| `content_cited` | `content_cited` | `data.usage` → `citation_type` (section 5). |
| `content_presented` | `content_presented` | |
| `content_engaged` | `content_engaged` | |
| `turn_started`, `turn_completed` | same | Privacy gating (section 8). |
| `output_scored` | — | In the record behind `data.evidence`. |
| `content_attributed` | — | Same. The measured counterpart of CT's per-grounding and per-citation counting models (CT §10.1). |
| `content_contested` | — | Same. |
| `citation_verified` | — | Same. The measured counterpart of CT's `citation_type`. |

Ingestion events whose `data.tier` is `system`, `operator` or `user` are not projected by default: MAP scores that content, but it has no content owner for CT to report to. `--include-tier` adds a tier.

## 4. Field mapping

### 4.1 Envelope

| MAP event | CT event | Rule |
|---|---|---|
| `event_id` | `id` | UUID derivation (section 7). `bindings.ct.event_id` overrides; references follow it. |
| `type` | `type` | Section 3. |
| `timestamp` | `timestamp` | Unchanged. |
| `observer` | `source_role` | On `content_retrieved` only. `scorer` never reaches CT. |
| `session_id` | session `session_id` | UUID derivation. One CT session document per MAP session. |
| `turn_id`, `output_id`, `output_element_id`, `content_id` | same | Unchanged. |
| `content_url` (IRI) | `content_url` (URI) | IRI → URI (section 7). |
| `rights.license_ref`, `rights.terms_ref` | `license_ref`, `terms_ref` | Unchanged; CT requires `terms_ref` to be preserved. |
| `citation_ref` | `citation_id` | On `content_presented`. UUID derivation. |
| `presentation_ref` | `presentation_id` | On `content_engaged`. UUID derivation. |
| `model.id` | `turn.model_id` | On turn events, subject to privacy gating. |
| `bindings.ct.content_telemetry_id` | `content_telemetry_id` | |
| `bindings.ct.ctx_token` | `ctx_token` | On `content_engaged`. |
| `record` | — | Measurement events only. |

CT session fields: `agent_id` comes from `--agent-id`. `started_at` and `ended_at` are the first and last projected timestamps. `conformance_level` is the highest level the events reach, and it is informational: the authoritative declaration is the emitter's manifest (CT §5.7).

### 4.2 Data profiles

| MAP `content_ingested.data` | CT `content_grounded.data` |
|---|---|
| `scope` | `scope` |
| `chars` | `chars_ingested` |
| `tokens` | `tokens_ingested` |
| `cached`, `provenance`, `content_version`, `content_last_modified`, `content_hash`, `media_type` | same |
| `tier`, `chunk_id` | — (MAP only) |

| MAP `content_cited.data` | CT `content_cited.data` |
|---|---|
| `usage` | `citation_type` (section 5) |
| `position`, `content_hash`, `excerpt_hash`, `excerpt_chars`, `excerpt_tokens`, `media_type` | same |
| `bindings.ct.url_verified` (envelope) | `url_verified` |
| `chunk_id`, `claim_ids` | — (MAP only) |

Retrieval, presentation and engagement data already use CT field names (MAP §11.2) and pass through. Turn fields map name for name.

### 4.3 Records

A record is never translated into CT fields. It is referenced. These record fields hold the same values as CT fields by construction, because MAP's text and hash rules (MAP §4) match CT's:

| MAP record | Equals CT |
|---|---|
| `chunks[].content_hash` | `content_grounded.data.content_hash` and `content_cited.data.content_hash` for that chunk |
| `chunks[].chars` | `content_grounded.data.chars_ingested` |
| `segments[].excerpt_hash` | `content_cited.data.excerpt_hash`, when the segment is the cited excerpt |
| `sources[].content_url`, `content_id`, `content_version` | same-named CT fields (URL after IRI → URI) |
| `sources[].rights.license_ref`, `terms_ref` | `license_ref`, `terms_ref` |
| `context.session_id`, `turn_id`, `output_id`; `segments[].output_element_id` | same-named CT fields (session id after UUID derivation) |
| `evidence[].citation_ref` | `content_cited.id` after UUID derivation, or `bindings.ct.citation_event_id` |
| `model.id` | `turn_completed.turn.model_id` |

## 5. Stance, usage and `citation_type`

CT's `citation_type` mixes two things: the *form* of reuse (quote, paraphrase, reference) and the *intent* of the output (`contradiction`: "content that was retrieved but explicitly disagreed with", CT §6.5). MAP measures these separately: `usage` covers form and rebuttal, and `stance` covers what the source does to the claim's truth. `citation_type` is a function of usage alone:

| MAP `usage` | CT `citation_type` |
|---|---|
| `quote` | `direct_quote` |
| `paraphrase` | `paraphrase` |
| `translation` | `paraphrase` (CT §6.5 classes a translated citation as `paraphrase` or `reference`) |
| `reference` | `reference` |
| `rebuttal` | `contradiction` |
| absent | `unclassified` |

**Stance does not map to `citation_type`.** In particular, `refutes` is not `contradiction`:

- CT `contradiction`: the output disputes the source. CT §6.5 says such content "should not receive positive credit".
- MAP `refutes`: the source contradicts what the output asserts. Often the output is wrong and the source is right.

Treating `refutes` as `contradiction` would deny credit to the source that caught the error, and would record the agent's mistake as a deliberate rebuttal. MAP reports that case as a `citation_verified` event with verdict `refuted`.

**Reading CT into MAP** (for example, importing a CT session to score it): `direct_quote` → `quote`, `paraphrase` → `paraphrase`, `reference` → `reference`, `contradiction` → `rebuttal`, `unclassified` → absent. The only loss in the round trip is that a translation comes back as `paraphrase`.

**Claimed vs measured.** On `content_cited`, `data.usage` is the agent's claim. On an evidence edge, `usage` is the scorer's measurement. `citation_verified` compares the two through the table above (MAP §11.3). A CT consumer can compute the same comparison from the record behind `data.evidence`.

## 6. `data.evidence` and `bindings.ct`

### 6.1 Evidence entries

The view adds one entry per matching record to `data.evidence` (CT §6.8):

```json
{ "scheme": "https://modelaccountabilityprotocol.io/map/0.1",
  "ref": "https://records.example.com/r/01JB8XQF3K7R9N2VYD4M5TZC8W",
  "digest": "sha256:…" }
```

- **On `content_grounded`:** each record of the same turn that has a chunk with the event's `content_hash`. For session-scoped ingestion without a turn, every record of the session that has the chunk.
- **On `content_cited`:** the record for the event's `output_id`.
- `ref` is `--record-base-url` followed by `record_id`. `digest` is SHA-256 over the JCS form of the record **as served**, which is the redacted form where section 8 requires it. The view writes the served records next to the CT output.
- MAP's scheme requires both `ref` and `digest`, although CT makes them optional, so the record stays independently verifiable. Schema: [`schemas/0.1/bindings/ct/evidence-entry.schema.json`](schemas/0.1/bindings/ct/evidence-entry.schema.json).
- CT interprets nothing in the entry. Which schemes a consumer trusts is that consumer's evidence-profile policy.

### 6.2 Members

Schema: [`schemas/0.1/bindings/ct/members.schema.json`](schemas/0.1/bindings/ct/members.schema.json). These members carry values that exist only because of CT.

| On | Member | Meaning |
|---|---|---|
| record | `privacy_level` | CT privacy level of the turn the record scores. Rule `MAP-CT-PRIVACY`: at `intent` or `minimal`, the record MUST be redacted. |
| record | `session_id` | CT session id, when it is not the derived value. |
| source | `content_telemetry_id` | `Content-Telemetry-ID` of the retrieval (CT §7.2), for joining origin/edge events. |
| evidence | `citation_event_id` | id of a CT `content_cited` event emitted outside MAP. |
| event | `content_telemetry_id`, `event_id`, `url_verified`, `ctx_token` | As in section 4.1. |

## 7. Identifiers and URLs

- **UUIDs.** CT requires UUIDs for `session_id` and for event `id`, `citation_id` and `presentation_id`. MAP allows any string. A MAP identifier that is already a UUID passes through, lower-cased. Anything else becomes UUIDv5 in the namespace `uuid5(NAMESPACE_URL, "https://modelaccountabilityprotocol.io/ns/ct-id")`. The derivation is deterministic, so references stay joined, and a CT consumer can recompute it. The view reports every derived id, and refuses to project a session in which two MAP ids map to the same CT id (UUIDs that differ only in case).
- **URLs.** MAP's `content_url` is an IRI. CT's is a URI. The view applies RFC 3987 §3.1: IDNA for the host and UTF-8 percent-encoding elsewhere, leaving existing percent-escapes untouched. Example: `…/gewinn-übersicht` becomes `…/gewinn-%C3%BCbersicht`.

## 8. Privacy

| CT level | Turn fields the view drops | Record served |
|---|---|---|
| `full`, `summary` | none | full |
| `intent` | `query_text`, `response_text` | redacted |
| `minimal` | also `query_intent`, `topics`, `response_type`, `response_mode`, `model_id`, `ad_rendered` | redacted |

The level comes from the turn events that carry one (`turn_completed` wins over `turn_started`), then from the `bindings.ct.privacy_level` of the record for that turn, and otherwise defaults to `minimal`. Turn and record always get the same level. A `summary` turn can carry summarized text, so it gets the full record. Producers that want to be stricter can redact at any level.

## 9. What does not map

| MAP only | CT only (not produced by the view) |
|---|---|
| Claims, segments, stances, entailment, contribution: the record | Manifests and conformance declarations (CT §8) |
| Measurement events | Coverage declarations (CT §5.7.6) |
| `usage: translation` as distinct from paraphrase | Origin and edge enrichment that MAP did not observe (CT §6.2–6.3) |
| `system` / `operator` / `user` / `tool` content tiers | `ctx_token` issuance and resolution (CT §7.4) |
| `qualifies` and `mentions` stances | Transport, delivery formats, routing, the `Content-Telemetry-ID` header |
| The `unattributed` remainder of each claim | The separate SPUR accreditation profile (`telemetry-profile` repository): `delivery_id`, `supplying_intermediary` |

## 10. The tool

The reference tool is `mactp-ct`, in the MAP Python SDK (`mactp.integrations.content_telemetry`, extra `mactp[ct]`). It was `map-spur` in `map-validate` until December 8, 2026; Content Telemetry is a binding, not core MAP, so the export moved to the SDK's integrations. It reads MAP 0.1 records with their events, and MAP 0.2 records (section 12), one version per run.

```bash
mactp-ct view --records run.jsonl --agent-id agent.example.com \
  --record-base-url https://records.example.com/r/ --out spur/                  # MAP 0.2 log
mactp-ct view --events session.jsonl --records rec/*.json \
  --agent-id agent.example.com --record-base-url https://records.example.com/r/ --out spur/
mactp-ct view --records rec/*.json --assert-ingestion --out spur/   # records only
mactp-ct derive --events session.jsonl --records rec/*.json         # MAP measurement events
```

`view` writes `ct/session-<uuid>.json` (a CT 1.0 session document), `records/<record_id>.json` (each record as served) and `findings.json`. The findings file holds the MAP measurement events and a report: derived ids, encoded URLs, skipped and unprojected events, privacy drops, other dropped fields (CT-prohibited `ip_hash`, a `provenance` inconsistent with `cached`), redacted records, and **findings**. Findings are citations that are not `consistent`, attributed chunks that were never cited (support without credit), and contested chunks.

`--assert-ingestion` is for producers that have records but no event stream. It asserts that the producer is the agent, and that every chunk in each record entered the generation context. It emits one `content_grounded` per chunk and no citations, because a record does not say what the output displayed as a citation.

The SDK's tests (`python-sdk/tests/test_content_telemetry.py`) validate the view against CT's own schemas and application-layer checks (`tests/validate.py` in the CT repository) when `CT_REPO` points at a checkout. Golden output for the fixture session is in `python-sdk/tests/fixtures/content_telemetry/view-golden/`.

## 12. MAP 0.2 records

*Added December 8, 2026, with the MAP 0.2 draft (SPEC.md). Sections 2–9 describe MAP 0.1 events and records; this section says what changes for 0.2.*

MAP 0.2 has no event stream in its core: a record already states what was in the step's context (`sources`, `chunks`) and what the output cites (`citations`). So the CT lifecycle events that a 0.1 producer had to emit come from the records themselves:

| CT event | From a 0.2 record |
|---|---|
| `content_grounded` | One per chunk of a source whose `kind` is `document`, `tool_result`, `agent_output` or `memory` and whose `tier` is reported (default `retrieved` and `tool`, as in section 9). The request and the mandate are never reported. `data`: `scope: turn`, `content_hash`, `chars_ingested`, `media_type`, `content_version`. |
| `content_cited` | One per entry of `citations`. `output_id` is `context.output_id`, else `output.output_ref`. `data.citation_type` from the citation's `usage` (section 5); `content_hash` from the cited chunk; `excerpt_hash` and `excerpt_chars` from the cited segment; `url_verified` from `citations[].bindings.ct`. |
| `content_retrieved`, `content_presented`, `content_engaged`, `turn_started`, `turn_completed` | Not in a 0.2 record. A host that sees them may still pass them in, in the event format of section 3; they are projected as before. When the stream already cites an output, the stream's citations are used and the record's are not. |

- **Session.** `context.session_id`, else the record's `step.run_id`. `bindings.ct.session_id` still overrides.
- **Content identity.** CT needs `content_url` or `content_id` on content events. A source without either gets a derived `content_id`: `map:call:{record_id}:{action_id}` for a tool result (the call it came from), `map:record:{record_id}` for another agent's output, else `map:{record_id}:{source_id}`. The report lists each derived id.
- **Evidence.** `data.evidence` uses the scheme `https://modelaccountabilityprotocol.io/map/0.2`; `digest` is the 0.2 record digest (JCS without `attestation.signature`) of the record as served.
- **Privacy.** As section 8. A 0.2 record is served redacted (SPEC.md §4.6: no chunk text, argument values, outcome content, rationale text, or claim text in the attribution extension) when the paired turn requires it or no level is known.
- **Findings** (MAP-side, never projected): each `evidence_weights` entry; and, when the record carries the attribution extension, per run: citation verdicts (section 5's rules, using the run's edges for the citation: those naming its `citation_id`, else those on the cited chunk for the cited segment or its claims), content with contribution that was never cited, and content that refutes the output. Without the extension there are no verdicts: a 0.2 citation carries no stance.
- One run of the tool takes records of one `map_version`.

The SDK's tests check the 0.2 view against CT's conformance runner (CT @ 7da55f2) on the level 1 and level 4 fixture logs of `map-spec/fixtures/0.2/`.

## 11. Open items for the CT maintainers

These go into a human-written proposal to the CT repository. CT's `proposals/README.md` asks contributors not to have an AI turn a proposal into formal spec language before the maintainers confirm alignment.

1. Register an output-side evidence scheme for `data.evidence`, with MAP as the first implementation. How should an evidence profile be structured and listed?
2. CT §5.3 permits namespaced extension event types, but the published schema's `EventType` enum rejects them. Should measurement results travel only as evidence references, or should there be an extension mechanism that still validates?
3. `citation_type: contradiction` vs measured refutation (section 5). Would CT note in its §6.5 that a citation whose source contradicts the output is not a `contradiction` citation?
4. At `minimal`, CT drops `model_id` from the turn. Should the referenced evidence record also omit `model.id`? The record sits behind an access-controlled `ref`, so the view keeps it today.
5. Co-design of OpenTelemetry attributes with the proposed CT registry (see [otel/attributes.md](https://github.com/modelaccountabilityprotocol/map/blob/main/otel/attributes.md)).
