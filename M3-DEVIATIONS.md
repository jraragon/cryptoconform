# M3 — Accumulated Prospective Deviation Entry

**Status:** frozen with M3.6. Single entry, consolidating every prospective
deviation M3 required in order to make the instrument executable without
falsifying results.

## The distinction this entry exists to keep

    M2 historical freeze remains UNTOUCHED
    M3 prospective remediation defines the instrument FROZEN FOR M4

Nothing below edits a frozen M0, M1 or M2 artifact. The Design Freeze v0.6,
the Experimental Evidence Base v0.13 and the Experimental Harness v0.26 stand
as written, and the M2 TAR `4869a991…` at commit `18f157b7` is unmodified.
What follows are corrections made *forward*: the instrument M4 will run is
defined by M2's frozen contracts **as amended here**, and every amendment is
recorded because a silent one would make the frozen documents unreliable as a
record rather than merely incomplete.

## The assumption that failed

One implicit premise runs through almost every item:

> M0 and M2 assumed that every **applicable** relation would retain at least one **scoreable** result at class level.

M3 falsified it three times, for three different reasons, each found before
any scored data existed. Neither the applicability matrix nor M2.4.5's
planning decision was wrong; the gap was between applicability and
scoreability, which the frozen model had no way to express.

## D1 — Completeness measures obligation, not planning

*Touches:* Harness v0.26 §5.7 (completeness gate),
`MutationInstanceResult.complete`.

    RequiredEvidence(i,R,σ) = Applicable(R) ∧ Eligible(i,R)
                            ∧ Executable(i,R,σ) ∧ StructuralComparable(i,R)

    Planned ≠ Required

The structural plan is **not** pruned: `Planned(c,R) = Applicability(o,R)`
still holds, so the ledger keeps the historical fact that a relation was meant
to be observed. Only the obligation changed. The eligibility and comparability
parameters are optional, so every pre-existing M2 caller keeps its exact
previous behaviour — with nothing recorded, `Required` reduces to
`Executable`, which is what the frozen gate already computed.

*Measured effect:* 124 observations across 26 pairs stopped being permanent
outstanding obligations without leaving the plan.

## D2 — A partial scientific result, and NonScoreable

*Touches:* the shape of a class's scientific result. `RelationSpectrum` and
`MutationResult` are **not** modified.

    ScientificResult(c) = ( r̃(c), NonScoreable(c) )

An applicable-but-unscoreable relation is represented **outside** the
spectrum, because none of `pass`/`fail`/`n/a` can hold it honestly: `pass`
would fabricate conformance from the absence of a fail, `fail` would assert
an unobserved divergence, and `n/a` would deny an applicability the matrix
asserts. A missing key therefore carries exactly one meaning —
`R ∉ observedSpectrum ⟺ ∃ NonScoreableCell(c,R)` — and inapplicable relations
are materialised as `n/a` rather than omitted.

`PhaseCScientificMutationResult` is a **separate M3 type**. A fully scoreable
class reduces to `RelationSpectrum` losslessly; a partial one deliberately has
no M2 representation, since constructing one would require fabricating the
cells this deviation exists to avoid.

*Measured effect:* `aggregateRelation` stopped throwing on `|Sᵢ(c)| = 0`,
which had been withholding the **entire** `MutationResult` — including
perfectly good `R_val`/`R_err`/`R_cap` evidence — for 24 of 71 classes.

## D3 — Three causes, and only one is environmentally reversible

*Touches:* new vocabulary; `NonExecutionReason` is **not** reused, since it
answers "why could this *scope* not run" and is environmental.

| Cause | Meaning | Reversible by declaring a backend |
|---|---|---|
| `contractually-non-eligible` | `EligibleSet(c,s,R) = ∅` — no producer→consumer flow | **no** |
| `zero-executable-support` | `Sᵢ(c) = ∅` — no scope executable on these backends | **yes** |
| `structurally-non-comparable` | a frozen premise the evaluator needs can never be satisfied | **no** |

This taxonomy is **required to interpret the M4 dataset and M5's analysis**.
An absent cell means something different in each case, and only the middle one
is an artefact of the environment rather than of the contract.

## D4 — InteropEligibility

*Touches:* a dimension the frozen model did not have.

    Applicability(o,R) → InteropEligibility(c,s) → ScopeExecutability(c,s,σ) → Execution

Pre-derived normative registry, consumed by the assembler and **refuted** by
an independent probe (`Derive ≠ Registry ⇒ FAIL`, never `Registry ← Derive`).
Class default plus stimulus override; 71 classes, 81 pairs, one genuine
override. Population: `81 = 55 eligible + 16 producer-blocked + 10
no-operational-input`.

Collapsing this into `PlannedExecutability` was measured and rejected: it
drives 24 of 71 classes into `|Sᵢ(c)| = 0`, whose consequence is withholding
the whole class.

## D5 — StructuralComparable

*Touches:* `Comparable_R` preconditions, which the frozen model expressed
only as runtime conditions.

    StructuralComparable(c,s,R)  ≠  Comparable_R(Evidence)

The first is **pre-experimental**: ground truth, eligibility and the normative
shape of the fixture, and nothing else. No backend can decide it. The second
is the evaluator's own full precondition and is unchanged.

    StructuralComparable = false            → NonScoreable, no obligation
    true ∧ ¬Comparable_R(E)                 → insufficient-evidence → incomplete

`true` is a **bound, not a promise**: it means only that no pre-registered
barrier is known. There is deliberately no third `unknown` value — undecidable
before execution means the relation stays *required* and resolves at run time,
which is what preserves `insufficient-evidence`.

For `R_interop` the general dimension is defined **through** the frozen
taxonomy rather than over it, so the specialised provenance is preserved:
`StructuralComparable_interop(c,s) ⟺ Eligibility = eligible`, and the recorded
cause stays `contractually-non-eligible`.

*Measured effect:* 41 of 90 pairs for `R_err` and 11 of 90 for `R_val` carry a
pre-registered barrier; 41 of 79 classes could not otherwise have produced a
`MutationResult` at all. The same **eleven declarative fixtures** are
non-comparable in `R_val`, `R_err` and `R_interop` simultaneously.

## D6 — EvidenceBundle v2.0

*Touches:* the serialized contract. Version raised rather than reused, because
a v1.0 reader would otherwise assume every class carries a total `r(c)`.
v1.0 bundles remain readable; they predate partial results and are valid on
their own terms.

`mutationResults` is **kept** and `scientificResults` **added**, not
substituted. They are not two independent sources of truth:
`assertBundleConsistency` requires a reducible class's projection to reproduce
its `MutationResult` exactly, a partial class to carry none, and neither
collection to contain a class the other lacks.

`unscoredClasses` is replaced by typed `OmittedClass` — its `reason` was an
exception message doing duty as science — and its meaning narrowed to the
genuine case, with a coverage invariant ensuring no class vanishes between
plan and dataset.

## D7 — registryEntryHash

*Touches:* M3.1's own closure requirement 3, which had no implementation.
`gamma0Ref` carried `registry:<mutationId>` — a **name**, which survives a
change of content.

    EvidenceBundle --registryEntryHash--> FrozenRegistry --> Γ₀(c) --> σ(c)

Bound to content: `mutationId`, operation, sorted `Γ₀`, mechanism and the
scored stimulus set. Deliberately **not** `expectedSpectrum` (a prediction)
nor stimulus descriptions (prose): changing a prediction must not invalidate a
frozen result, and changing `Γ₀` must. Per entry, so a class added later
cannot invalidate results that never referred to it.

Without it, `σ(c)` — and therefore `DiagnosticGain` — is not computable from
the dataset at all.

## D8 — The plan→evidence NonExecution bridge

*Touches:* a correspondence designed in M3-H9.3a-3.1 that had no producer
anywhere in Phase C: the fact lived only in `coverage.planned`.

The bridge **reuses** the frozen reason vocabulary rather than re-deciding it,
and weakens nothing: `toRelationValue` still returns `undefined` for
`not-executed`, so the fact is now visible in the evidence without becoming
able to cross into a spectrum cell.

    persistence of the fact  ≠  scoring of the fact

## D9 — M3-H12, cross-operation pattern identity

*Touches:* the evaluable form of `D(o)`, `U_D(o)`, `DetectionGain`,
`DiagnosticGain` and `Keep`. **Inherited from M0 and independent of the
partial-evidence work**: it would exist unchanged if every class had a
complete vector.

`n/a` participates in literal vector equality and `n/a ⟺ Applicability = 0`,
which is per-operation. Wherever two masks differ, `r(cᵢ) ≠ r(c_j)` follows
with no observation: **11 of 15 operation pairs and 1756 of 2577
cross-operation class pairs (68 %)**. HKDF's mask is shared with none, so
`Keep(HKDF)` held *by construction* before M4 — making the hypothesis
pre-registered as "HKDF could legitimately disappear" irrefutable as
formalised.

The repair rests on one structural fact rather than a compensation: inside
`J(oᵢ,o_j) = A(oᵢ) ∩ A(o_j)`, `n/a` cannot occur. H11 and H12 then compose
into one comparison domain, `C_ij = S_{cᵢ} ∩ S_{c_j} ⊆ J`, with an asymmetric
verdict: *different* needs one witness, *same* needs the full `J`, anything
else is *undetermined*.

    missing evidence cannot create detection, distinction, exclusivity, or necessity

**D-051, D-052, Π_R intra-operation, Coverage, Marginal and D-065's candidate
selection are unchanged**: `M_o` and `Mut(o)` are both per-operation, so the
diagnostic machinery is confined to a constant mask.

## D10 — Analysis disposition to M5

*Not a deviation but a scope boundary*, recorded here so it is not later read
as M3 debt.

`Dist`, `H^obs`, `Δ^obs`, `DetectionGain^safe`, `DiagnosticGain^safe`,
`Keep^safe` and `O_min` are M5 analysis machinery. Phase C needs none of them
to produce or validate the EvidenceBundle. M3's obligation is that the frozen
dataset **suffice** to compute them, not that it compute them.

    M3 = instrument          M5 = scientific analysis machinery

## Known residual exposure

`makeMutationResult` remains reachable with a partial spectrum through an
explicit `as RelationSpectrum` cast. Production reaches it only through the
strict `toRelationSpectrum` bridge, which refuses on any `NonScoreableCell`
and never fills an absent cell. Recorded as a **type-level residual exposure,
production-unreachable**, and left frozen: changing an inherited M2 signature
to prevent a deliberately unsafe cast would not buy a guarantee equivalent to
the cost of moving that boundary. The freeze gate proves the reachability
claim rather than asserting it.

## Methodological note

Every item above was found **before** any scored data existed. At several
points a plausible fix was available and measured rather than adopted:
restricting the mutation universe would have inflated diagnostic
identifiability by removing the classes a surviving class collides with;
scoring an unobserved relation `pass` or `n/a` would have fabricated a result
or denied an applicability; and a micro-contract's own fail-closed clause
halted implementation rather than let a provenance citation be invented for a
claim no clause supports. With scored data in existence, each of those choices
would have had a visible winner.
