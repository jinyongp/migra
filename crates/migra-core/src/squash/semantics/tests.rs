//! Pure graph/mapping/selection consistency. This verifier is an explicit spy;
//! these fixtures make no production rewrite/conformance or target-truth claim.
use super::*;
use std::cell::{Cell, RefCell};
fn name(value: &str) -> Name {
    StandardScalars.name(value.into()).unwrap()
}
fn id<T>(value: &str) -> Id<T> {
    StandardScalars.identity(value.into()).unwrap()
}
fn revision(value: &str) -> Revision {
    StandardScalars.revision(value.into()).unwrap()
}
fn artifact(kind: &str, label: &str) -> ArtifactRef {
    let mut fixture = [0; 32];
    fixture[..label.len()].copy_from_slice(label.as_bytes());
    ArtifactRef {
        kind: name(kind),
        format_revision: StandardScalars.positive_int(1).unwrap(),
        digest: StandardScalars
            .digest(name("fixture"), DigestAlgorithm::Sha256, fixture)
            .unwrap(),
        byte_length: label.len() as u64,
    }
}
fn source() -> ArtifactRef {
    artifact("migra.candidate", "source")
}
fn recipe() -> ArtifactRef {
    artifact("migra.ir", "original-recipe")
}
fn runtime() -> ArtifactRef {
    artifact("migra.install_bundle", "original-runtime")
}
fn evidence() -> ArtifactRef {
    artifact("migra.validation_report", "actual-fixture-scope")
}
fn operation(step: &str) -> OperationRef {
    OperationRef {
        candidate: source(),
        step: StandardScalars.step_path(vec![name(step)]).unwrap(),
    }
}
fn obligation() -> ObligationRef {
    ObligationRef {
        id: id("obligation"),
        revision: revision("obligation-revision"),
    }
}
fn profile() -> RuntimeProfileRef {
    RuntimeProfileRef {
        adapter_id: id("adapter"),
        descriptor: artifact("migra.adapter", "descriptor"),
        profile_id: id("exact-profile"),
        runtime_manifest: runtime(),
    }
}
fn schema() -> SchemaRef {
    SchemaRef {
        id: name("fixture.predicate"),
        revision: StandardScalars.positive_int(1).unwrap(),
        digest: artifact("migra.schema", "predicate-schema").digest,
    }
}
fn predicate() -> SchemaBoundPayload {
    SchemaBoundPayload {
        schema: schema(),
        template: artifact("migra.data", "predicate-template"),
        bindings: BTreeMap::new(),
    }
}
fn boundary() -> PreservedBoundary {
    PreservedBoundary {
        kind: PreservedBoundaryKind::TransactionCommit,
        before: vec![operation("apply")],
        after: vec![operation("apply")],
        contract: artifact("migra.data", "commit-boundary"),
    }
}
fn manifest() -> SquashManifest {
    let state = artifact("migra.data", "state");
    SquashManifest {
        kind: SquashKind::MigraSquash,
        format_version: StandardScalars.positive_int(1).unwrap(),
        squash_id: id("squash"),
        source_graph: artifact("migra.data", "graph"),
        source_catalog_revision: revision("source-catalog"),
        source_artifacts: vec![source()],
        parent_squashes: vec![],
        leaf_lineage: vec![LeafLineage {
            leaf: source(),
            through: vec![],
        }],
        range: SquashGraphRange {
            nodes: vec![SquashGraphNode {
                id: name("state"),
                artifact: artifact("migra.data", "node"),
                state: state.clone(),
            }],
            edges: vec![SquashGraphEdge {
                id: name("self-edge"),
                from: name("state"),
                to: name("state"),
                recipe: recipe(),
            }],
            entries: BTreeSet::from([name("state")]),
            exits: BTreeSet::from([name("state")]),
            retained_internal_goals: BTreeSet::from([name("state")]),
            external_dependencies: vec![],
        },
        operations: vec![SquashOperationMapping {
            source: operation("apply"),
            disposition: SquashDisposition::Preserve,
            replacement: vec![],
            rule: None,
            evidence: vec![],
        }],
        entries: vec![SquashEntry {
            id: name("original"),
            condition: SquashEntryCondition {
                structure: state,
                required_obligations: vec![obligation()],
                required_receipts: vec![],
                predicates: vec![],
                active_or_unknown_effects: ActiveEffectPolicy::RequireReconciliation,
                empty_target: false,
            },
            route: SquashRoute::OriginalContinue {
                recipes: vec![recipe()],
            },
            obligations: vec![SquashObligationMapping {
                source: obligation(),
                replacement: None,
                mode: ObligationMappingMode::PreserveOriginal,
                predicate: None,
                evidence: vec![],
            }],
            required_inputs: vec![],
            profile: profile(),
        }],
        rewrites: vec![],
        preserved_segments: vec![PreservedSegment {
            original: vec![operation("apply")],
            reason: name("opaque-original"),
            boundaries: vec![boundary()],
        }],
        reverse_checkpoints: vec![],
        support_policy: artifact("migra.data", "support-policy"),
        compiler: PinnedComponent {
            id: name("compiler"),
            version: "1.0.0".into(),
            manifest: artifact("migra.release", "compiler"),
            assets: vec![],
        },
        profiles: vec![profile()],
        schemas: vec![],
        retained_assets: vec![runtime()],
        provenance: artifact("migra.provenance", "provenance"),
    }
}
struct Verifier {
    authentic: Cell<bool>,
    barrier: Cell<bool>,
    second_operation: Cell<bool>,
    originals_calls: Cell<usize>,
    effects: Cell<SquashEffectState>,
    explicit: RefCell<Option<Name>>,
    unknown_entries: Cell<bool>,
}
impl Verifier {
    fn accepted(&self) -> Result<(), DomainViolation> {
        if self.authentic.get() {
            Ok(())
        } else {
            Err(fail(
                DomainViolationCode::MissingFixedBytes,
                "The trusted fixture owner rejects the exact source/observation scope.",
            ))
        }
    }
}
impl SquashEvidenceVerifier for Verifier {
    fn originals(
        &self,
        _: &SquashManifest,
        _: &[ArtifactRef],
        _: &[ValidationProof],
    ) -> Result<SquashOriginalFacts, DomainViolation> {
        self.originals_calls.set(self.originals_calls.get() + 1);
        self.accepted()?;
        let mut operations = vec![operation("apply")];
        if self.second_operation.get() {
            operations.push(operation("second"));
        }
        Ok(SquashOriginalFacts {
            operations,
            obligations: vec![obligation()],
            required_originals: vec![source(), recipe(), runtime()],
            available_assets: vec![
                source(),
                recipe(),
                runtime(),
                artifact("migra.data", "backup"),
                artifact("migra.ir", "reverse"),
            ],
            lineage: vec![LeafLineage {
                leaf: source(),
                through: vec![],
            }],
            boundaries: if self.barrier.get() {
                vec![boundary()]
            } else {
                vec![]
            },
            source_catalog_revision: revision("source-catalog"),
        })
    }
    fn selection(
        &self,
        manifest: &SquashManifest,
        _: &[Evidence],
    ) -> Result<SquashSelectionFacts, DomainViolation> {
        self.accepted()?;
        Ok(SquashSelectionFacts {
            effects: self.effects.get(),
            entries: manifest
                .entries
                .iter()
                .map(|e| SquashEntryEligibility {
                    id: e.id.clone(),
                    verdict: if self.unknown_entries.get() {
                        SquashEntryVerdict::Unknown
                    } else {
                        SquashEntryVerdict::Eligible
                    },
                })
                .collect(),
            explicit_entry: self.explicit.borrow().clone(),
        })
    }
    fn transition(
        &self,
        transition: &SquashCatalogTransition,
    ) -> Result<SquashTransitionFacts, DomainViolation> {
        self.accepted()?;
        let mut verification = transition.current.verification.clone();
        for reference in &transition.evidence {
            if !verification.contains(reference) {
                verification.push(reference.clone());
            }
        }
        Ok(SquashTransitionFacts {
            observed_catalog_revision: revision("actual-catalog"),
            verification,
        })
    }
}
fn semantics() -> StandardSquashSemantics<Verifier> {
    StandardSquashSemantics::new(
        Verifier {
            authentic: Cell::new(true),
            barrier: Cell::new(true),
            second_operation: Cell::new(false),
            originals_calls: Cell::new(0),
            effects: Cell::new(SquashEffectState::Quiescent),
            explicit: RefCell::new(None),
            unknown_entries: Cell::new(false),
        },
        SquashLimits {
            max_items: 1024,
            max_references: 1024,
            max_payload_nodes: 1024,
            max_payload_depth: 8,
            max_payload_bytes: 8192,
        },
        vec![],
    )
}
fn validate(
    semantics: &StandardSquashSemantics<Verifier>,
    manifest: SquashManifest,
) -> Result<Validated<SquashManifest>, DomainViolation> {
    semantics.validate_squash(manifest, vec![source()], vec![])
}
#[test]
fn preserve_packaging_keeps_originals_and_accepts_source_graph_self_edges() {
    let semantics = semantics();
    let original = manifest();
    let validated = validate(&semantics, original.clone()).unwrap();
    assert_eq!(validated.get(), &original);
    assert_eq!(semantics.verifier.originals_calls.get(), 1);
    assert_eq!(
        semantics.select_squash_entry(&validated, vec![]).unwrap(),
        original.entries
    );
    let mut repeated = manifest();
    repeated.entries[0].route = SquashRoute::OriginalContinue {
        recipes: vec![recipe(), recipe()],
    };
    let packaged = validate(&semantics, repeated).unwrap();
    assert!(
        matches!(&packaged.get().entries[0].route, SquashRoute::OriginalContinue { recipes }
        if recipes == &vec![recipe(), recipe()])
    );
    semantics.verifier.authentic.set(false);
    assert_eq!(
        validate(&semantics, manifest()).unwrap_err().code,
        DomainViolationCode::MissingFixedBytes
    );
    assert!(semantics.select_squash_entry(&validated, vec![]).is_err());
}
#[test]
fn source_operations_obligations_and_exact_catalog_revision_cannot_disappear() {
    let semantics = semantics();
    for (mutation, expected) in [
        ("operation", DomainViolationCode::DuplicateIdentity),
        ("obligation", DomainViolationCode::UnresolvedReference),
        ("preserve", DomainViolationCode::IdentityMismatch),
        ("source-revision", DomainViolationCode::StaleRevision),
        ("lineage", DomainViolationCode::IdentityMismatch),
        ("recovery", DomainViolationCode::MissingFixedBytes),
        ("boundary", DomainViolationCode::ScopeViolation),
    ] {
        let mut changed = manifest();
        match mutation {
            "operation" => changed.operations.clear(),
            "obligation" => changed.entries[0].obligations.clear(),
            "preserve" => changed.operations[0].replacement.push(operation("apply")),
            "source-revision" => changed.source_catalog_revision = revision("foreign"),
            "lineage" => changed.leaf_lineage[0].leaf = artifact("migra.candidate", "foreign-leaf"),
            "recovery" => changed.retained_assets.clear(),
            _ => changed.preserved_segments[0].boundaries.clear(),
        }
        assert_eq!(
            validate(&semantics, changed).unwrap_err().code,
            expected,
            "{mutation}"
        );
    }
}
#[test]
fn predicates_are_not_historical_receipts_and_empty_exemptions_require_empty_targets() {
    let semantics = semantics();
    let mut changed = manifest();
    changed.entries[0].obligations[0].mode = ObligationMappingMode::CurrentPredicate;
    assert_eq!(
        validate(&semantics, changed.clone()).unwrap_err().code,
        DomainViolationCode::UnresolvedReference
    );
    changed.entries[0].obligations[0].predicate = Some(predicate());
    validate(&semantics, changed.clone()).unwrap();
    changed.entries[0].obligations[0].mode = ObligationMappingMode::OriginalReceipt;
    assert_eq!(
        validate(&semantics, changed).unwrap_err().code,
        DomainViolationCode::InvalidTransition
    );
    let mut changed = manifest();
    changed.entries[0].obligations[0].mode = ObligationMappingMode::NotApplicableEmpty;
    assert_eq!(
        validate(&semantics, changed).unwrap_err().code,
        DomainViolationCode::IdentityMismatch
    );
}
fn rule() -> RewriteRule {
    RewriteRule {
        id: name("fixture.empty-bootstrap-r1"),
        version: StandardScalars.positive_int(1).unwrap(),
        manifest: artifact("migra.data", "exact-rule-manifest"),
    }
}
fn bootstrap_rewrite() -> SquashManifest {
    let mut value = manifest();
    value.preserved_segments.clear();
    let replacement = OperationRef {
        candidate: artifact("migra.candidate", "bootstrap-candidate"),
        step: StandardScalars.step_path(vec![name("folded")]).unwrap(),
    };
    value.operations[0].disposition = SquashDisposition::Replace;
    value.operations[0].replacement = vec![replacement.clone()];
    value.operations[0].rule = Some(rule());
    value.operations[0].evidence = vec![evidence()];
    value.entries[0].condition.empty_target = true;
    value.entries[0].route = SquashRoute::Bootstrap {
        candidate: replacement.candidate.clone(),
    };
    value.entries[0].obligations[0].mode = ObligationMappingMode::BootstrapEvidence;
    value.entries[0].obligations[0].replacement = Some(ObligationRef {
        id: id("bootstrap-obligation"),
        revision: revision("bootstrap-obligation-revision"),
    });
    value.entries[0].obligations[0].evidence = vec![evidence()];
    value.rewrites.push(RewriteApplication {
        rule: rule(),
        input: vec![operation("apply")],
        output: vec![replacement],
        preconditions: vec![predicate()],
        allowed_entries: BTreeSet::from([name("original")]),
        preserved_contract: artifact("migra.data", "preserved-contract"),
        evidence: vec![evidence()],
    });
    value
}
#[test]
fn initial_rewrites_require_exact_allowlist_preconditions_and_empty_bootstrap_scope() {
    let mut semantics = semantics();
    semantics.verifier.barrier.set(false);
    assert_eq!(
        validate(&semantics, bootstrap_rewrite()).unwrap_err().code,
        DomainViolationCode::UnsupportedSemantics
    );
    semantics.rules.push(rule());
    validate(&semantics, bootstrap_rewrite()).unwrap();
    for (mutation, expected) in [
        ("existing-target", DomainViolationCode::ScopeViolation),
        (
            "missing-condition",
            DomainViolationCode::UnsupportedSemantics,
        ),
        ("extra-output", DomainViolationCode::IdentityMismatch),
        ("opaque-segment", DomainViolationCode::ScopeViolation),
    ] {
        let mut changed = bootstrap_rewrite();
        match mutation {
            "existing-target" => {
                changed.entries[0].route = SquashRoute::Optimized {
                    candidate: artifact("migra.candidate", "bootstrap-candidate"),
                }
            }
            "missing-condition" => changed.rewrites[0].preconditions.clear(),
            "extra-output" => changed.rewrites[0]
                .output
                .push(operation("unmapped-output")),
            _ => changed.preserved_segments.push(PreservedSegment {
                original: vec![operation("apply")],
                reason: name("opaque"),
                boundaries: vec![],
            }),
        }
        // A bootstrap-only obligation must also stay consistent with the route.
        if mutation == "existing-target" {
            changed.entries[0].obligations[0].mode = ObligationMappingMode::PreserveOriginal;
            changed.entries[0].obligations[0].replacement = None;
        }
        assert_eq!(
            validate(&semantics, changed).unwrap_err().code,
            expected,
            "{mutation}"
        );
    }
    semantics.verifier.authentic.set(false);
    assert_eq!(
        validate(&semantics, bootstrap_rewrite()).unwrap_err().code,
        DomainViolationCode::MissingFixedBytes
    );
}
#[test]
fn replacement_lineage_cycles_are_rejected_even_when_source_state_cycles_are_valid() {
    let mut semantics = semantics();
    semantics.rules.push(rule());
    semantics.verifier.barrier.set(false);
    semantics.verifier.second_operation.set(true);
    let mut value = bootstrap_rewrite();
    value.operations[0].replacement = vec![operation("second")];
    value.operations.push(SquashOperationMapping {
        source: operation("second"),
        disposition: SquashDisposition::Replace,
        replacement: vec![operation("apply")],
        rule: Some(rule()),
        evidence: vec![evidence()],
    });
    value.rewrites[0].input = vec![operation("apply"), operation("second")];
    value.rewrites[0].output = vec![operation("apply"), operation("second")];
    assert_eq!(
        validate(&semantics, value).unwrap_err().code,
        DomainViolationCode::DependencyCycle
    );
}
#[test]
fn active_unknown_and_unchecked_effects_only_select_original_recovery_without_first_match() {
    let semantics = semantics();
    let mut value = manifest();
    let mut recovery = value.entries[0].clone();
    recovery.id = name("recover-original");
    recovery.route = SquashRoute::RecoverFirst {
        original_closure: vec![source(), recipe(), runtime()],
    };
    value.entries.push(recovery.clone());
    let checked = validate(&semantics, value).unwrap();
    assert_eq!(
        semantics
            .select_squash_entry(&checked, vec![])
            .unwrap_err()
            .code,
        DomainViolationCode::UnsupportedSemantics
    );
    *semantics.verifier.explicit.borrow_mut() = Some(name("original"));
    assert_eq!(
        semantics.select_squash_entry(&checked, vec![]).unwrap()[0].id,
        name("original")
    );
    for state in [
        SquashEffectState::ActiveOrUnknown,
        SquashEffectState::NotChecked,
    ] {
        semantics.verifier.effects.set(state);
        assert_eq!(
            semantics
                .select_squash_entry(&checked, vec![])
                .unwrap_err()
                .code,
            DomainViolationCode::UnresolvedEffect
        );
        *semantics.verifier.explicit.borrow_mut() = None;
        assert_eq!(
            semantics.select_squash_entry(&checked, vec![]).unwrap(),
            vec![recovery.clone()]
        );
        *semantics.verifier.explicit.borrow_mut() = Some(name("original"));
    }
    semantics.verifier.unknown_entries.set(true);
    assert_eq!(
        semantics
            .select_squash_entry(&checked, vec![])
            .unwrap_err()
            .code,
        DomainViolationCode::UnresolvedEffect
    );
}
#[test]
fn reverse_checkpoints_require_the_actual_originals_data_and_entry() {
    let semantics = semantics();
    let mut value = manifest();
    value.reverse_checkpoints.push(SquashReverseCheckpoint {
        entry_id: name("original"),
        state: value.range.nodes[0].state.clone(),
        recipe: ReverseRecipe {
            kind: ReverseKind::Compensation,
            recipe: artifact("migra.ir", "reverse"),
            prerequisites: vec![],
            retained_assets: vec![runtime()],
        },
        required_originals: vec![source()],
        required_data: vec![artifact("migra.data", "backup")],
        eligibility: vec![],
        evidence: vec![evidence()],
    });
    validate(&semantics, value.clone()).unwrap();
    value.reverse_checkpoints[0]
        .required_data
        .push(artifact("migra.data", "missing-backup"));
    assert_eq!(
        validate(&semantics, value).unwrap_err().code,
        DomainViolationCode::MissingFixedBytes
    );
}
fn transition() -> SquashCatalogTransition {
    SquashCatalogTransition {
        expected_revision: revision("actual-catalog"),
        current: SquashCatalogRecord {
            manifest: artifact("migra.squash", "manifest"),
            status: SquashCatalogStatus::Prepared,
            support_policy: artifact("migra.data", "support-policy"),
            support_policy_revision: revision("separate-policy-token"),
            verification: vec![],
        },
        next: SquashCatalogStatus::Published,
        evidence: vec![evidence()],
    }
}
#[test]
fn catalog_revision_and_support_policy_revision_are_separate_and_retired_records_do_not_reopen() {
    let semantics = semantics();
    let published = semantics.validate_squash_transition(transition()).unwrap();
    assert_eq!(published.get().status, SquashCatalogStatus::Published);
    assert_eq!(
        published.get().support_policy_revision,
        revision("separate-policy-token")
    );
    let mut stale = transition();
    stale.expected_revision = stale.current.support_policy_revision.clone();
    assert_eq!(
        semantics
            .validate_squash_transition(stale)
            .unwrap_err()
            .code,
        DomainViolationCode::StaleRevision
    );
    let mut retired = transition();
    retired.current.status = SquashCatalogStatus::Retired;
    assert_eq!(
        semantics
            .validate_squash_transition(retired)
            .unwrap_err()
            .code,
        DomainViolationCode::InvalidTransition
    );
    let mut without_evidence = transition();
    without_evidence.evidence.clear();
    assert_eq!(
        semantics
            .validate_squash_transition(without_evidence)
            .unwrap_err()
            .code,
        DomainViolationCode::InvalidTransition
    );
    semantics.verifier.authentic.set(false);
    assert_eq!(
        semantics
            .validate_squash_transition(transition())
            .unwrap_err()
            .code,
        DomainViolationCode::MissingFixedBytes
    );
}
#[test]
fn nested_predicate_budgets_reject_before_the_original_evidence_provider_is_called() {
    let mut semantics = semantics();
    semantics.limits.max_payload_depth = 2;
    let mut value = manifest();
    let mut condition = predicate();
    condition.bindings.insert(
        StandardScalars.pointer("".into()).unwrap(),
        ValueExpr::Literal {
            value: PublicValue::List(vec![PublicValue::List(vec![PublicValue::String(
                "deep".into(),
            )])]),
        },
    );
    value.entries[0].condition.predicates.push(condition);
    assert_eq!(
        validate(&semantics, value).unwrap_err().code,
        DomainViolationCode::BudgetExceeded
    );
    assert_eq!(semantics.verifier.originals_calls.get(), 0);
}
