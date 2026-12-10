use super::*;

/// Strict RFC4648 standard alphabet/padding. Budget is charged before allocation;
/// redundant nonzero padding bits are rejected rather than normalized.
pub(super) fn bytes(value: &d::Base64Bytes, budget: &mut ValueBudget) -> Result<Vec<u8>> {
    let raw = value.0.as_bytes();
    if !raw.len().is_multiple_of(4) {
        return Err(invalid(()));
    }
    let padding = raw.iter().rev().take_while(|&&byte| byte == b'=').count();
    if padding > 2 {
        return Err(invalid(()));
    }
    let length = (raw.len() / 4)
        .checked_mul(3)
        .and_then(|n| n.checked_sub(padding))
        .ok_or_else(|| invalid(()))?;
    budget.string_bytes = budget
        .string_bytes
        .checked_sub(length)
        .ok_or_else(exhausted)?;
    let mut output = Vec::with_capacity(length);
    let (groups, _) = raw.as_chunks::<4>();
    for (index, part) in groups.iter().enumerate() {
        let last = index + 1 == groups.len();
        let pad = if last { padding } else { 0 };
        let mut bits = 0u32;
        for (position, &byte) in part.iter().enumerate() {
            let value = match byte {
                b'A'..=b'Z' => byte - b'A',
                b'a'..=b'z' => byte - b'a' + 26,
                b'0'..=b'9' => byte - b'0' + 52,
                b'+' => 62,
                b'/' => 63,
                b'=' if position >= 4 - pad => 0,
                _ => return Err(invalid(())),
            };
            bits = (bits << 6) | u32::from(value);
        }
        if (pad == 1 && bits & 0xff != 0) || (pad == 2 && bits & 0xffff != 0) {
            return Err(invalid(()));
        }
        output.extend_from_slice(&bits.to_be_bytes()[1..4 - pad]);
    }
    Ok(output)
}
pub fn source(value: &d::SourceSnapshot, budget: &mut ValueBudget) -> Result<c::SourceSnapshot> {
    budget.node(0)?;
    let mut files = Vec::new();
    for value in &value.files {
        budget.node(0)?;
        budget.text(&value.path.0)?;
        files.push(c::SourceFile {
            path: StandardScalars
                .virtual_path(value.path.0.clone())
                .map_err(invalid)?,
            role: match value.role {
                d::SourceRole::Document => c::SourceRole::Document,
                d::SourceRole::Native => c::SourceRole::Native,
                d::SourceRole::Dataset => c::SourceRole::Dataset,
            },
            bytes: bytes(&value.bytes, budget)?,
            digest: digest(&value.digest, "migra/blob/1/raw-sha256")?,
        });
    }
    budget.text(&value.entry.0)?;
    Ok(c::SourceSnapshot {
        files,
        entry: StandardScalars
            .virtual_path(value.entry.0.clone())
            .map_err(invalid)?,
        source_digest: digest(
            &value.source_digest,
            "migra/source_closure/1/jcs-rfc8785-v1",
        )?,
        source_revision: revision(&value.source_revision)?,
    })
}
fn artifact_selector(value: &d::ArtifactSelector) -> Result<c::ArtifactSelector> {
    Ok(match value {
        d::ArtifactSelector::Exact { artifact: value } => c::ArtifactSelector::Exact {
            artifact: artifact(value)?,
        },
        d::ArtifactSelector::Registered {
            id,
            expected_revision,
        } => c::ArtifactSelector::Registered {
            id: name(id)?,
            expected_revision: expected_revision.as_ref().map(revision).transpose()?,
        },
    })
}
fn goal(value: &d::GoalSelection) -> Result<c::GoalSelection> {
    Ok(match value {
        d::GoalSelection::Artifact { selector } => c::GoalSelection::Artifact {
            selector: artifact_selector(selector)?,
        },
        d::GoalSelection::BindingGoal { binding_id } => c::GoalSelection::BindingGoal {
            binding_id: identity(binding_id)?,
        },
    })
}
pub fn plan_intent(value: &d::PlanIntent, budget: &mut ValueBudget) -> Result<c::PlanIntent> {
    budget.node(0)?;
    Ok(match value {
        d::PlanIntent::Forward { goal: value } => c::PlanIntent::Forward { goal: goal(value)? },
        d::PlanIntent::Down { goal: value } => c::PlanIntent::Down { goal: goal(value)? },
        d::PlanIntent::Revert { change_id } => c::PlanIntent::Revert {
            change_id: identity(change_id)?,
        },
        d::PlanIntent::Recover { from_run } => c::PlanIntent::Recover {
            from_run: identity(from_run)?,
        },
        d::PlanIntent::Adopt { squash } => c::PlanIntent::Adopt {
            squash: artifact_selector(squash)?,
        },
        d::PlanIntent::Baseline {
            state,
            management_scope,
            initialize_authority,
        } => c::PlanIntent::Baseline {
            state: artifact(state)?,
            management_scope: execution::selector(management_scope)?,
            initialize_authority: *initialize_authority,
        },
        d::PlanIntent::Repair {
            from_run,
            correction_evidence,
        } => c::PlanIntent::Repair {
            from_run: identity(from_run)?,
            correction_evidence: artifact(correction_evidence)?,
        },
        d::PlanIntent::Scope { to_scope_revision } => c::PlanIntent::Scope {
            to_scope_revision: revision(to_scope_revision)?,
        },
        d::PlanIntent::Restore {
            source,
            concurrent_write_policy,
        } => c::PlanIntent::Restore {
            source: artifact(source)?,
            concurrent_write_policy: artifact(concurrent_write_policy)?,
        },
        d::PlanIntent::Prune {
            objects,
            retention_scope,
        } => {
            let mut decoded = Vec::new();
            for value in objects {
                budget.node(0)?;
                decoded.push(artifact(value)?);
            }
            c::PlanIntent::Prune {
                objects: decoded,
                retention_scope: artifact(retention_scope)?,
            }
        }
        d::PlanIntent::ExternalFile { binding, file } => c::PlanIntent::ExternalFile {
            binding: artifact(binding)?,
            file: artifact(file)?,
        },
    })
}
pub fn plan_selection(
    value: &d::PlanSelection,
    budget: &mut ValueBudget,
) -> Result<c::PlanSelection> {
    budget.node(0)?;
    Ok(match value {
        d::PlanSelection::Single { target } => c::PlanSelection::Single {
            target: c::ScalarTargetSelection {
                registered_target_id: identity(&target.registered_target_id)?,
                scope_id: identity(&target.scope_id)?,
                graph_id: identity(&target.graph_id)?,
                environment: target.environment.as_ref().map(name).transpose()?,
                binding_id: target.binding_id.as_ref().map(identity).transpose()?,
            },
        },
        d::PlanSelection::Resources { bindings } => {
            let mut decoded = Vec::new();
            for value in bindings {
                budget.node(0)?;
                decoded.push(c::ResourcePlanSelection {
                    resource: name(&value.resource)?,
                    binding_ref: artifact(&value.binding_ref)?,
                    binding_revision: revision(&value.binding_revision)?,
                    profile: runtime_profile(&value.profile)?,
                    environment: value.environment.as_ref().map(name).transpose()?,
                });
            }
            c::PlanSelection::Resources { bindings: decoded }
        }
        d::PlanSelection::ExplicitSet { targets_document } => c::PlanSelection::ExplicitSet {
            targets_document: source(targets_document, budget)?,
        },
        d::PlanSelection::Storage {
            store,
            expected_catalog_revision,
        } => c::PlanSelection::Storage {
            store: artifact(store)?,
            expected_catalog_revision: revision(expected_catalog_revision)?,
        },
        d::PlanSelection::ScopeTransition {
            registered_target_id,
            project_id,
            scope_id,
            environment,
        } => c::PlanSelection::ScopeTransition {
            registered_target_id: identity(registered_target_id)?,
            project_id: identity(project_id)?,
            scope_id: identity(scope_id)?,
            environment: environment.as_ref().map(name).transpose()?,
        },
    })
}
pub fn recipe(value: &d::RecipeIr, budget: &mut ValueBudget) -> Result<c::RecipeIr> {
    budget.node(0)?;
    if value.ir_version != 1 {
        return Err(CodecErrorCode::UnsupportedContract.into());
    }
    let context = match &value.context {
        d::CandidateContext::Graph {
            project_id,
            graph_id,
        } => c::CandidateContext::Graph {
            project_id: identity(project_id)?,
            graph_id: identity(graph_id)?,
        },
        d::CandidateContext::Metadata {
            project_id,
            selection,
            intent,
        } => c::CandidateContext::Metadata {
            project_id: identity(project_id)?,
            selection: Box::new(plan_selection(selection, budget)?),
            intent: Box::new(plan_intent(intent, budget)?),
        },
    };
    let mut resources = Vec::new();
    for value in &value.resources {
        budget.node(0)?;
        resources.push(c::ResourceDecl {
            name: name(&value.name)?,
            kind: name(&value.kind)?,
            adapter: value.adapter.as_ref().map(identity).transpose()?,
        });
    }
    let mut inputs = Vec::new();
    for value in &value.inputs {
        budget.node(0)?;
        inputs.push(c::InputDecl {
            name: name(&value.name)?,
            r#type: type_ref(&value.r#type)?,
            phase: match value.phase {
                d::InputPhase::Build => c::InputPhase::Build,
                d::InputPhase::Plan => c::InputPhase::Plan,
            },
            required: value.required,
            default: value
                .default
                .as_ref()
                .map(|value| expression(value, budget))
                .transpose()?,
        });
    }
    let mut secrets = Vec::new();
    for value in &value.secrets {
        budget.node(0)?;
        secrets.push(c::SecretDecl {
            name: name(&value.name)?,
            r#type: type_ref(&value.r#type)?,
            purpose: match value.purpose {
                d::SecretPurpose::SemanticPayload => c::SecretPurpose::SemanticPayload,
                d::SecretPurpose::Credential => c::SecretPurpose::Credential,
            },
        });
    }
    let steps = value
        .steps
        .iter()
        .map(|value| step(value, budget))
        .collect::<Result<_>>()?;
    let mut obligations = Vec::new();
    for value in &value.obligations {
        budget.node(0)?;
        let mut segments = Vec::new();
        for segment in &value.step.0 {
            budget.node(0)?;
            segments.push(name(segment)?);
        }
        obligations.push(c::Obligation {
            id: identity(&value.id)?,
            revision: revision(&value.revision)?,
            completion: match value.completion {
                d::CompletionRequirement::EffectReceipt => c::CompletionRequirement::EffectReceipt,
                d::CompletionRequirement::StateSatisfaction => {
                    c::CompletionRequirement::StateSatisfaction
                }
            },
            step: StandardScalars.step_path(segments).map_err(invalid)?,
            coverage: execution::coverage(&value.coverage, budget)?,
            required_evidence_schema: schema(&value.required_evidence_schema)?,
        });
    }
    let mut reverse = Vec::new();
    for value in &value.reverse {
        budget.node(0)?;
        let prerequisites = value
            .prerequisites
            .iter()
            .map(|value| payload(value, budget))
            .collect::<Result<_>>()?;
        let mut retained_assets = Vec::new();
        for value in &value.retained_assets {
            budget.node(0)?;
            retained_assets.push(artifact(value)?);
        }
        reverse.push(c::ReverseRecipe {
            kind: match value.kind {
                d::ReverseKind::StructuralReverse => c::ReverseKind::StructuralReverse,
                d::ReverseKind::Compensation => c::ReverseKind::Compensation,
                d::ReverseKind::Restore => c::ReverseKind::Restore,
            },
            recipe: artifact(&value.recipe)?,
            prerequisites,
            retained_assets,
        });
    }
    Ok(c::RecipeIr {
        kind: c::RecipeKind::MigraIr,
        ir_version: StandardScalars
            .positive_int(u32::from(value.ir_version))
            .map_err(invalid)?,
        context,
        change_id: identity(&value.change_id)?,
        resources,
        inputs,
        secrets,
        steps,
        obligations,
        reverse,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn source_base64_rejects_noncanonical_padding_and_charges_decoded_size() {
        for (encoded, expected) in [
            ("", b"".as_slice()),
            ("Zg==", b"f"),
            ("Zm8=", b"fo"),
            ("Zm9v", b"foo"),
            ("AAEC/w==", &[0, 1, 2, 255]),
        ] {
            let mut budget = ValueBudget {
                nodes: 1,
                max_depth: 1,
                string_bytes: expected.len(),
            };
            assert_eq!(
                bytes(&d::Base64Bytes(encoded.into()), &mut budget).unwrap(),
                expected
            );
            assert_eq!(budget.string_bytes, 0);
        }
        for encoded in [
            "Zg", "Zg=", "Zg===", "Zh==", "Zm9=", "Zg==AAAA", "====", "_w==", " Zg==",
        ] {
            let mut budget = ValueBudget {
                nodes: 1,
                max_depth: 1,
                string_bytes: 128,
            };
            assert_eq!(
                bytes(&d::Base64Bytes(encoded.into()), &mut budget)
                    .unwrap_err()
                    .code,
                CodecErrorCode::InvalidValue
            );
        }
        assert_eq!(
            bytes(
                &d::Base64Bytes("Zm9v".into()),
                &mut ValueBudget {
                    nodes: 1,
                    max_depth: 1,
                    string_bytes: 2
                }
            )
            .unwrap_err()
            .code,
            CodecErrorCode::ResourceLimit
        );
    }
}
