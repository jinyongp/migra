//! Local declaration checks never resolve external target, binding or goal refs.
use crate::AuthoringBoundaryFailure as Failure;
use migra_contracts::documents as d;
use std::collections::{BTreeMap, BTreeSet};

/// Resolve registration inputs against one frozen project config. This admits
/// declaration metadata only. The target adapter still checks live scope and
/// connection eligibility when a later command needs them.
pub fn target_scopes(
    document: &d::ProjectDocument,
    input: &migra_contracts::cli::TargetRegisterInput,
    source_revision: &migra_contracts::Revision,
) -> Result<Vec<migra_contracts::cli::ScopeSnapshot>, Failure> {
    use migra_contracts::{cli::ScopeSnapshot, codec};
    let connection = document
        .connections
        .iter()
        .find(|connection| connection.id.0 == input.connection_ref)
        .ok_or(Failure::UnresolvedReference)?;
    if connection.adapter.0 != input.adapter {
        return Err(Failure::TypeMismatch);
    }
    let mut seen = BTreeSet::new();
    if input.scope_refs.is_empty() && input.adapter == "postgresql" {
        return Err(Failure::UnresolvedReference);
    }
    let scopes = document
        .scopes
        .iter()
        .map(|scope| (&scope.id, scope))
        .collect::<BTreeMap<_, _>>();
    input
        .scope_refs
        .iter()
        .map(|id| {
            if !seen.insert(id) {
                return Err(Failure::DuplicateIdentity);
            }
            let scope = scopes.get(id).ok_or(Failure::UnresolvedReference)?;
            if scope.adapter.0 != input.adapter {
                return Err(Failure::TypeMismatch);
            }
            let value = serde_json::to_value(scope).map_err(|_| Failure::TypeMismatch)?;
            let digest = codec::canonical_json("migra/target-scope/1/jcs-rfc8785-v1", &value)
                .map_err(|_| Failure::TypeMismatch)?
                .digest;
            Ok(ScopeSnapshot {
                id: id.clone(),
                revision: source_revision.clone(),
                digest,
            })
        })
        .collect()
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeclarationIssue {
    pub kind: Failure,
    pub pointer: String,
    pub related: Vec<String>,
}
fn unique<'a>(
    values: impl Iterator<Item = (&'a str, String)>,
    issues: &mut Vec<DeclarationIssue>,
) -> BTreeSet<&'a str> {
    let mut seen: BTreeMap<&'a str, String> = BTreeMap::new();
    for (id, pointer) in values {
        if let Some(original) = seen.get(id) {
            issues.push(DeclarationIssue {
                kind: Failure::DuplicateIdentity,
                pointer,
                related: vec![original.clone()],
            });
        } else {
            seen.insert(id, pointer);
        }
    }
    seen.into_keys().collect()
}
pub fn check(document: &d::ProjectDocument) -> Vec<DeclarationIssue> {
    let mut issues = vec![];
    let sources = unique(
        document
            .sources
            .iter()
            .enumerate()
            .map(|(i, v)| (v.id.0.as_str(), format!("/sources/{i}/id"))),
        &mut issues,
    );
    let scopes = unique(
        document
            .scopes
            .iter()
            .enumerate()
            .map(|(i, v)| (v.id.0.as_str(), format!("/scopes/{i}/id"))),
        &mut issues,
    );
    let graphs = unique(
        document
            .graphs
            .iter()
            .enumerate()
            .map(|(i, v)| (v.id.0.as_str(), format!("/graphs/{i}/id"))),
        &mut issues,
    );
    unique(
        document
            .environments
            .iter()
            .enumerate()
            .map(|(i, v)| (v.name.0.as_str(), format!("/environments/{i}/name"))),
        &mut issues,
    );
    unique(
        document
            .adapters
            .iter()
            .enumerate()
            .map(|(i, v)| (v.id.0.as_str(), format!("/adapters/{i}/id"))),
        &mut issues,
    );
    unique(
        document
            .connections
            .iter()
            .enumerate()
            .map(|(i, v)| (v.id.0.as_str(), format!("/connections/{i}/id"))),
        &mut issues,
    );
    unique(
        document
            .inputs
            .iter()
            .enumerate()
            .map(|(i, v)| (v.name.0.as_str(), format!("/inputs/{i}/name"))),
        &mut issues,
    );
    for (i, graph) in document.graphs.iter().enumerate() {
        unique(
            graph
                .source_refs
                .iter()
                .enumerate()
                .map(|(j, v)| (v.0.as_str(), format!("/graphs/{i}/source_refs/{j}"))),
            &mut issues,
        );
        for (j, reference) in graph.source_refs.iter().enumerate() {
            if !sources.contains(reference.0.as_str()) {
                issues.push(DeclarationIssue {
                    kind: Failure::UnresolvedReference,
                    pointer: format!("/graphs/{i}/source_refs/{j}"),
                    related: vec![],
                });
            }
        }
    }
    for (i, environment) in document.environments.iter().enumerate() {
        unique(
            environment.bindings.iter().enumerate().map(|(j, v)| {
                (
                    match v {
                        d::EnvironmentBinding::Database(v) => v.resource.0.as_str(),
                        d::EnvironmentBinding::Resource(v) => v.resource.0.as_str(),
                    },
                    format!("/environments/{i}/bindings/{j}/resource"),
                )
            }),
            &mut issues,
        );
        for (j, binding) in environment.bindings.iter().enumerate() {
            if let d::EnvironmentBinding::Database(binding) = binding {
                for (field, present) in [
                    ("scope_ref", scopes.contains(binding.scope_ref.0.as_str())),
                    ("graph_ref", graphs.contains(binding.graph_ref.0.as_str())),
                ] {
                    if !present {
                        issues.push(DeclarationIssue {
                            kind: Failure::UnresolvedReference,
                            pointer: format!("/environments/{i}/bindings/{j}/{field}"),
                            related: vec![],
                        });
                    }
                }
            }
        }
    }
    issues
}
pub fn check_targets(document: &d::TargetsDocument) -> Vec<DeclarationIssue> {
    let mut issues = vec![];
    unique(
        document
            .targets
            .iter()
            .enumerate()
            .map(|(i, v)| (v.id.0.as_str(), format!("/targets/{i}/id"))),
        &mut issues,
    );
    let mut selections = BTreeMap::new();
    for (i, target) in document.targets.iter().enumerate() {
        let pointer = format!("/targets/{i}");
        if let Some(original) = selections.insert(
            (&target.target.0, &target.scope.0, &target.graph.0),
            pointer.clone(),
        ) {
            issues.push(DeclarationIssue {
                kind: Failure::DuplicateIdentity,
                pointer: pointer.clone(),
                related: vec![original],
            });
        }
        if target.binding.is_some() && target.env.is_none() {
            issues.push(DeclarationIssue {
                kind: Failure::UnresolvedReference,
                pointer: format!("{pointer}/env"),
                related: vec![],
            });
        }
    }
    issues
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn arbitrary_environments_and_external_target_names_are_not_a_fixed_enum() {
        let parsed = crate::toml::read(
            include_bytes!("../fixtures/project.toml"),
            Default::default(),
        )
        .unwrap();
        let d::AuthoredDocument::Project(mut project) = parsed.document else {
            panic!("project")
        };
        assert!(check(&project).is_empty());
        let d::EnvironmentBinding::Database(binding) = &mut project.environments[0].bindings[0]
        else {
            panic!("database binding")
        };
        binding.target_ref.0 = "externally registered target / arbitrary".into();
        assert!(check(&project).is_empty());
        project.environments[0].name.0 = "anything/임시-299".into();
        assert!(check(&project).is_empty());
    }
    #[test]
    fn duplicate_and_unresolved_local_declarations_have_precise_locations() {
        let parsed = crate::toml::read(
            include_bytes!("../fixtures/project.toml"),
            Default::default(),
        )
        .unwrap();
        let d::AuthoredDocument::Project(mut project) = parsed.document else {
            panic!("project")
        };
        project.sources.push(project.sources[0].clone());
        project.graphs[0].source_refs[0].0 = "absent-source".into();
        let issues = check(&project);
        assert!(
            issues
                .iter()
                .any(|issue| issue.kind == Failure::DuplicateIdentity
                    && issue.pointer == "/sources/1/id"
                    && issue.related == ["/sources/0/id"])
        );
        assert!(
            issues
                .iter()
                .any(|issue| issue.kind == Failure::UnresolvedReference
                    && issue.pointer == "/graphs/0/source_refs/0")
        );
    }
}
