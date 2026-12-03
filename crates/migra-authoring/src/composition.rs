//! Static fragment ownership and dependency checks over an explicit input closure.
use migra_contracts::{
    Digest,
    documents::{
        FragmentDocument, FragmentOwnership, SourceCoverage, SourceCoverageMode, SourceSelector,
    },
};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IssueKind {
    DuplicateSource,
    MissingDependency,
    ChangedDependency,
    InsufficientCoverage,
    DependencyCycle,
    OverlappingOwnership,
    UnobservedOwnership,
}

impl IssueKind {
    pub fn code(self) -> &'static str {
        match self {
            Self::DuplicateSource => "fragment.duplicate_source",
            Self::MissingDependency => "fragment.missing_dependency",
            Self::ChangedDependency => "fragment.changed_dependency",
            Self::InsufficientCoverage => "fragment.insufficient_coverage",
            Self::DependencyCycle => "fragment.dependency_cycle",
            Self::OverlappingOwnership => "fragment.overlapping_ownership",
            Self::UnobservedOwnership => "fragment.unobserved_ownership",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CompositionIssue {
    pub kind: IssueKind,
    pub source: String,
    pub related: String,
}

pub struct FragmentInput<'a> {
    pub document: &'a FragmentDocument,
    pub digest: &'a Digest,
}

pub struct StaticComposition {
    pub order: Vec<String>,
    pub issues: Vec<CompositionIssue>,
}

pub fn check(inputs: &[FragmentInput<'_>]) -> StaticComposition {
    let mut documents = BTreeMap::new();
    let mut issues = Vec::new();
    let mut issue = |kind, source: &str, related: &str| {
        issues.push(CompositionIssue {
            kind,
            source: source.into(),
            related: related.into(),
        });
    };
    for input in inputs {
        let id = input.document.source_id.0.as_str();
        if documents.insert(id, input).is_some() {
            issue(IssueKind::DuplicateSource, id, id);
        }
    }
    let mut dependencies = BTreeMap::new();
    for (&source, input) in &documents {
        let mut required = BTreeSet::new();
        for dependency in &input.document.dependencies {
            let related = dependency.fragment_id.0.as_str();
            let Some(referenced) = documents.get(related) else {
                issue(IssueKind::MissingDependency, source, related);
                continue;
            };
            required.insert(related);
            if referenced.digest != &dependency.digest {
                issue(IssueKind::ChangedDependency, source, related);
            } else if !covers(
                &referenced.document.ownership,
                &dependency.required_coverage,
            ) {
                issue(IssueKind::InsufficientCoverage, source, related);
            }
        }
        dependencies.insert(source, required);
    }
    for (index, input) in inputs.iter().enumerate() {
        let source = &input.document.source_id.0;
        for other in &inputs[index + 1..] {
            let related = &other.document.source_id.0;
            let mut unknown = false;
            let mut collision = false;
            for left in &input.document.ownership {
                let (left, left_facets) = claim(left);
                for right in &other.document.ownership {
                    let (right, right_facets) = claim(right);
                    let same_facet = match (left_facets, right_facets) {
                        (Some(left), Some(right)) => left.iter().any(|facet| right.contains(facet)),
                        _ => true,
                    };
                    if same_facet {
                        match overlaps(left, right) {
                            Some(true) => collision = true,
                            Some(false) => {}
                            None => unknown = true,
                        }
                    }
                }
            }
            if collision {
                issue(IssueKind::OverlappingOwnership, source, related);
            } else if unknown {
                issue(IssueKind::UnobservedOwnership, source, related);
            }
        }
    }
    let mut order = Vec::with_capacity(documents.len());
    while !dependencies.is_empty() {
        let candidate = dependencies
            .iter()
            .find_map(|(&id, required)| required.is_empty().then_some(id));
        let Some(id) = candidate else {
            for &remaining in dependencies.keys() {
                issue(IssueKind::DependencyCycle, remaining, remaining);
            }
            break;
        };
        dependencies.remove(id);
        for required in dependencies.values_mut() {
            required.remove(id);
        }
        order.push(id.to_owned());
    }
    StaticComposition { order, issues }
}

fn claim(
    ownership: &FragmentOwnership,
) -> (
    &SourceSelector,
    Option<&[migra_contracts::documents::SourceName]>,
) {
    match ownership {
        FragmentOwnership::WholeObject { selector } => (selector, None),
        FragmentOwnership::Facets { selector, facets } => (selector, Some(facets)),
    }
}

fn overlaps(left: &SourceSelector, right: &SourceSelector) -> Option<bool> {
    match (left, right) {
        (SourceSelector::PostgresqlSchemas(left), SourceSelector::PostgresqlSchemas(right)) => {
            Some(left.names.iter().any(|name| right.names.contains(name)))
        }
        (left, right) if left == right => Some(true),
        _ => None,
    }
}

fn selector_contains(owned: &SourceSelector, required: &SourceSelector) -> bool {
    match (owned, required) {
        (SourceSelector::PostgresqlSchemas(owned), SourceSelector::PostgresqlSchemas(required)) => {
            required.names.iter().all(|name| owned.names.contains(name))
        }
        (owned, required) => owned == required,
    }
}

fn covers(ownership: &[FragmentOwnership], coverage: &SourceCoverage) -> bool {
    ownership.iter().map(claim).any(|(selector, facets)| {
        selector_contains(selector, &coverage.selection)
            && match facets {
                None => true,
                Some(facets) => {
                    coverage.mode == SourceCoverageMode::DeclaredSubset
                        && coverage
                            .required_facets
                            .iter()
                            .all(|facet| facets.contains(facet))
                }
            }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fragment(id: &str, name: &str, facet: &str) -> FragmentDocument {
        let mut fragment = include_str!("../fixtures/fragment.toml").to_owned();
        fragment = fragment
            .replace("orders-definition", id)
            .replace("\"app\"", &format!("\"{name}\""))
            .replace("\"structure\"", &format!("\"{facet}\""));
        let crate::toml::ReadDocument {
            document: migra_contracts::documents::AuthoredDocument::Fragment(fragment),
            ..
        } = crate::toml::read(fragment.as_bytes(), crate::toml::ReadLimits::default()).unwrap()
        else {
            panic!("expected a fragment")
        };
        fragment
    }

    #[test]
    fn disjoint_facets_and_schemas_compose_in_stable_identity_order() {
        let digest = migra_contracts::codec::sha256(b"fixture");
        let inputs = [
            fragment("tables", "app", "structure"),
            fragment("grants", "app", "privileges"),
            fragment("archive", "history", "structure"),
        ];
        let inputs = inputs
            .iter()
            .map(|document| FragmentInput {
                document,
                digest: &digest,
            })
            .collect::<Vec<_>>();
        let result = check(&inputs);
        assert!(result.issues.is_empty());
        assert_eq!(result.order, ["archive", "grants", "tables"]);
    }

    #[test]
    fn conflicts_name_both_fragment_owners() {
        let digest = migra_contracts::codec::sha256(b"fixture");
        let inputs = [
            fragment("first", "app", "structure"),
            fragment("second", "app", "structure"),
        ];
        let inputs = inputs
            .iter()
            .map(|document| FragmentInput {
                document,
                digest: &digest,
            })
            .collect::<Vec<_>>();
        let result = check(&inputs);
        assert_eq!(
            result.issues,
            [CompositionIssue {
                kind: IssueKind::OverlappingOwnership,
                source: "first".into(),
                related: "second".into(),
            }]
        );
    }
}
