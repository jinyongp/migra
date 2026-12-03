//! Relative assets declared in a change document, without resolving files.
use migra_contracts::documents::*;
use std::collections::BTreeSet;

pub fn paths(change: &ChangeDocument) -> BTreeSet<&str> {
    let mut paths = BTreeSet::new();
    for step in &change.steps {
        match step {
            SourceStep::Invoke { operation, .. } => operation_paths(operation, &mut paths),
            SourceStep::Assert { probe, expect, .. } => assertion_paths(probe, expect, &mut paths),
            SourceStep::Atomic { steps, .. } => leaf_paths(steps, &mut paths),
            SourceStep::Batch {
                iterator,
                identity,
                body,
                checkpoint,
                termination,
                ..
            } => {
                paths.extend([
                    iterator.file.0.as_str(),
                    identity.source_set_policy.file.0.as_str(),
                    termination.predicate.file.0.as_str(),
                ]);
                recovery_paths(&checkpoint.recovery, &mut paths);
                for item in body {
                    match item {
                        SourceBatchBodyStep::Invoke { operation, .. } => {
                            operation_paths(operation, &mut paths)
                        }
                        SourceBatchBodyStep::Assert { probe, expect, .. } => {
                            assertion_paths(probe, expect, &mut paths)
                        }
                        SourceBatchBodyStep::Atomic { steps, .. } => leaf_paths(steps, &mut paths),
                    }
                }
            }
        }
    }
    for reverse in &change.reverse {
        paths.insert(&reverse.recipe.0);
        paths.extend(reverse.prerequisites.iter().map(|p| p.file.0.as_str()));
        paths.extend(reverse.retained_assets.iter().map(|p| p.0.as_str()));
    }
    paths
}

fn leaf_paths<'a>(steps: &'a [SourceLeafStep], paths: &mut BTreeSet<&'a str>) {
    for step in steps {
        match step {
            SourceLeafStep::Invoke { operation, .. } => operation_paths(operation, paths),
            SourceLeafStep::Assert { probe, expect, .. } => assertion_paths(probe, expect, paths),
        }
    }
}

fn assertion_paths<'a>(
    probe: &'a SourceOperation,
    expect: &'a SourceExpectation,
    paths: &mut BTreeSet<&'a str>,
) {
    operation_paths(probe, paths);
    if let SourceExpectation::Typed { predicate, .. } = expect {
        paths.insert(&predicate.file.0);
    }
}

fn operation_paths<'a>(operation: &'a SourceOperation, paths: &mut BTreeSet<&'a str>) {
    paths.insert(&operation.payload.file.0);
    recovery_paths(&operation.recovery, paths);
}

fn recovery_paths<'a>(recovery: &'a SourceRecovery, paths: &mut BTreeSet<&'a str>) {
    match recovery {
        SourceRecovery::ProviderIdempotency { lookup, .. } => paths.insert(&lookup.file.0),
        SourceRecovery::EffectProbe { probe, .. } => paths.insert(&probe.file.0),
        SourceRecovery::ResumableExecutor { protocol, .. } => paths.insert(&protocol.file.0),
        SourceRecovery::None | SourceRecovery::TransactionReceipt { .. } => false,
    };
}
