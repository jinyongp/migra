use super::*;
use migra_contracts::{
    Digest, SchemaRef,
    execution::{CapabilityDeclaration, ConformanceDeclaration, RegistryKey},
};

fn declared(name: &str, constraints: Option<(&str, u32)>) -> CapabilityDeclaration {
    CapabilityDeclaration {
        name: RegistryKey(name.into()),
        declared: true,
        conformance: ConformanceDeclaration::NotRun,
        constraints: constraints.map(|(id, revision)| SchemaRef {
            id: id.into(),
            revision,
            digest: Digest(format!("sha256:{}", "0".repeat(64))),
        }),
    }
}

fn format(source_type: &str) -> SourceFormat {
    SourceFormat {
        source_type: source_type.into(),
        format_revision: 1,
    }
}

#[test]
fn declarations_follow_the_capability_order() {
    let none = AdoptionCapabilities::from_declarations(&[declared("sqlite.atomic", None)]).unwrap();
    assert!(none.is_empty());
    let undeclared = CapabilityDeclaration {
        declared: false,
        ..declared(WRITE, None)
    };
    assert!(
        AdoptionCapabilities::from_declarations(&[undeclared])
            .unwrap()
            .is_empty()
    );
    for (declarations, error) in [
        (
            vec![declared(WRITE, None)],
            CapabilityViolation::WriteWithoutObserve,
        ),
        (
            vec![
                declared(OBSERVE, None),
                declared(EXTERNAL_FILE, Some(("test.history", 1))),
            ],
            CapabilityViolation::ExternalFileWithoutWrite,
        ),
        (
            vec![
                declared(OBSERVE, None),
                declared(WRITE, None),
                declared(EXTERNAL_FILE, None),
            ],
            CapabilityViolation::ExternalFileWithoutSource,
        ),
        (
            vec![declared(OBSERVE, None), declared(OBSERVE, None)],
            CapabilityViolation::Duplicate,
        ),
        (
            vec![declared("adoption.rewrite", None)],
            CapabilityViolation::UnknownAdoptionCapability,
        ),
        (
            vec![declared(OBSERVE, Some(("test.history", 1)))],
            CapabilityViolation::UnexpectedConstraints,
        ),
    ] {
        assert_eq!(
            AdoptionCapabilities::from_declarations(&declarations),
            Err(error)
        );
    }
    let full = AdoptionCapabilities::from_declarations(&[
        declared(EXTERNAL_FILE, Some(("test.history", 1))),
        declared(WRITE, None),
        declared(OBSERVE, None),
    ])
    .unwrap();
    assert_eq!(full.names(), [EXTERNAL_FILE, OBSERVE, WRITE]);
    assert!(full.external_file.contains(&format("test.history")));
}
