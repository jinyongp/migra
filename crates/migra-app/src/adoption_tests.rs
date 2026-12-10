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

fn profile(adapter_id: &str, profile_id: &str) -> ProfileKey {
    ProfileKey {
        adapter_id: adapter_id.into(),
        profile_id: profile_id.into(),
    }
}

fn format(source_type: &str) -> SourceFormat {
    SourceFormat {
        source_type: source_type.into(),
        format_revision: 1,
    }
}

/// Provider-neutral test reader eligible for an explicit profile list.
struct Reader {
    source: SourceFormat,
    profiles: Vec<ProfileKey>,
}

impl HistoryReader for Reader {
    fn source(&self) -> SourceFormat {
        self.source.clone()
    }
    fn normalization_revision(&self) -> u32 {
        1
    }
    fn eligible(&self, profile: &ProfileKey) -> bool {
        self.profiles.contains(profile)
    }
    fn ledgers(&self, _: &Name) -> Vec<LedgerObservationSpec> {
        vec![]
    }
    fn normalize<'a>(
        &'a self,
        _: NormalizeRequest<'a>,
    ) -> PortFuture<'a, Result<ArtifactRef, PortError>> {
        unreachable!("eligibility tests never normalize")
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

#[test]
fn one_reader_serves_profiles_of_different_providers() {
    let source = format("test.history");
    let observe_only = profile("test.postgres", "observe-only");
    let writer = profile("test.sqlite", "writer");
    let external = profile("test.d1", "external");
    let ineligible = profile("test.sqlite", "other");
    let mut registry = ReaderRegistry::default();
    registry
        .register(Arc::new(Reader {
            source: source.clone(),
            profiles: vec![observe_only.clone(), writer.clone(), external.clone()],
        }))
        .unwrap();
    assert_eq!(
        registry.register(Arc::new(Reader {
            source: source.clone(),
            profiles: vec![],
        })),
        Err(DuplicateReader(source.clone()))
    );
    let observe = AdoptionCapabilities::from_declarations(&[declared(OBSERVE, None)]).unwrap();
    let write =
        AdoptionCapabilities::from_declarations(&[declared(OBSERVE, None), declared(WRITE, None)])
            .unwrap();
    let apply = AdoptionCapabilities::from_declarations(&[
        declared(OBSERVE, None),
        declared(WRITE, None),
        declared(EXTERNAL_FILE, Some(("test.history", 1))),
    ])
    .unwrap();
    let steps = [
        AdoptionUse::Status,
        AdoptionUse::Plan,
        AdoptionUse::Apply,
        AdoptionUse::Recover,
        AdoptionUse::CompatibleWrite,
        AdoptionUse::ExternalFile,
    ];
    let outcome = |key: &ProfileKey, capabilities: &AdoptionCapabilities| {
        steps.map(|step| {
            registry
                .admit(&source, key, capabilities, step)
                .map(|_| ())
                .map_err(AdoptionRefusal::code)
        })
    };
    let observed = Err("adoption.write");
    assert_eq!(
        outcome(&observe_only, &observe),
        [
            Ok(()),
            Ok(()),
            observed,
            observed,
            observed,
            Err("adoption.external-file")
        ]
    );
    assert_eq!(
        outcome(&writer, &write),
        [
            Ok(()),
            Ok(()),
            Ok(()),
            Ok(()),
            Ok(()),
            Err("adoption.external-file")
        ]
    );
    assert_eq!(outcome(&external, &apply), [Ok(()); 6]);
    assert_eq!(
        outcome(&ineligible, &apply),
        [Err("adoption.reader-profile"); 6]
    );
    assert_eq!(
        registry
            .admit(&format("test.other"), &writer, &write, AdoptionUse::Status)
            .map(|_| ())
            .map_err(AdoptionRefusal::code),
        Err("adoption.source-format")
    );
    // External file apply is per format: another source is not covered.
    let other = AdoptionCapabilities {
        external_file: [format("test.other")].into(),
        ..write.clone()
    };
    assert_eq!(
        registry
            .admit(&source, &external, &other, AdoptionUse::ExternalFile)
            .map(|_| ())
            .map_err(AdoptionRefusal::code),
        Err("adoption.external-file")
    );
    assert_eq!(registry.readable(&writer), std::slice::from_ref(&source));
    assert!(registry.readable(&ineligible).is_empty());
}
