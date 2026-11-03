use super::*;

fn name(s: &str) -> Name {
    StandardScalars.name(s.into()).unwrap()
}
fn artifact(byte: u8) -> ArtifactRef {
    ArtifactRef {
        kind: name("test"),
        format_revision: StandardScalars.positive_int(1).unwrap(),
        digest: StandardScalars
            .digest(name("test"), DigestAlgorithm::Sha256, [byte; 32])
            .unwrap(),
        byte_length: 1,
    }
}
fn schema() -> SchemaRef {
    SchemaRef {
        id: name("test"),
        revision: StandardScalars.positive_int(1).unwrap(),
        digest: artifact(1).digest,
    }
}
fn component() -> PinnedComponent {
    PinnedComponent {
        id: name("validator"),
        version: "1.2.3".into(),
        manifest: artifact(2),
        assets: vec![],
    }
}
struct Proof {
    schema: SchemaRef,
    subject: ArtifactRef,
    validator: PinnedComponent,
    report: ArtifactRef,
}
impl SchemaValidationAttestation for Proof {
    fn claims(&self) -> ValidationProofClaims<'_> {
        ValidationProofClaims {
            schema: &self.schema,
            subject: &self.subject,
            validator: &self.validator,
            report: &self.report,
        }
    }
}

// A rejecting backend ensures boundary tests cannot accidentally rely on
// unimplemented hashing, encoding or schema validation reporting success.
struct RejectBackend;
fn rejected() -> DomainViolation {
    fail(
        DomainViolationCode::MissingFixedBytes,
        "No fixed backend fixture was supplied.",
    )
}
impl ValueSchemaValidator for RejectBackend {
    fn validate_value(&self, _: &TypeRef, _: &ResolvedValue) -> Result<(), DomainViolation> {
        Err(rejected())
    }
}
impl FixedDataValidator for RejectBackend {
    fn project(&self, _: FixedProjection<'_>) -> Result<(ArtifactRef, Bytes), DomainViolation> {
        Err(rejected())
    }
    fn digest_bytes(&self, _: &Name, _: &[u8]) -> Result<Digest, DomainViolation> {
        Err(rejected())
    }
    fn attest(&self, _: &SchemaRef, _: &ArtifactRef) -> Result<ValidationProof, DomainViolation> {
        Err(rejected())
    }
    fn check_schema_closure(&self, _: &SchemaClosure) -> Result<(), DomainViolation> {
        Err(rejected())
    }
    fn check_recipe_types(&self, _: &RecipeIr, _: &LockSnapshot) -> Result<(), DomainViolation> {
        Err(rejected())
    }
}
fn semantics() -> StandardDomainSemantics<RejectBackend> {
    StandardDomainSemantics::new(
        RejectBackend,
        ValidationPolicy {
            validator: component(),
            lock_schema: schema(),
            recipe_schema: schema(),
            candidate_schema: schema(),
            source_budget: ResourceBudget {
                limits: BTreeMap::new(),
            },
        },
    )
    .unwrap()
}

#[test]
fn proof_must_match_subject_schema_and_trusted_exact_validator() {
    for mismatch in 0..4 {
        let mut proof = Proof {
            schema: schema(),
            subject: artifact(3),
            validator: component(),
            report: artifact(4),
        };
        match mismatch {
            1 => proof.schema.digest = artifact(9).digest,
            2 => proof.subject = artifact(9),
            3 => proof.validator.version = "1.2.4".into(),
            _ => {}
        }
        let proofs: Vec<ValidationProof> = vec![Box::new(proof)];
        assert_eq!(
            semantics().proof(&schema(), &artifact(3), &proofs).is_ok(),
            mismatch == 0
        );
    }
    assert!(semantics().proof(&schema(), &artifact(3), &[]).is_err());
}

#[test]
fn source_budget_rejects_before_backend_hashing() {
    let path = StandardScalars.virtual_path("migra.toml".into()).unwrap();
    let source = SourceSnapshot {
        files: vec![SourceFile {
            path: path.clone(),
            role: SourceRole::Document,
            bytes: vec![1, 2],
            digest: artifact(1).digest,
        }],
        entry: path,
        source_digest: artifact(2).digest,
        source_revision: StandardScalars.revision("r1".into()).unwrap(),
    };
    let error = semantics()
        .validate_source(
            source,
            ResourceBudget {
                limits: BTreeMap::from([(name("source.bytes"), 1)]),
            },
        )
        .unwrap_err();
    assert_eq!(error.code, DomainViolationCode::BudgetExceeded);
}

#[test]
fn exact_components_reject_ranges_and_mutable_latest() {
    for version in ["", "latest", "^1.0", "1.*", ">=1.0", "1.0 || 2.0", "1.0\n"] {
        let mut component = component();
        component.version = version.into();
        assert!(exact_version(&component).is_err(), "{version}");
    }
    assert!(exact_version(&component()).is_ok());
}

#[test]
fn missing_fixed_backend_cannot_issue_validation() {
    let path = StandardScalars.virtual_path("migra.toml".into()).unwrap();
    let source = SourceSnapshot {
        files: vec![SourceFile {
            path: path.clone(),
            role: SourceRole::Document,
            bytes: vec![1],
            digest: artifact(1).digest,
        }],
        entry: path,
        source_digest: artifact(2).digest,
        source_revision: StandardScalars.revision("r1".into()).unwrap(),
    };
    assert_eq!(
        semantics()
            .validate_source(
                source,
                ResourceBudget {
                    limits: BTreeMap::new()
                }
            )
            .unwrap_err()
            .code,
        DomainViolationCode::MissingFixedBytes
    );
}
