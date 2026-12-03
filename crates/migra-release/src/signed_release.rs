use migra_contracts::codec::sha256;
use migra_contracts::commands::CodecLimits;
use migra_contracts::release::{ProfileRef, SourceIdentity, TrustSnapshot, WorkflowRef};
use migra_contracts::{BlobRef, UInt64Decimal};
use sha2::{Digest as _, Sha256};
use sigstore_verify::crypto::FulcioCiClaims;
use sigstore_verify::trust_root::TrustedRoot;
use sigstore_verify::types::{Artifact, Bundle, Sha256Hash, SignatureContent};
use sigstore_verify::{IdentityMatcher, VerificationPolicy, Verifier};

pub(crate) const MAX_METADATA_BYTES: usize = 8 * 1024 * 1024;
const MAX_ROOTS: usize = 8;
const MAX_SIGNERS: usize = 16;
const MAX_SOURCES: usize = 32;

pub fn offline_verifier_profile() -> ProfileRef {
    ProfileRef {
        id: migra_contracts::OpaqueId("migra.sigstore.offline".into()),
        revision: 1,
        digest: sha256(b"migra.sigstore.offline/1: sigstore-verify 0.18.0, Fulcio CI claims, SCT, Rekor, SLSA build provenance, offline revocation"),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SignedReleaseError {
    UnsupportedVerifier,
    InvalidTrustPolicy,
    RootIntegrity,
    MetadataLimit,
    SignatureInvalid,
    ProvenanceMismatch,
    SourceMismatch,
    UnsupportedWorkflowPolicy,
    EvidenceAfterRevocationSnapshot,
}

/// Select this policy and its roots from the host's trust configuration before
/// decoding an installation bundle. The bundle supplies signatures and subjects.
pub struct OfflineSigningTrust {
    snapshot: TrustSnapshot,
    verifiers: Vec<Verifier>,
}

impl OfflineSigningTrust {
    pub fn load(
        profile: &ProfileRef,
        snapshot: TrustSnapshot,
        roots: &[&[u8]],
    ) -> Result<Self, SignedReleaseError> {
        if snapshot.accepted_verifier != *profile {
            return Err(SignedReleaseError::UnsupportedVerifier);
        }
        if roots.is_empty()
            || roots.len() != snapshot.roots.len()
            || roots.len() > MAX_ROOTS
            || !(1..=MAX_SIGNERS).contains(&snapshot.allowed_signers.len())
            || !(1..=MAX_SOURCES).contains(&snapshot.allowed_sources.len())
            || snapshot.allowed_signers.iter().any(|signer| {
                !signer.issuer.0.starts_with("https://")
                    || signer.subject.is_empty()
                    || signer.subject.len() > 4096
                    || signer.issuer.0.len() > 4096
            })
        {
            return Err(SignedReleaseError::InvalidTrustPolicy);
        }
        let verifiers = roots
            .iter()
            .zip(&snapshot.roots)
            .map(|(bytes, expected)| {
                exact_metadata(bytes, expected).map_err(|error| match error {
                    SignedReleaseError::MetadataLimit => error,
                    _ => SignedReleaseError::RootIntegrity,
                })?;
                let json = std::str::from_utf8(bytes)
                    .map_err(|_| SignedReleaseError::InvalidTrustPolicy)?;
                let root = TrustedRoot::from_json(json)
                    .map_err(|_| SignedReleaseError::InvalidTrustPolicy)?;
                Verifier::new(&root).map_err(|_| SignedReleaseError::InvalidTrustPolicy)
            })
            .collect::<Result<_, _>>()?;
        Ok(Self {
            snapshot,
            verifiers,
        })
    }

    pub fn snapshot(&self) -> &TrustSnapshot {
        &self.snapshot
    }

    pub fn verify_manifest_signature(
        &self,
        source: &SourceIdentity,
        manifest: &[u8],
        bundle_ref: &BlobRef,
        bundle_bytes: &[u8],
    ) -> Result<(), SignedReleaseError> {
        self.verify_manifest_at(source, manifest, bundle_ref, bundle_bytes, None)
    }

    pub(crate) fn verify_manifest_at(
        &self,
        source: &SourceIdentity,
        manifest: &[u8],
        bundle_ref: &BlobRef,
        bundle_bytes: &[u8],
        as_of: Option<jiff::Timestamp>,
    ) -> Result<(), SignedReleaseError> {
        if manifest.len() > MAX_METADATA_BYTES {
            return Err(SignedReleaseError::MetadataLimit);
        }
        let bundle = load_bundle(bundle_bytes, bundle_ref)?;
        if !matches!(bundle.content, SignatureContent::MessageSignature(_)) {
            return Err(SignedReleaseError::SignatureInvalid);
        }
        self.verify(source, Artifact::from_blob(manifest), &bundle, as_of)
    }

    /// The statement is retained independently as evidence. Its bytes must
    /// match the signed payload and its subject must cover the original bytes.
    pub fn verify_provenance_signature(
        &self,
        source: &SourceIdentity,
        subject: &[u8],
        statement: &[u8],
        bundle_ref: &BlobRef,
        bundle_bytes: &[u8],
    ) -> Result<(), SignedReleaseError> {
        self.verify_provenance_at(source, subject, statement, bundle_ref, bundle_bytes, None)
    }

    pub(crate) fn verify_provenance_at(
        &self,
        source: &SourceIdentity,
        subject: &[u8],
        statement: &[u8],
        bundle_ref: &BlobRef,
        bundle_bytes: &[u8],
        as_of: Option<jiff::Timestamp>,
    ) -> Result<(), SignedReleaseError> {
        if statement.len() > MAX_METADATA_BYTES {
            return Err(SignedReleaseError::MetadataLimit);
        }
        let mut digest = [0u8; 32];
        digest.copy_from_slice(&Sha256::digest(subject));
        let bundle = load_bundle(bundle_bytes, bundle_ref)?;
        let SignatureContent::DsseEnvelope(envelope) = &bundle.content else {
            return Err(SignedReleaseError::ProvenanceMismatch);
        };
        if envelope.payload_type != "application/vnd.in-toto+json"
            || envelope.payload.as_bytes() != statement
        {
            return Err(SignedReleaseError::ProvenanceMismatch);
        }
        let parsed = migra_contracts::codec::parse_json(statement, &metadata_limits())
            .map_err(|_| SignedReleaseError::ProvenanceMismatch)?;
        if parsed["_type"].as_str() != Some("https://in-toto.io/Statement/v1") {
            return Err(SignedReleaseError::ProvenanceMismatch);
        }
        self.verify(
            source,
            Artifact::from_digest(Sha256Hash::from(digest)),
            &bundle,
            as_of,
        )
    }

    fn verify(
        &self,
        source: &SourceIdentity,
        subject: Artifact<'_>,
        bundle: &Bundle,
        as_of: Option<jiff::Timestamp>,
    ) -> Result<(), SignedReleaseError> {
        let workflows = authorized_workflows(&self.snapshot, source)?;
        let mut verified_other_source = false;
        for signer in &self.snapshot.allowed_signers {
            let identity = IdentityMatcher::Uri(signer.subject.clone());
            let policy = VerificationPolicy::new(identity, &signer.issuer.0);
            for verifier in &self.verifiers {
                let Ok(result) = verifier.verify(subject.clone(), bundle, &policy) else {
                    continue;
                };
                if !result.certificate_verified()
                    || !result.sct_verified()
                    || !result.tlog_verified()
                    || !result.identity_policy_checked()
                {
                    continue;
                }
                if result.certificate().is_some_and(|cert| {
                    workflows
                        .iter()
                        .any(|workflow| workflow.matches(source, &cert.ci_claims))
                }) {
                    if as_of.is_some_and(|limit| {
                        result.verified_timestamps().is_empty()
                            || result
                                .verified_timestamps()
                                .iter()
                                .any(|time| *time > limit)
                    }) {
                        return Err(SignedReleaseError::EvidenceAfterRevocationSnapshot);
                    }
                    return Ok(());
                }
                verified_other_source = true;
            }
        }
        Err(if verified_other_source {
            SignedReleaseError::SourceMismatch
        } else {
            SignedReleaseError::SignatureInvalid
        })
    }
}

struct AuthorizedWorkflow {
    source_reference: String,
    uri: String,
}

impl AuthorizedWorkflow {
    fn matches(&self, source: &SourceIdentity, claims: &FulcioCiClaims) -> bool {
        claims.build_signer_uri.as_deref() == Some(self.uri.as_str())
            && claims.build_signer_digest.as_deref() == Some(source.workflow_commit.0.as_str())
            && claims.source_repository_uri.as_deref() == Some(source.repository.0.as_str())
            && claims.source_repository_digest.as_deref() == Some(source.commit.0.as_str())
            && claims.source_repository_ref.as_deref() == Some(self.source_reference.as_str())
    }
}

fn authorized_workflows(
    snapshot: &TrustSnapshot,
    source: &SourceIdentity,
) -> Result<Vec<AuthorizedWorkflow>, SignedReleaseError> {
    let source_reference = if source.tag.starts_with("refs/") {
        source.tag.clone()
    } else {
        format!("refs/tags/{}", source.tag)
    };
    let mut needs_protected_policy = false;
    let mut workflows = Vec::new();
    for allowed in &snapshot.allowed_sources {
        if allowed.repository != source.repository
            || allowed.repository != source.workflow_repository
            || allowed.workflow_path != source.workflow_path
        {
            continue;
        }
        match &allowed.workflow_ref {
            WorkflowRef::Exact { r#ref, commit } if commit == &source.workflow_commit => {
                workflows.push(AuthorizedWorkflow {
                    source_reference: source_reference.clone(),
                    uri: format!(
                        "{}/{}@{}",
                        source.workflow_repository.0, source.workflow_path.0, r#ref
                    ),
                });
            }
            WorkflowRef::Protected { .. } => needs_protected_policy = true,
            WorkflowRef::Exact { .. } => {}
        }
    }
    if workflows.is_empty() {
        return Err(if needs_protected_policy {
            SignedReleaseError::UnsupportedWorkflowPolicy
        } else {
            SignedReleaseError::SourceMismatch
        });
    }
    Ok(workflows)
}

fn load_bundle(bytes: &[u8], expected: &BlobRef) -> Result<Bundle, SignedReleaseError> {
    exact_metadata(bytes, expected)?;
    migra_contracts::codec::parse_json(bytes, &metadata_limits())
        .map_err(|_| SignedReleaseError::SignatureInvalid)?;
    let text = std::str::from_utf8(bytes).map_err(|_| SignedReleaseError::SignatureInvalid)?;
    Bundle::from_json(text).map_err(|_| SignedReleaseError::SignatureInvalid)
}

pub(crate) fn metadata_limits() -> CodecLimits {
    CodecLimits {
        max_bytes: UInt64Decimal(MAX_METADATA_BYTES.to_string()),
        max_depth: 48,
        max_items: UInt64Decimal("32768".into()),
    }
}

fn exact_metadata(bytes: &[u8], expected: &BlobRef) -> Result<(), SignedReleaseError> {
    if bytes.len() > MAX_METADATA_BYTES {
        return Err(SignedReleaseError::MetadataLimit);
    }
    if expected.byte_length.0 != bytes.len().to_string() || sha256(bytes) != expected.digest {
        return Err(SignedReleaseError::SignatureInvalid);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use migra_contracts::release::{
        FullCommitId, HttpsUrl, RelativePath, RevocationRequirement, SignerConstraint,
        SourceConstraint,
    };
    use migra_contracts::{OpaqueId, Revision};
    use sigstore_verify::trust_root::SIGSTORE_PRODUCTION_TRUSTED_ROOT;
    use sigstore_verify::types::PayloadBytes;

    fn locate(bytes: &[u8]) -> BlobRef {
        BlobRef {
            digest: sha256(bytes),
            byte_length: UInt64Decimal(bytes.len().to_string()),
        }
    }

    #[test]
    fn authenticates_workflow_and_exact_provenance_payload() {
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("../fixtures/sigstore-keyless.json")).unwrap();
        let subject = PayloadBytes::from_base64(fixture["subject"].as_str().unwrap()).unwrap();
        let bundle_bytes = serde_json::to_vec(&fixture["bundle"]).unwrap();
        let bundle_ref = locate(&bundle_bytes);
        let bundle = load_bundle(&bundle_bytes, &bundle_ref).unwrap();
        let SignatureContent::DsseEnvelope(envelope) = bundle.content else {
            panic!("signed DSSE fixture required");
        };
        let root = SIGSTORE_PRODUCTION_TRUSTED_ROOT.as_bytes();
        let repository = HttpsUrl("https://github.com/prefix-dev/sigstore-example".into());
        let commit = FullCommitId("193b5bd7d3985809503963ae400594ea16df31cf".into());
        let reference = "refs/heads/main";
        let workflow = RelativePath(".github/workflows/action.yaml".into());
        let source = SourceIdentity {
            repository: repository.clone(),
            commit: commit.clone(),
            tag: reference.into(),
            workflow_repository: repository.clone(),
            workflow_path: workflow.clone(),
            workflow_commit: commit.clone(),
        };
        let profile = ProfileRef {
            id: OpaqueId("test-sigstore-profile".into()),
            revision: 1,
            digest: sha256(b"test profile"),
        };
        let snapshot = TrustSnapshot {
            policy_id: OpaqueId("test-policy".into()),
            revision: Revision("test-revision".into()),
            digest: sha256(b"test policy"),
            allowed_signers: vec![SignerConstraint {
                issuer: HttpsUrl("https://token.actions.githubusercontent.com".into()),
                subject: format!("{}/{}@{reference}", repository.0, workflow.0),
            }],
            allowed_sources: vec![SourceConstraint {
                repository,
                workflow_path: workflow,
                workflow_ref: WorkflowRef::Exact {
                    r#ref: reference.into(),
                    commit,
                },
            }],
            roots: vec![locate(root)],
            revocation: RevocationRequirement::OnlineRequired,
            accepted_verifier: profile.clone(),
        };
        assert_eq!(
            OfflineSigningTrust::load(&profile, snapshot.clone(), &[b"substituted root"]).err(),
            Some(SignedReleaseError::RootIntegrity)
        );
        let trust = OfflineSigningTrust::load(&profile, snapshot.clone(), &[root]).unwrap();
        let verify = |trust: &OfflineSigningTrust, source: &SourceIdentity, subject, statement| {
            trust.verify_provenance_signature(
                source,
                subject,
                statement,
                &bundle_ref,
                &bundle_bytes,
            )
        };
        let statement = envelope.payload.as_bytes();
        assert_eq!(
            verify(&trust, &source, subject.as_bytes(), statement),
            Ok(())
        );
        assert_eq!(
            trust.verify_provenance_at(
                &source,
                subject.as_bytes(),
                statement,
                &bundle_ref,
                &bundle_bytes,
                Some("2020-01-01T00:00:00Z".parse().unwrap()),
            ),
            Err(SignedReleaseError::EvidenceAfterRevocationSnapshot)
        );
        assert_eq!(
            verify(&trust, &source, b"substituted artifact", statement),
            Err(SignedReleaseError::SignatureInvalid)
        );
        assert_eq!(
            verify(
                &trust,
                &source,
                subject.as_bytes(),
                b"substituted statement"
            ),
            Err(SignedReleaseError::ProvenanceMismatch)
        );
        let mut foreign = source.clone();
        foreign.commit = FullCommitId("0".repeat(40));
        assert_eq!(
            verify(&trust, &foreign, subject.as_bytes(), statement),
            Err(SignedReleaseError::SourceMismatch)
        );
        let mut wrong_signer = snapshot;
        wrong_signer.allowed_signers[0].issuer = HttpsUrl("https://different.example".into());
        let wrong_signer = OfflineSigningTrust::load(&profile, wrong_signer, &[root]).unwrap();
        assert_eq!(
            verify(&wrong_signer, &source, subject.as_bytes(), statement),
            Err(SignedReleaseError::SignatureInvalid)
        );
    }
}
