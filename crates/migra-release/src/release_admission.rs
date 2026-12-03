use std::collections::BTreeSet;

use migra_contracts::codec::{canonical_json, parse_json};
use migra_contracts::release::{
    NativeTarget, RevocationRequirement, Timestamp, VerificationCheck, VerificationCheckCode,
    VerificationFreshness, VerificationStatus, VerifiedReleaseSummary,
};
use migra_contracts::{ArtifactRef, Digest};
use migra_platform::PlatformTypes;
use serde::Deserialize;

use crate::signed_release::metadata_limits;
use crate::{
    OfflineSigningTrust, ReleaseAuthenticityError, ReleaseSelection, ReleaseSelectionError,
    SlsaBuildExpectation, VerifiedReleaseToken, VerifyReleaseRequest,
};

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum OfflineReleaseError {
    Selection(ReleaseSelectionError),
    Authenticity(ReleaseAuthenticityError),
    TrustChanged,
    RevocationUnavailable,
    RevocationIntegrity,
    Revoked,
    IncompatiblePlatform,
    IncompatibleInstaller,
    NativeConformanceUnavailable,
}

/// The host chooses its supported platform, installer API and approved native
/// result references independently of the install bundle.
pub struct NativeReleaseTrust {
    pub target: NativeTarget,
    pub installer_api: u32,
    pub support_policy: ArtifactRef,
    pub approved_results: Vec<ArtifactRef>,
}

pub struct OfflineReleaseVerifier<'a> {
    signing: &'a OfflineSigningTrust,
    build: &'a SlsaBuildExpectation,
    native: &'a NativeReleaseTrust,
    revocation: RevocationSnapshot,
}

impl<'a> OfflineReleaseVerifier<'a> {
    #[cfg(unix)]
    pub(crate) fn trust_snapshot(&self) -> &migra_contracts::release::TrustSnapshot {
        self.signing.snapshot()
    }

    pub fn load(
        signing: &'a OfflineSigningTrust,
        build: &'a SlsaBuildExpectation,
        native: &'a NativeReleaseTrust,
        revocation_bytes: &[u8],
    ) -> Result<Self, OfflineReleaseError> {
        let revocation =
            RevocationSnapshot::load(&signing.snapshot().revocation, revocation_bytes)?;
        Ok(Self {
            signing,
            build,
            native,
            revocation,
        })
    }

    pub fn verify_release<P: PlatformTypes>(
        &self,
        mut request: VerifyReleaseRequest<P>,
    ) -> Result<VerifiedReleaseToken<P>, OfflineReleaseError> {
        use OfflineReleaseError as Error;
        if request.trust != *self.signing.snapshot() {
            return Err(Error::TrustChanged);
        }
        if request.target != self.native.target {
            return Err(Error::IncompatiblePlatform);
        }
        let selection = ReleaseSelection::resolve(
            &request.manifest,
            &request.manifest_ref,
            &request.evidence,
            &request.requested_version,
            request.target,
            self.native.installer_api,
        )
        .map_err(Error::Selection)?;
        let platform = selection.platform();
        if request.manifest.support_policy != self.native.support_policy {
            return Err(Error::IncompatiblePlatform);
        }
        if !self
            .native
            .approved_results
            .contains(&platform.native_conformance)
        {
            return Err(Error::NativeConformanceUnavailable);
        }
        if request.installer_identity.version != request.requested_version
            || request.installer_identity.executable_digest != platform.installer.blob.digest
        {
            return Err(Error::IncompatibleInstaller);
        }
        let now = jiff::Timestamp::now();
        let published = request
            .manifest
            .published_at
            .0
            .parse::<jiff::Timestamp>()
            .map_err(|_| Error::Selection(ReleaseSelectionError::InvalidManifest))?;
        if published > self.revocation.as_of || self.revocation.as_of > now {
            return Err(Error::RevocationUnavailable);
        }
        if [
            &request.manifest_ref.digest,
            &selection.executable().blob.digest,
        ]
        .into_iter()
        .chain(selection.asset_blobs().map(|blob| &blob.digest))
        .any(|digest| self.revocation.revoked.contains(digest.0.as_str()))
        {
            return Err(Error::Revoked);
        }
        selection
            .authenticate_at::<P>(
                &request.context,
                &mut request.available_assets,
                self.signing,
                self.build,
                Some(self.revocation.as_of),
            )
            .map_err(Error::Authenticity)?;

        let manifest_ref = &request.manifest_ref;
        let checks = [
            (
                VerificationCheckCode::ManifestDigest,
                vec![manifest_ref.clone()],
            ),
            (
                VerificationCheckCode::ProductVersion,
                vec![manifest_ref.clone()],
            ),
            (VerificationCheckCode::Target, vec![manifest_ref.clone()]),
            (
                VerificationCheckCode::SignerIssuer,
                vec![manifest_ref.clone()],
            ),
            (
                VerificationCheckCode::ProvenanceSubject,
                vec![manifest_ref.clone()],
            ),
            (
                VerificationCheckCode::SourceWorkflow,
                vec![manifest_ref.clone()],
            ),
            (
                VerificationCheckCode::ArchiveDigest,
                vec![manifest_ref.clone()],
            ),
            (
                VerificationCheckCode::InstallerCompatibility,
                vec![manifest_ref.clone()],
            ),
            (
                VerificationCheckCode::NativeConformance,
                vec![platform.native_conformance.clone()],
            ),
            (
                VerificationCheckCode::Revocation,
                vec![self.revocation.reference.clone()],
            ),
        ]
        .into_iter()
        .map(|(code, evidence_refs)| VerificationCheck {
            code,
            status: VerificationStatus::Satisfied,
            evidence_refs,
        })
        .collect();
        let summary = VerifiedReleaseSummary {
            manifest_ref: manifest_ref.clone(),
            version: request.requested_version,
            target: request.target,
            archive: platform.archive.blob.clone(),
            executable: selection.executable().blob.clone(),
            installer_digest: request.installer_identity.executable_digest,
            checks,
            trust_revision: request.trust.revision.clone(),
            verified_at: Timestamp(jiff::Timestamp::now().to_string()),
            freshness: VerificationFreshness::OfflineAsOf {
                timestamp: self.revocation.timestamp.clone(),
            },
        };
        Ok(VerifiedReleaseToken {
            summary,
            manifest: request.manifest,
            _assets: request.available_assets,
            _trust: request.trust,
            #[cfg(unix)]
            bundle: None,
        })
    }
}

struct RevocationSnapshot {
    reference: ArtifactRef,
    timestamp: Timestamp,
    as_of: jiff::Timestamp,
    revoked: BTreeSet<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RevocationDocument {
    kind: String,
    format_revision: u32,
    as_of: Timestamp,
    revoked: Vec<Digest>,
}

impl RevocationSnapshot {
    fn load(
        requirement: &RevocationRequirement,
        bytes: &[u8],
    ) -> Result<Self, OfflineReleaseError> {
        use OfflineReleaseError::{RevocationIntegrity, RevocationUnavailable};
        let RevocationRequirement::OfflineSnapshot { evidence, as_of } = requirement else {
            return Err(RevocationUnavailable);
        };
        if bytes.is_empty() {
            return Err(RevocationUnavailable);
        }
        let value = parse_json(bytes, &metadata_limits()).map_err(|_| RevocationIntegrity)?;
        let document: RevocationDocument =
            serde_json::from_value(value.clone()).map_err(|_| RevocationIntegrity)?;
        let canonical = canonical_json("migra/revocation/1/jcs-rfc8785-v1", &value)
            .map_err(|_| RevocationIntegrity)?;
        if document.kind != "migra.revocation"
            || document.kind != evidence.kind
            || document.format_revision != 1
            || document.format_revision != evidence.format_revision
            || &document.as_of != as_of
            || canonical.bytes != bytes
            || canonical.digest != evidence.digest
            || evidence.byte_length.0 != bytes.len().to_string()
            || !as_of.0.ends_with('Z')
        {
            return Err(RevocationIntegrity);
        }
        let mut revoked = BTreeSet::new();
        for digest in document.revoked {
            if !digest.0.strip_prefix("sha256:").is_some_and(|hex| {
                hex.len() == 64
                    && hex
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            }) || !revoked.insert(digest.0)
            {
                return Err(RevocationIntegrity);
            }
        }
        Ok(Self {
            reference: evidence.clone(),
            timestamp: as_of.clone(),
            as_of: as_of.0.parse().map_err(|_| RevocationIntegrity)?,
            revoked,
        })
    }
}
