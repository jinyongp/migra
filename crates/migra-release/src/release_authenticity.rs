use migra_contracts::codec::parse_json;
use migra_contracts::release::SourceIdentity;
use migra_platform::PlatformTypes;
use serde_json::Value;

use crate::release_assets::ReleaseAssets;
use crate::signed_release::metadata_limits;
use crate::{
    AssetSnapshot, OfflineSigningTrust, ReleaseAssetError, ReleaseContext, ReleaseSelection,
    SignedReleaseError,
};

/// Expected builder and build parameters come from the verifier profile,
/// independently of the release evidence and its declared source.
pub struct SlsaBuildExpectation {
    pub builder: String,
    pub build_type: String,
    pub external_parameters: Value,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReleaseAuthenticityError {
    Asset(ReleaseAssetError),
    Signature(SignedReleaseError),
    Provenance(SignedReleaseError),
    BuildExpectation,
}

impl From<ReleaseAssetError> for ReleaseAuthenticityError {
    fn from(error: ReleaseAssetError) -> Self {
        Self::Asset(error)
    }
}

impl ReleaseSelection<'_> {
    /// Authenticate the manifest, its provenance and the selected asset bytes.
    /// Admission additionally requires the host's revocation and platform checks.
    pub fn authenticate<P: PlatformTypes>(
        &self,
        context: &ReleaseContext,
        assets: &mut [AssetSnapshot<P>],
        trust: &OfflineSigningTrust,
        build: &SlsaBuildExpectation,
    ) -> Result<(), ReleaseAuthenticityError> {
        self.authenticate_at(context, assets, trust, build, None)
    }

    pub(crate) fn authenticate_at<P: PlatformTypes>(
        &self,
        context: &ReleaseContext,
        assets: &mut [AssetSnapshot<P>],
        trust: &OfflineSigningTrust,
        build: &SlsaBuildExpectation,
        as_of: Option<jiff::Timestamp>,
    ) -> Result<(), ReleaseAuthenticityError> {
        let mut inventory = ReleaseAssets::<P>::new(context, assets)?;
        self.authenticate_with(&mut inventory, trust, build, as_of)?;
        for expected in self.asset_blobs() {
            inventory.verify(expected)?;
        }
        Ok(())
    }

    fn authenticate_with<P: PlatformTypes>(
        &self,
        inventory: &mut ReleaseAssets<'_, P>,
        trust: &OfflineSigningTrust,
        build: &SlsaBuildExpectation,
        as_of: Option<jiff::Timestamp>,
    ) -> Result<(), ReleaseAuthenticityError> {
        let source = self.source();
        let manifest = self.canonical_manifest();
        let mut signature = Err(ReleaseAuthenticityError::Signature(
            SignedReleaseError::SignatureInvalid,
        ));
        for proof in self.signatures() {
            signature = inventory
                .metadata(&proof.sigstore_bundle)
                .map_err(Into::into)
                .and_then(|bundle| {
                    trust
                        .verify_manifest_at(
                            source,
                            manifest,
                            &proof.sigstore_bundle,
                            &bundle,
                            as_of,
                        )
                        .map_err(ReleaseAuthenticityError::Signature)
                });
            if signature.is_ok() {
                break;
            }
        }
        signature?;

        let mut result = Err(ReleaseAuthenticityError::Provenance(
            SignedReleaseError::ProvenanceMismatch,
        ));
        for proof in self.provenance() {
            result = (|| {
                let statement = inventory.metadata(&proof.statement)?;
                let bundle = inventory.metadata(&proof.signature_bundle)?;
                trust
                    .verify_provenance_at(
                        source,
                        manifest,
                        &statement,
                        &proof.signature_bundle,
                        &bundle,
                        as_of,
                    )
                    .map_err(ReleaseAuthenticityError::Provenance)?;
                matches_build(&statement, source, build)
            })();
            if result.is_ok() {
                break;
            }
        }
        result
    }
}

fn matches_build(
    statement: &[u8],
    source: &SourceIdentity,
    expected: &SlsaBuildExpectation,
) -> Result<(), ReleaseAuthenticityError> {
    use ReleaseAuthenticityError::BuildExpectation;
    let parsed = parse_json(statement, &metadata_limits()).map_err(|_| BuildExpectation)?;
    let predicate = &parsed["predicate"];
    let definition = &predicate["buildDefinition"];
    if parsed["predicateType"].as_str() != Some("https://slsa.dev/provenance/v1")
        || expected.build_type.is_empty()
        || expected.builder.is_empty()
        || definition["buildType"].as_str() != Some(&expected.build_type)
        || predicate["runDetails"]["builder"]["id"].as_str() != Some(&expected.builder)
        || !expected.external_parameters.is_object()
        || definition.get("externalParameters") != Some(&expected.external_parameters)
    {
        return Err(BuildExpectation);
    }
    let dependencies = definition["resolvedDependencies"]
        .as_array()
        .ok_or(BuildExpectation)?;
    let source_uri = format!("git+{}", source.repository.0);
    let expected_source = [source.repository.0.as_str(), source_uri.as_str()];
    let commit_algorithm = if source.commit.0.len() == 40 {
        "gitCommit"
    } else {
        "sha256"
    };
    let mut selected = dependencies.iter().filter(|dependency| {
        dependency["uri"].as_str().is_some_and(|uri| {
            expected_source.iter().any(|expected| {
                uri == *expected
                    || uri
                        .strip_prefix(expected)
                        .is_some_and(|rest| rest.starts_with('@'))
            })
        })
    });
    if selected
        .next()
        .and_then(|dependency| dependency["digest"][commit_algorithm].as_str())
        != Some(source.commit.0.as_str())
        || selected.next().is_some()
    {
        return Err(BuildExpectation);
    }
    Ok(())
}
