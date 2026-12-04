use migra_contracts::release::{
    Timestamp, VerificationCheck, VerificationCheckCode, VerificationStatus, VerifiedReleaseSummary,
};
use migra_platform::PlatformTypes;

use crate::{
    ReleaseAssetError, ReleaseSelection, ReleaseSelectionError, VerifiedReleaseToken,
    VerifyReleaseRequest,
};

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum OfflineReleaseError {
    Selection(ReleaseSelectionError),
    Assets(ReleaseAssetError),
    IncompatibleInstaller,
}

pub struct OfflineReleaseVerifier;

impl OfflineReleaseVerifier {
    pub fn verify_release<P: PlatformTypes>(
        mut request: VerifyReleaseRequest<P>,
    ) -> Result<VerifiedReleaseToken<P>, OfflineReleaseError> {
        use OfflineReleaseError as Error;
        let selection = ReleaseSelection::resolve(
            &request.manifest,
            &request.manifest_ref,
            &request.requested_version,
            request.target,
            1,
        )
        .map_err(Error::Selection)?;
        let platform = selection.platform();
        if request
            .installer_identity
            .as_ref()
            .is_some_and(|installer| {
                installer.version != request.requested_version
                    || installer.executable_digest != platform.installer.blob.digest
            })
        {
            return Err(Error::IncompatibleInstaller);
        }
        selection
            .verify_asset_bytes::<P>(&request.context, &mut request.available_assets)
            .map_err(Error::Assets)?;
        let checks = [
            VerificationCheckCode::ManifestDigest,
            VerificationCheckCode::ProductVersion,
            VerificationCheckCode::Target,
            VerificationCheckCode::ArchiveDigest,
            VerificationCheckCode::InstallerCompatibility,
        ]
        .into_iter()
        .map(|code| VerificationCheck {
            code,
            status: VerificationStatus::Satisfied,
            evidence_refs: vec![request.manifest_ref.clone()],
        })
        .collect();
        let summary = VerifiedReleaseSummary {
            manifest_ref: request.manifest_ref,
            version: request.requested_version,
            target: request.target,
            archive: platform.archive.blob.clone(),
            executable: selection.executable().blob.clone(),
            installer_digest: platform.installer.blob.digest.clone(),
            checks,
            verified_at: Timestamp(jiff::Timestamp::now().to_string()),
        };
        Ok(VerifiedReleaseToken {
            summary,
            manifest: request.manifest,
            _assets: request.available_assets,
            #[cfg(any(unix, windows))]
            bundle: None,
        })
    }
}
