//! Resolve an invocation's explicit project input before opening local authority.
use crate::initialization_command::{Publications, absolute};
use migra_app::foundation::PortError;
use migra_contracts::{
    Digest, OpaqueId,
    codec::{CodecFailure, domain_digest},
    commands::CodecErrorCode,
    documents::{AuthoredDocument, PROJECT_FILENAME, ProjectDocument},
    storage::{SourcePath, SourceRole},
};
use migra_core::{ErrorCode, ProjectId};
use migra_platform::input::ExplicitInputs;
use std::{
    io::Read,
    path::{Path, PathBuf},
};

pub(crate) struct ProjectConfig {
    pub path: SourcePath,
    pub digest: Option<Digest>,
    project: Option<OpaqueId>,
}

impl Default for ProjectConfig {
    fn default() -> Self {
        Self {
            path: SourcePath {
                segments: vec![PROJECT_FILENAME.into()],
            },
            digest: None,
            project: None,
        }
    }
}

/// The project document in `bytes`, if it is a valid one of this Migra home.
pub(crate) fn parse(bytes: &[u8]) -> Option<ProjectDocument> {
    let parsed = migra_authoring::toml::read(bytes, Default::default()).ok()?;
    match parsed.document {
        AuthoredDocument::Project(document)
            if document.store_ref.0 == "local"
                && migra_authoring::project::check(&document).is_empty() =>
        {
            Some(document)
        }
        _ => None,
    }
}

impl ProjectConfig {
    pub fn resolve<R: Read + Send>(
        inputs: &ExplicitInputs<R>,
        project: Option<&str>,
        config: Option<&str>,
    ) -> Result<(PathBuf, Self), CodecFailure> {
        let invalid = || CodecFailure::from(CodecErrorCode::InvalidValue);
        let resolve = |value: &str| inputs.path(Path::new(value)).ok().and_then(absolute);
        let Some(config) = config else {
            return Ok((
                resolve(project.unwrap_or(".")).ok_or_else(invalid)?,
                Self::default(),
            ));
        };
        let selected = resolve(config).ok_or_else(invalid)?;
        let parent = selected.parent().ok_or_else(invalid)?;
        if project.is_some_and(|directory| resolve(directory).as_deref() != Some(parent)) {
            return Err(invalid());
        }
        let name = selected
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(invalid)?;
        let path = crate::drafts::path(name)
            .filter(|path| path.segments.len() == 1)
            .ok_or_else(invalid)?;
        let bytes = inputs.file(&selected, 1_048_576).map_err(|_| invalid())?;
        let document = parse(&bytes).ok_or_else(invalid)?;
        Ok((
            parent.to_path_buf(),
            Self {
                path,
                digest: Some(
                    domain_digest(SourceRole::ProjectConfig.digest_domain(), &bytes)
                        .map_err(|_| invalid())?,
                ),
                project: Some(document.project_id),
            },
        ))
    }

    pub fn verify(
        &self,
        project: &ProjectId,
        publications: &Publications,
    ) -> Result<(), PortError> {
        self.verify_id(project.as_str(), publications)
    }

    pub fn verify_id(&self, project: &str, publications: &Publications) -> Result<(), PortError> {
        if self
            .project
            .as_ref()
            .is_some_and(|expected| expected.0 != project)
        {
            return Err(publications.error(ErrorCode::Conflict, "project.config-identity"));
        }
        Ok(())
    }
}
