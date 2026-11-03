//! Explicit invocation composition: bounded native bytes and actual TOML reader.
use crate::parse::{InvocationInputs, ParseFailure};
use migra_contracts::{
    cli,
    codec::CodecFailure,
    commands::{CodecErrorCode, CodecLimits},
    documents::AuthoredDocument,
};
use migra_platform::input::{ExplicitInputs, InputFailure};
use serde_json::Value;
use std::{collections::BTreeSet, io::Read, path::Path};

pub struct NativeInputs<R, D> {
    pub native: ExplicitInputs<R>,
    /// The invocation's actual publisher retains native/authoring facts and
    /// classifies unavailable input separately from malformed user syntax.
    pub diagnostics: D,
}
#[derive(Debug)]
pub enum InputIssue {
    Native(InputFailure),
    Document(migra_authoring::toml::ReadFailure),
}
fn failure(code: CodecErrorCode) -> CodecFailure {
    code.into()
}
fn maximum(limits: &CodecLimits) -> Result<u64, CodecFailure> {
    limits
        .max_bytes
        .0
        .parse()
        .map_err(|_| failure(CodecErrorCode::ResourceLimit))
}
/// Convert an admitted targets document into actual CLI values. Relative
/// values-file paths are resolved against the targets file, never ambient cwd.
pub fn target_entries(
    document: migra_contracts::documents::TargetsDocument,
    path: &Path,
) -> Result<Vec<cli::TargetEntry>, CodecFailure> {
    if document.targets.is_empty() {
        return Err(failure(CodecErrorCode::InvalidValue));
    }
    let mut ids = BTreeSet::new();
    document
        .targets
        .into_iter()
        .map(|entry| {
            if entry.binding.is_some() && entry.env.is_none() {
                return Err(failure(CodecErrorCode::MissingField));
            }
            if !ids.insert(entry.id.0.clone()) {
                return Err(failure(CodecErrorCode::DuplicateKey));
            }
            let values = entry
                .values_file
                .map(|file| -> Result<cli::ValuesInput, CodecFailure> {
                    let relative = Path::new(&file.0);
                    let path = if relative.is_absolute() {
                        relative.to_owned()
                    } else {
                        path.parent()
                            .ok_or_else(|| failure(CodecErrorCode::InvalidValue))?
                            .join(relative)
                    };
                    Ok(cli::ValuesInput::File {
                        values_file: cli::PathInput(
                            path.to_str()
                                .ok_or_else(|| failure(CodecErrorCode::InvalidUtf8))?
                                .into(),
                        ),
                    })
                })
                .transpose()?;
            Ok(cli::TargetEntry {
                id: entry.id.0,
                target: migra_contracts::OpaqueId(entry.target.0),
                scope: migra_contracts::OpaqueId(entry.scope.0),
                graph: migra_contracts::OpaqueId(entry.graph.0),
                env: entry.env.map(|v| v.0),
                binding: entry.binding.map(|v| migra_contracts::OpaqueId(v.0)),
                to: entry.to.map(|v| cli::ArtifactInput::Registered {
                    id: v.0,
                    expected_revision: None,
                }),
                values,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{io::Cursor, path::PathBuf};
    #[test]
    fn real_targets_toml_lowers_goal_values_and_arbitrary_environment_names() {
        let parsed = migra_authoring::toml::read(
            br#"kind = "migra.targets"
dsl_version = 1
[[targets]]
id = "customer-west"
target = "db-1"
scope = "tenant-a"
graph = "orders"
env = "Preview/team-42"
binding = "orders-db"
to = "release-goal"
values_file = "params/west.toml"
"#,
            migra_authoring::toml::ReadLimits::default(),
        )
        .unwrap();
        let AuthoredDocument::Targets(document) = parsed.document else {
            panic!("wrong document")
        };
        let entries = target_entries(document, Path::new("/work/rollouts/targets.toml")).unwrap();
        assert_eq!(entries[0].env.as_deref(), Some("Preview/team-42"));
        assert!(
            matches!(&entries[0].to, Some(cli::ArtifactInput::Registered { id, expected_revision: None }) if id == "release-goal")
        );
        assert!(
            matches!(&entries[0].values, Some(cli::ValuesInput::File { values_file }) if values_file.0 == "/work/rollouts/params/west.toml")
        );
    }
    #[test]
    fn native_stdin_failure_facts_reach_the_invocation_publisher() {
        let provider = NativeInputs {
            native: ExplicitInputs::new(PathBuf::from("/work"), Cursor::new(b"{}".to_vec()))
                .unwrap(),
            diagnostics: |path: &str, issue: InputIssue| {
                assert_eq!(path, "-");
                let InputIssue::Native(issue) = issue else {
                    panic!("wrong issue")
                };
                assert_eq!(issue.code, migra_platform::PlatformErrorCode::Busy);
                CodecFailure::from(CodecErrorCode::ResourceLimit).into()
            },
        };
        let limits = CodecLimits {
            max_bytes: migra_contracts::UInt64Decimal("1024".into()),
            max_depth: 16,
            max_items: migra_contracts::UInt64Decimal("64".into()),
        };
        assert_eq!(provider.request("-", &limits).unwrap(), b"{}");
        assert_eq!(
            provider.request("-", &limits).unwrap_err().cause.code,
            CodecErrorCode::ResourceLimit
        );
    }
}
impl<R: Read + Send, D: Fn(&str, InputIssue) -> ParseFailure> InvocationInputs
    for NativeInputs<R, D>
{
    fn request(&self, path: &str, limits: &CodecLimits) -> Result<Vec<u8>, ParseFailure> {
        let cap = maximum(limits)?;
        if path == "-" {
            self.native.standard_input(cap)
        } else {
            self.native.file(Path::new(path), cap)
        }
        .map_err(|issue| (self.diagnostics)(path, InputIssue::Native(issue)))
    }
    fn targets(&self, path: &str, limits: &CodecLimits) -> Result<Value, ParseFailure> {
        if path == "-" {
            return Err(failure(CodecErrorCode::InvalidValue).into());
        }
        let cap = maximum(limits)?;
        let bytes = self
            .native
            .file(Path::new(path), cap)
            .map_err(|issue| (self.diagnostics)(path, InputIssue::Native(issue)))?;
        let defaults = migra_authoring::toml::ReadLimits::default();
        let read_limits = migra_authoring::toml::ReadLimits {
            max_bytes: usize::try_from(cap)
                .map_err(|_| failure(CodecErrorCode::ResourceLimit))?
                .min(defaults.max_bytes),
            max_nodes: limits
                .max_items
                .0
                .parse::<usize>()
                .map_err(|_| failure(CodecErrorCode::ResourceLimit))?
                .min(defaults.max_nodes),
            max_depth: (limits.max_depth as usize).min(defaults.max_depth),
            ..defaults
        };
        let parsed = migra_authoring::toml::read(&bytes, read_limits)
            .map_err(|issue| (self.diagnostics)(path, InputIssue::Document(issue)))?;
        let AuthoredDocument::Targets(document) = parsed.document else {
            return Err(failure(CodecErrorCode::InvalidType).into());
        };
        let path = self
            .native
            .path(Path::new(path))
            .map_err(|issue| (self.diagnostics)(path, InputIssue::Native(issue)))?;
        serde_json::to_value(target_entries(document, &path)?)
            .map_err(|_| failure(CodecErrorCode::InvalidValue).into())
    }
}
