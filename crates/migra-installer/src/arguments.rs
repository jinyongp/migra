use super::Failure;
use migra_contracts::{OpaqueId, Revision, installer::*, release::ExactVersion};
use std::{collections::BTreeMap, ffi::OsString};

pub(super) struct Invocation {
    pub command: Vec<String>,
    pub json: bool,
    pub request: Result<InstallerRequest, Failure>,
}

impl Invocation {
    pub fn read(argv: &[OsString]) -> Self {
        let json = argv.iter().enumerate().any(|(i, word)| {
            word == "--output=json"
                || (word == "--output" && argv.get(i + 1).is_some_and(|value| value == "json"))
        });
        let mut command = Vec::new();
        let request = parse(argv, &mut command);
        Self {
            command,
            json,
            request,
        }
    }
}

fn parse(argv: &[OsString], path: &mut Vec<String>) -> Result<InstallerRequest, Failure> {
    let mut command = None;
    let mut fields = BTreeMap::new();
    let mut arguments = argv.iter();
    while let Some(raw) = arguments.next() {
        let raw = raw.to_str().ok_or_else(|| Failure::invalid("/arguments"))?;
        let (flag, joined) = raw
            .split_once('=')
            .map_or((raw, None), |(key, value)| (key, Some(value)));
        let (field, value) = match flag {
            "install" | "list" | "activate" if command.is_none() && joined.is_none() => {
                command = Some(flag);
                path.push(flag.to_owned());
                continue;
            }
            "--activate" | "--update" | "--no-input" | "--quiet" if joined.is_none() => (flag, ""),
            "--version" | "--bundle" | "--install-root" | "--bin-dir" | "--if-revision"
            | "--installation" | "--request-id" | "--output" | "--api-version" | "--color"
            | "--bundle-sha256" => {
                let value = joined
                    .or_else(|| arguments.next().and_then(|value| value.to_str()))
                    .filter(|value| {
                        !value.is_empty()
                            && !value.starts_with("--")
                            && !value.chars().any(char::is_control)
                    })
                    .ok_or_else(|| Failure::invalid("/arguments"))?;
                (flag, value)
            }
            _ => return Err(Failure::invalid("/arguments")),
        };
        if fields.insert(field, value).is_some() {
            return Err(Failure::invalid("/arguments"));
        }
    }
    if !matches!(fields.remove("--api-version"), None | Some("1"))
        || !matches!(fields.remove("--output"), None | Some("text" | "json"))
        || !matches!(
            fields.remove("--color"),
            None | Some("auto" | "always" | "never")
        )
    {
        return Err(Failure::invalid("/arguments"));
    }
    fields.remove("--quiet");
    fields.remove("--no-input");
    let request_id = fields.remove("--request-id").map(|id| OpaqueId(id.into()));
    let install_root = fields.remove("--install-root").map(str::to_owned);
    let (command, body) = match command {
        Some("install") => {
            let source = match (fields.remove("--version"), fields.remove("--bundle")) {
                (Some(version), None) => InstallSourceInput::Version {
                    version: ExactVersion(version.into()),
                },
                (None, Some(bundle)) => InstallSourceInput::Bundle {
                    bundle: bundle.into(),
                    bundle_sha256: fields
                        .remove("--bundle-sha256")
                        .map(parse_digest)
                        .transpose()?,
                },
                _ => return Err(Failure::invalid("/body/source")),
            };
            let activate = fields.remove("--activate").is_some();
            let update = fields.remove("--update").is_some();
            if activate && update {
                return Err(Failure::invalid("--update"));
            }
            let body = InstallInput {
                source,
                install_root,
                bin_dir: fields.remove("--bin-dir").map(str::to_owned),
                activate,
                update,
                expected_selection_revision: fields
                    .remove("--if-revision")
                    .map(|rev| Revision(rev.into())),
            };
            (
                InstallerCommand::Install([InstallCommandWord::Install]),
                InstallerBody::Install(body),
            )
        }
        Some("list") => (
            InstallerCommand::List([ListCommandWord::List]),
            InstallerBody::List(InstallListInput { install_root }),
        ),
        Some("activate") => {
            let body = ActivateInput {
                installation_id: OpaqueId(
                    fields
                        .remove("--installation")
                        .ok_or_else(|| Failure::invalid("--installation"))?
                        .into(),
                ),
                if_revision: Revision(
                    fields
                        .remove("--if-revision")
                        .ok_or_else(|| Failure::invalid("--if-revision"))?
                        .into(),
                ),
                install_root,
                bin_dir: fields.remove("--bin-dir").map(str::to_owned),
            };
            (
                InstallerCommand::Activate([ActivateCommandWord::Activate]),
                InstallerBody::Activate(body),
            )
        }
        _ => {
            let mut invalid = Failure::invalid("/arguments");
            invalid.code = "migra.input.invalid_command";
            invalid.parameter = None;
            return Err(invalid);
        }
    };
    if !fields.is_empty() {
        return Err(Failure::invalid("/arguments"));
    }
    Ok(InstallerRequest {
        api_version: 1,
        command,
        request_id,
        body,
    })
}

fn parse_digest(value: &str) -> Result<migra_contracts::Digest, Failure> {
    let valid = value.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    });
    if !valid {
        return Err(Failure::invalid("--bundle-sha256"));
    }
    Ok(migra_contracts::Digest(value.into()))
}
