//! Exact command selection and request admission. Services are never opened here.
use crate::{ParsedInvocation, argv};
use migra_contracts::{
    CommandDiagnostic, FormatSelection, Program,
    cli::ColorMode,
    codec::{CodecFailure, parse_json},
    commands::*,
};
use serde_json::Value;
use std::{collections::BTreeMap, ffi::OsString};

#[cfg(test)]
#[path = "parse_tests.rs"]
mod tests;

#[derive(Debug)]
pub enum AdmissionCause {
    Codec(CodecFailure),
    Input(crate::inputs::InputIssue),
    Assessment(migra_contracts::classifier::AssessmentError),
}
impl AdmissionCause {
    pub fn codec(&self) -> Option<&CodecFailure> {
        match self {
            Self::Codec(cause) => Some(cause),
            Self::Input(_) | Self::Assessment(_) => None,
        }
    }
}
impl From<migra_contracts::classifier::AssessmentError> for ParseFailure {
    fn from(cause: migra_contracts::classifier::AssessmentError) -> Self {
        Self {
            cause: AdmissionCause::Assessment(cause),
            diagnostics: vec![],
        }
    }
}
#[derive(Debug)]
pub struct ParseFailure {
    pub cause: AdmissionCause,
    /// Already-issued diagnostics from a supplied codec are preserved verbatim.
    pub diagnostics: Vec<CommandDiagnostic>,
}
impl From<CodecFailure> for ParseFailure {
    fn from(cause: CodecFailure) -> Self {
        Self {
            cause: AdmissionCause::Codec(cause),
            diagnostics: vec![],
        }
    }
}
impl From<argv::ArgumentFailure> for ParseFailure {
    fn from(value: argv::ArgumentFailure) -> Self {
        value.cause.into()
    }
}
impl From<CodecError> for ParseFailure {
    fn from(value: CodecError) -> Self {
        Self {
            cause: AdmissionCause::Codec(value.code.into()),
            diagnostics: value.diagnostics,
        }
    }
}
fn invalid(code: CodecErrorCode) -> ParseFailure {
    CodecFailure::from(code).into()
}
fn published(value: CodecError) -> ParseFailure {
    ParseFailure {
        cause: AdmissionCause::Codec(value.code.into()),
        diagnostics: value.diagnostics,
    }
}

/// Reads are limited to explicit invocation inputs. A host resolves relative
/// paths against the supplied invocation cwd, never discovered project state.
pub trait InvocationInputs {
    fn request(&self, path: &str, limits: &CodecLimits) -> Result<Vec<u8>, ParseFailure>;
    /// Admit UTF-8 migra.targets TOML through the selected document frontend and
    /// return only its normalized, typed CLI TargetEntry array. No remote fetch.
    fn targets(&self, path: &str, limits: &CodecLimits) -> Result<Value, ParseFailure>;
}

pub struct Selection<'a> {
    pub spec: &'a CommandSpec,
    pub arguments: Vec<OsString>,
}
#[derive(Debug)]
pub struct AdmissionFailure<'a> {
    pub command: Option<&'a CommandSpec>,
    pub format: FormatSelection,
    pub color: ColorMode,
    pub boundary: crate::diagnostics::AdmissionBoundary,
    pub error: Box<ParseFailure>,
}
fn arguments_bounded(arguments: &[OsString]) -> bool {
    arguments.len() <= 4096
        && arguments
            .iter()
            .try_fold(0usize, |sum, value| sum.checked_add(value.len()))
            .is_some_and(|n| n <= 1_048_576)
}
/// Presentation selection only, before command or request admission. Values
/// after `--` and the contents of input files are never interpreted as flags.
/// Duplicate, invalid, incomplete or unbounded selections cannot select JSON.
pub fn output_selection(arguments: &[OsString]) -> FormatSelection {
    if !arguments_bounded(arguments) {
        return FormatSelection::Ambiguous;
    }
    let mut selected = None;
    let mut arguments = arguments.iter();
    while let Some(argument) = arguments.next() {
        let bytes = argument.as_encoded_bytes();
        if bytes == b"--" {
            break;
        }
        let value = if bytes == b"--output" {
            arguments.next().map(|value| value.as_encoded_bytes())
        } else if let Some(value) = bytes.strip_prefix(b"--output=") {
            Some(value)
        } else {
            continue;
        };
        if selected.is_some() {
            return FormatSelection::Ambiguous;
        }
        selected = Some(match value {
            Some(b"text") => FormatSelection::Text,
            Some(b"json") => FormatSelection::Json,
            Some(b"jsonl") => FormatSelection::Jsonl,
            _ => return FormatSelection::Ambiguous,
        });
    }
    selected.unwrap_or(FormatSelection::Default)
}
fn global(parameter: &ParameterSpec) -> bool {
    parameter.field_path.starts_with("/options/")
        || parameter.field_path.starts_with("/transport/")
        || ["/api_version", "/request_id"].contains(&parameter.field_path.as_str())
}
fn boolean(parameter: &ParameterSpec) -> bool {
    matches!(&parameter.value, ParameterValue::Scalar { scalar } if scalar.kind == ScalarKind::Bool)
}
fn help<'a>(
    registry: &'a impl CommandRegistry,
    path: &[String],
    mut arguments: Vec<OsString>,
) -> Result<Selection<'a>, ParseFailure> {
    let spec = registry
        .lookup(
            &CommandKey {
                executable: Program::Migra,
                path: vec!["--help".into()],
            },
            1,
        )
        .map_err(published)?;
    arguments.push("--".into());
    arguments.extend(path.iter().map(OsString::from));
    Ok(Selection { spec, arguments })
}
/// `arguments` excludes argv[0]. No abbreviations, alias dispatch, correction,
/// filesystem discovery, or plugin loading participates in path selection.
pub fn select<'a>(
    registry: &'a impl CommandRegistry,
    arguments: &[OsString],
) -> Result<Selection<'a>, ParseFailure> {
    if arguments.len() > 4096 || arguments.iter().map(|v| v.len()).sum::<usize>() > 1_048_576 {
        return Err(invalid(CodecErrorCode::ResourceLimit));
    }
    let mut path = Vec::<String>::new();
    let mut prefix = vec![];
    let mut group_help = false;
    let mut index = 0;
    while let Some(raw) = arguments.get(index) {
        let word = raw
            .to_str()
            .ok_or_else(|| invalid(CodecErrorCode::InvalidUtf8))?;
        if word == "--help" {
            if group_help {
                return Err(invalid(CodecErrorCode::DuplicateKey));
            }
            if path.is_empty() {
                let spec = registry
                    .lookup(
                        &CommandKey {
                            executable: Program::Migra,
                            path: vec!["--help".into()],
                        },
                        1,
                    )
                    .map_err(published)?;
                prefix.extend_from_slice(&arguments[index + 1..]);
                return Ok(Selection {
                    spec,
                    arguments: prefix,
                });
            }
            group_help = true;
        } else if word.starts_with('-') {
            let (flag, attached) = word
                .split_once('=')
                .map_or((word, false), |(flag, _)| (flag, true));
            let parameter = registry.index().iter().flat_map(|spec| &spec.parameters).find(|parameter| global(parameter) && matches!(&parameter.spelling, ParameterSpelling::Flag { long } if long == flag)).ok_or_else(|| invalid(CodecErrorCode::UnknownField))?;
            prefix.push(raw.clone());
            if !attached && !boolean(parameter) {
                index += 1;
                prefix.push(
                    arguments
                        .get(index)
                        .ok_or_else(|| invalid(CodecErrorCode::MissingField))?
                        .clone(),
                );
            }
        } else {
            if group_help {
                return Err(invalid(CodecErrorCode::InvalidValue));
            }
            path.push(word.into());
            let matches: Vec<_> = registry
                .index()
                .iter()
                .filter(|spec| spec.key.path.starts_with(&path))
                .collect();
            if matches.is_empty() {
                return Err(invalid(CodecErrorCode::UnsupportedContract));
            }
            if let Some(spec) = matches.iter().find(|spec| spec.key.path == path) {
                // A help flag is recognized only in an option position; an
                // explicit option value or operand after -- remains literal.
                let tail = &arguments[index + 1..];
                let mut cursor = 0;
                let mut help_globals = vec![];
                let mut wants_help = false;
                while let Some(value) = tail.get(cursor).and_then(|v| v.to_str()) {
                    if value == "--" {
                        break;
                    }
                    if value == "--help" {
                        wants_help = true;
                        cursor += 1;
                        continue;
                    }
                    let flag = value.split_once('=').map_or(value, |(flag, _)| flag);
                    if let Some(parameter) = spec.parameters.iter().find(
                        |p| matches!(&p.spelling, ParameterSpelling::Flag { long } if long == flag),
                    ) {
                        if global(parameter) {
                            help_globals.push(tail[cursor].clone());
                        }
                        if !value.contains('=') && !boolean(parameter) {
                            cursor += 1;
                            if global(parameter)
                                && let Some(value) = tail.get(cursor)
                            {
                                help_globals.push(value.clone());
                            }
                        }
                    }
                    cursor += 1;
                }
                if wants_help {
                    prefix.extend(help_globals);
                    return help(registry, &path, prefix);
                }
                prefix.extend_from_slice(tail);
                return Ok(Selection {
                    spec,
                    arguments: prefix,
                });
            }
        }
        index += 1;
    }
    help(registry, &path, prefix)
}

/// Bind a strict JSON request with disjoint CLI fields, then validate against
/// the selected embedded request schema before exposing a typed invocation.
pub fn parse(
    registry: &impl CommandRegistry,
    codec: &impl ContractCodec,
    inputs: &impl InvocationInputs,
    arguments: &[OsString],
    limits: CodecLimits,
) -> Result<ParsedInvocation, ParseFailure> {
    admit(registry, codec, inputs, arguments, limits).map_err(|failure| *failure.error)
}
/// Selection and input are each admitted once. Failure carries the actual
/// selected command, safe format decision and boundary for error rendering.
pub fn admit<'a>(
    registry: &'a impl CommandRegistry,
    codec: &impl ContractCodec,
    inputs: &impl InvocationInputs,
    arguments: &[OsString],
    limits: CodecLimits,
) -> Result<ParsedInvocation, Box<AdmissionFailure<'a>>> {
    use crate::diagnostics::AdmissionBoundary as Boundary;
    let format = output_selection(arguments);
    if !arguments_bounded(arguments) {
        return Err(Box::new(AdmissionFailure {
            command: None,
            format,
            color: ColorMode::Never,
            boundary: Boundary::Arguments,
            error: Box::new(invalid(CodecErrorCode::ResourceLimit)),
        }));
    }
    let color = crate::text::color_selection(arguments);
    if format == FormatSelection::Ambiguous {
        return Err(Box::new(AdmissionFailure {
            command: None,
            format,
            color,
            boundary: Boundary::Arguments,
            error: Box::new(invalid(CodecErrorCode::InvalidValue)),
        }));
    }
    let selected = select(registry, arguments).map_err(|error| {
        Box::new(AdmissionFailure {
            command: None,
            format,
            color,
            boundary: Boundary::CommandSelection,
            error: Box::new(error),
        })
    })?;
    let command = selected.spec;
    let mut boundary = Boundary::Arguments;
    parse_selected(codec, inputs, selected, limits, &mut boundary).map_err(|error| {
        Box::new(AdmissionFailure {
            command: Some(command),
            format,
            color,
            boundary,
            error: Box::new(error),
        })
    })
}
fn parse_selected(
    codec: &impl ContractCodec,
    inputs: &impl InvocationInputs,
    selected: Selection<'_>,
    limits: CodecLimits,
    boundary: &mut crate::diagnostics::AdmissionBoundary,
) -> Result<ParsedInvocation, ParseFailure> {
    let spec = selected.spec;
    let supplied = argv::scan(spec, &selected.arguments)?;
    if let Some((_, mode)) = supplied
        .iter()
        .find(|(index, _)| spec.parameters[*index].field_path == "/options/output")
    {
        let mode = serde_json::from_value(mode.clone())
            .map_err(|_| invalid(CodecErrorCode::InvalidValue))?;
        if !spec.output_modes.contains(&mode) {
            return Err(invalid(CodecErrorCode::InvalidValue));
        }
    }
    let input_path = supplied.iter().find_map(|(index, value)| {
        (spec.parameters[*index].field_path == "/transport/input")
            .then(|| value.as_str())
            .flatten()
    });
    let enabled = |path: &str| {
        supplied.iter().any(|(index, value)| {
            spec.parameters[*index].field_path == path && value == &Value::Bool(true)
        })
    };
    if enabled("/options/interactive") && (input_path == Some("-") || enabled("/options/no_input"))
    {
        return Err(invalid(CodecErrorCode::InvalidValue));
    }
    let structured = input_path
        .map(|path| -> Result<Value, ParseFailure> {
            *boundary = crate::diagnostics::AdmissionBoundary::RequestDocument;
            let bytes = inputs.request(path, &limits)?;
            let value = parse_json(&bytes, &limits).map_err(CodecFailure::from)?;
            // Transport/presentation options belong to argv. Removing unknown
            // document fields would conceal mistakes before strict codec admission.
            if !value.is_object()
                || value.as_object().is_some_and(|fields| {
                    fields.keys().any(|key| {
                        !["api_version", "command", "request_id", "body"].contains(&key.as_str())
                    })
                })
            {
                return Err(invalid(CodecErrorCode::UnknownField));
            }
            Ok(value)
        })
        .transpose()?;
    *boundary = crate::diagnostics::AdmissionBoundary::Arguments;
    let mut targets = BTreeMap::new();
    for (index, value) in &supplied {
        if matches!(
            spec.parameters[*index].binding,
            Some(ParameterBinding::TargetsFile { .. })
        ) {
            let parameter = &spec.parameters[*index];
            if structured
                .as_ref()
                .and_then(|value| {
                    value.pointer(
                        parameter
                            .semantic_path
                            .as_deref()
                            .unwrap_or(&parameter.field_path),
                    )
                })
                .is_some()
            {
                return Err(invalid(CodecErrorCode::DuplicateKey));
            }
            let path = value
                .as_str()
                .ok_or_else(|| invalid(CodecErrorCode::InvalidType))?;
            if path == "-" {
                return Err(invalid(CodecErrorCode::InvalidValue));
            }
            *boundary = crate::diagnostics::AdmissionBoundary::RequestDocument;
            targets.insert(path.into(), inputs.targets(path, &limits)?);
            *boundary = crate::diagnostics::AdmissionBoundary::Arguments;
        }
    }
    let from_document = structured.is_some();
    let bound = argv::bind(spec, &selected.arguments, structured, &targets)?;
    if !spec.output_modes.contains(&bound.options.output) {
        return Err(invalid(CodecErrorCode::InvalidValue));
    }
    if bound.options.interactive && bound.options.no_input {
        return Err(invalid(CodecErrorCode::InvalidValue));
    }
    let bytes =
        serde_json::to_vec(&bound.request).map_err(|_| invalid(CodecErrorCode::InvalidValue))?;
    if from_document {
        *boundary = crate::diagnostics::AdmissionBoundary::RequestDocument;
    }
    let request = codec
        .decode_request(DecodeRequest {
            contract: ContractId {
                kind: spec.input.id.clone(),
                revision: spec.input.revision,
            },
            bytes: &bytes,
            limits,
        })
        .map_err(published)?
        .value;
    Ok(ParsedInvocation {
        request,
        options: bound.options,
        services: bound.services,
    })
}
