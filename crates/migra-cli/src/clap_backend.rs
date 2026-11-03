//! CommandSpec projection for lexical parsing/help and static completion only.
//! No defaults/required semantic fields are imposed before structured binding.
use clap::{Arg, ArgAction, Command};
use migra_contracts::commands::*;

pub(crate) fn base(name: impl Into<clap::builder::Str>) -> Command {
    Command::new(name)
        .disable_help_flag(true)
        .disable_version_flag(true)
        .disable_help_subcommand(true)
        .infer_subcommands(false)
        .infer_long_args(false)
        .args_override_self(false)
        .dont_delimit_trailing_values(true)
}
pub(crate) fn argument(parameter: &ParameterSpec, id: String) -> Option<Arg> {
    let repeated = matches!(parameter.value, ParameterValue::Repeated { .. })
        || matches!(
            parameter.spelling,
            ParameterSpelling::Positional { variadic: true, .. }
        );
    let scalar = match &parameter.value {
        ParameterValue::Scalar { scalar } => scalar,
        ParameterValue::Repeated { item } => item,
        ParameterValue::JsonOnly { .. } => return None,
    };
    let mut argument = Arg::new(id)
        .action(if repeated {
            ArgAction::Append
        } else {
            ArgAction::Set
        })
        .value_parser(clap::builder::StringValueParser::new())
        .value_name(
            parameter
                .field_path
                .rsplit('/')
                .next()
                .unwrap_or("value")
                .to_owned(),
        );
    match &parameter.spelling {
        ParameterSpelling::Flag { long } => {
            argument = argument.long(long.strip_prefix("--")?.to_owned());
            if scalar.kind == ScalarKind::Bool {
                argument = argument
                    .num_args(0..=1)
                    .require_equals(true)
                    .default_missing_value("true");
            } else {
                argument = argument.num_args(1);
            }
        }
        ParameterSpelling::Positional { index, variadic } => {
            argument = argument.index((*index + 1) as usize).value_name(
                parameter
                    .field_path
                    .rsplit('/')
                    .next()
                    .unwrap_or("value")
                    .to_owned(),
            );
            if *variadic {
                argument = argument.num_args(0..);
            } else {
                argument = argument.num_args(0..=1);
            }
        }
        ParameterSpelling::StructuredOnly => return None,
    }
    // Enum values are static metadata. Other scalar/semantic checks remain in
    // the common binder so JSON and argv receive the same classifications.
    if scalar.kind == ScalarKind::Enum {
        argument = argument.value_parser(clap::builder::PossibleValuesParser::new(
            scalar.enum_values.clone(),
        ));
    }
    Some(argument)
}
pub(crate) fn selected(spec: &CommandSpec) -> Command {
    let mut command = base("migra").bin_name(format!("migra {}", spec.key.path.join(" ")));
    for (index, parameter) in spec.parameters.iter().enumerate() {
        if let Some(argument) = argument(parameter, format!("p{index}")) {
            command = command.arg(argument);
        }
    }
    command
}
pub(crate) fn usage(spec: &CommandSpec) -> String {
    let mut command = selected(spec);
    for (index, parameter) in spec.parameters.iter().enumerate() {
        if parameter.required && !matches!(parameter.spelling, ParameterSpelling::StructuredOnly) {
            command = command.mut_arg(format!("p{index}"), |argument| {
                let argument = argument.required(true);
                match parameter.spelling {
                    ParameterSpelling::Positional { variadic: true, .. } => argument.num_args(1..),
                    ParameterSpelling::Positional {
                        variadic: false, ..
                    } => argument.num_args(1),
                    _ => argument,
                }
            });
        }
    }
    command.render_usage().to_string()
}
pub(crate) fn error(error: clap::Error) -> CodecErrorCode {
    use clap::error::ErrorKind as E;
    // Never expose Display/context strings: clap errors may contain raw input,
    // unknown option names, file paths, secrets or escape sequences.
    match error.kind() {
        E::ArgumentConflict => CodecErrorCode::DuplicateKey,
        E::UnknownArgument => CodecErrorCode::UnknownField,
        E::MissingRequiredArgument | E::TooFewValues | E::WrongNumberOfValues => {
            CodecErrorCode::MissingField
        }
        E::InvalidUtf8 => CodecErrorCode::InvalidUtf8,
        _ => CodecErrorCode::InvalidValue,
    }
}
pub(crate) fn global(parameter: &ParameterSpec) -> bool {
    parameter.field_path.starts_with("/options/")
        || parameter.field_path.starts_with("/transport/")
        || parameter.field_path == "/api_version"
}
pub(crate) fn tree(registry: &impl CommandRegistry) -> Command {
    let common: Vec<_> = registry
        .index()
        .first()
        .map(|spec| {
            spec.parameters
                .iter()
                .filter(|parameter| global(parameter))
                .cloned()
                .collect()
        })
        .unwrap_or_default();
    fn node(
        registry: &impl CommandRegistry,
        path: Vec<String>,
        common: &[ParameterSpec],
    ) -> Command {
        let mut command = base(path.last().cloned().unwrap_or_else(|| "migra".into()));
        if path.is_empty() {
            for (index, parameter) in common.iter().enumerate() {
                if let Some(argument) = argument(parameter, format!("g{index}")) {
                    command = command.arg(argument.global(true));
                }
            }
            command = command.arg(
                Arg::new("static-help")
                    .long("help")
                    .global(true)
                    .action(ArgAction::SetTrue),
            );
        }
        if let Some(spec) = registry.index().iter().find(|spec| spec.key.path == path) {
            command = command.about(spec.summary.clone());
            for (index, parameter) in spec.parameters.iter().enumerate() {
                if common
                    .iter()
                    .any(|global| global.field_path == parameter.field_path)
                {
                    continue;
                }
                if let Some(argument) = argument(parameter, format!("p{index}")) {
                    command = command.arg(argument);
                }
            }
        }
        let children: std::collections::BTreeSet<_> = registry
            .index()
            .iter()
            .filter(|spec| spec.key.path.starts_with(&path) && spec.key.path.len() > path.len())
            .map(|spec| spec.key.path[path.len()].clone())
            .filter(|name| !name.starts_with('-'))
            .collect();
        for child in children {
            command = command.subcommand(node(
                registry,
                path.iter().cloned().chain([child]).collect(),
                common,
            ));
        }
        command
    }
    node(registry, vec![], &common)
}
