//! Typed result-to-human projections. No DTO/debug dump or implicit detail read.
use crate::text::{self, Detail, Row, Summary, Transcript};
use migra_contracts::{
    cli::{CommandData, InvocationOptions},
    commands::CommandSupport,
    text::{TextPresentationContext, TextProfile, TextStatus, TextStream},
};

/// Carry the original project selection into a concrete follow-up command.
pub(crate) fn advice(
    options: &InvocationOptions,
    arguments: &[&str],
    reference: &str,
    message: &str,
) -> text::Action {
    let mut argv = vec!["migra".into()];
    for (flag, value) in [
        ("--project", &options.project),
        ("--config", &options.config),
    ] {
        if let Some(value) = value {
            if value.0.starts_with('-') {
                argv.push(format!("{flag}={}", value.0));
            } else {
                argv.push(flag.into());
                argv.push(value.0.clone());
            }
        }
    }
    argv.extend(arguments.iter().map(|word| (*word).to_owned()));
    if reference.starts_with('-') {
        argv.push("--".into());
    }
    argv.push(reference.into());
    text::Action {
        message: message.into(),
        argv,
        original_reference: Some(reference.into()),
    }
}

fn preview(
    headline: &str,
    rows: Vec<Row>,
    options: &InvocationOptions,
    context: &TextPresentationContext,
) -> Transcript {
    text::summary(
        &Summary {
            profile: TextProfile::List,
            status: TextStatus::Ok,
            headline,
            context: None,
            consequences: &[Detail::Rows {
                rows,
                has_next: false,
            }],
            diagnostics: &[],
            action: None,
        },
        options,
        context,
    )
}

/// Static query presentations; other data delegates to its owning use case's
/// typed projection. Completion source is deliberately verbatim, not a summary.
pub fn discovery(
    data: &CommandData,
    options: &InvocationOptions,
    context: &TextPresentationContext,
) -> Option<Transcript> {
    Some(match data {
        CommandData::Help(data) => Transcript {
            stdout: text::help(
                &crate::help::document(&data.path, &data.specs),
                options.color,
                context,
            ),
            stderr: String::new(),
        },
        CommandData::Version(data) => text::summary(
            &Summary {
                profile: TextProfile::Summary,
                status: TextStatus::Ok,
                headline: &format!("migra {}", data.version.0),
                context: None,
                consequences: &[],
                diagnostics: &[],
                action: None,
            },
            options,
            context,
        ),
        CommandData::Completion(data) => Transcript {
            stdout: data.content.clone(),
            stderr: String::new(),
        },
        CommandData::Schema(data) => {
            let rows: Vec<_> = data
                .entries
                .iter()
                .map(|entry| Row {
                    name: entry.schema.id.clone(),
                    detail: format!("revision {}", entry.schema.revision),
                })
                .collect();
            let mut output = preview(
                &format!("{} schemas available.", rows.len()),
                rows,
                options,
                context,
            );
            output.stdout.push_str(&text::wrap(
                "Use --output json to read the full schema documents.",
                text::columns(context, TextStream::Stdout),
                2,
                &[],
            ));
            output
        }
        CommandData::Capabilities(data) if matches!(data.live, migra_contracts::Nullable::Null) => {
            let rows: Vec<_> = data
                .r#static
                .iter()
                .map(|capability| Row {
                    name: capability
                        .id
                        .strip_prefix("command:")
                        .map_or_else(|| capability.id.clone(), |path| path.replace('/', " ")),
                    detail: match capability.support {
                        CommandSupport::Specified => "Specification available",
                        CommandSupport::Implemented => "Implementation available",
                        CommandSupport::Verified { .. } => "Verification evidence available",
                    }
                    .into(),
                })
                .collect();
            let mut output = preview(
                &format!("{} command capabilities declared.", rows.len()),
                rows,
                options,
                context,
            );
            output.stdout.push_str(&text::wrap(
                "Use --output json to read every declaration and requirement.",
                text::columns(context, TextStream::Stdout),
                2,
                &[],
            ));
            output
        }
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use migra_contracts::{
        OutputMode,
        cli::{AlwaysFalse, ColorMode, CompletionData, Shell},
    };
    use migra_presentation::display_width;
    fn options() -> InvocationOptions {
        InvocationOptions {
            output: OutputMode::Text,
            color: ColorMode::Never,
            no_input: true,
            interactive: false,
            quiet: false,
            wait_timeout: None,
            project: None,
            config: None,
        }
    }
    fn context(columns: u16) -> TextPresentationContext {
        TextPresentationContext {
            stdout_is_terminal: true,
            stderr_is_terminal: false,
            stdout_columns: Some(columns),
            stderr_columns: None,
            no_color: true,
        }
    }
    #[test]
    fn recovery_advice_preserves_option_like_configuration_paths() {
        let mut options = options();
        options.config = Some(migra_contracts::cli::PathInput("--team config.toml".into()));
        let action = advice(
            &options,
            &["request", "show"],
            "request_3",
            "Read the original request.",
        );
        assert_eq!(
            action.argv,
            [
                "migra",
                "--config=--team config.toml",
                "request",
                "show",
                "request_3"
            ]
        );
        let rendered = text::advisory(&action, 72);
        let arguments = rendered
            .lines()
            .map(str::trim)
            .find(|line| line.starts_with('['))
            .unwrap();
        assert_eq!(
            serde_json::from_str::<Vec<String>>(arguments).unwrap(),
            action.argv
        );
    }
    #[test]
    fn previews_are_bounded_and_unicode_columns_reflow_without_invented_totals() {
        let rows = || {
            (0..8)
                .map(|index| Row {
                    name: format!("환경/서울-{index}"),
                    detail: "Specification available".into(),
                })
                .collect()
        };
        let wide = preview("8 declarations returned.", rows(), &options(), &context(73));
        assert!(wide.stdout.contains("5 shown. 3 more in this result."));
        assert!(!wide.stdout.contains("서울-5"));
        for line in wide.stdout.lines() {
            assert!(display_width(line) <= 72);
        }
        let narrow = preview("8 declarations returned.", rows(), &options(), &context(30));
        for line in narrow.stdout.lines() {
            assert!(display_width(line) <= 29);
        }
        assert!(narrow.stdout.contains("    Specification"));
    }
    #[test]
    fn explicitly_requested_completion_source_retains_syntax_and_length() {
        let source = "# exact source\n".to_owned() + &"x".repeat(200) + "\n";
        let data = CommandData::Completion(Box::new(CompletionData {
            shell: Shell::Bash,
            content: source.clone(),
            installed: AlwaysFalse(false),
        }));
        assert_eq!(
            discovery(&data, &options(), &context(10)).unwrap().stdout,
            source
        );
    }
}
