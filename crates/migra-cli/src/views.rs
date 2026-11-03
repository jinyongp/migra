//! Typed result-to-human projections. No DTO/debug dump or implicit detail read.
use crate::text::{self, Summary, Transcript};
use migra_contracts::{
    cli::{CommandData, InvocationOptions},
    commands::CommandSupport,
    text::{TextPresentationContext, TextStatus, TextStream},
};
use unicode_width::UnicodeWidthStr;

pub struct PreviewRow {
    pub name: String,
    pub detail: String,
}

pub fn preview(
    headline: &str,
    rows: &[PreviewRow],
    options: &InvocationOptions,
    context: &TextPresentationContext,
) -> Transcript {
    let mut output = text::summary(
        &Summary {
            status: TextStatus::Ok,
            headline,
            context: None,
            consequences: &[],
            diagnostics: &[],
            action: None,
        },
        options,
        context,
    );
    let columns = text::columns(context, TextStream::Stdout);
    let rows_shown = rows.len().min(5);
    let rows_safe: Vec<_> = rows[..rows_shown]
        .iter()
        .map(|row| (text::safe(&row.name), text::safe(&row.detail)))
        .collect();
    let first_width = rows_safe
        .iter()
        .map(|(name, _)| UnicodeWidthStr::width(name.as_str()))
        .max()
        .unwrap_or(0)
        .min(32)
        .max(1);
    if columns >= 48 {
        let second_width = columns.saturating_sub(first_width + 4).max(1);
        for (name, detail) in &rows_safe {
            let first = text::wrap(name, first_width, 0, &[]);
            let second = text::wrap(detail, second_width, 0, &[]);
            let left: Vec<_> = first.lines().collect();
            let right: Vec<_> = second.lines().collect();
            for index in 0..left.len().max(right.len()) {
                let left = left.get(index).copied().unwrap_or("");
                let right = right.get(index).copied().unwrap_or("");
                output.stdout.push_str("  ");
                output.stdout.push_str(left);
                if !right.is_empty() {
                    output.stdout.push_str(
                        &" ".repeat(first_width.saturating_sub(UnicodeWidthStr::width(left)) + 2),
                    );
                    output.stdout.push_str(right);
                }
                output.stdout.push('\n');
            }
        }
    } else {
        for (name, detail) in &rows_safe {
            output.stdout.push_str(&text::wrap(name, columns, 2, &[]));
            if !detail.is_empty() {
                output.stdout.push_str(&text::wrap(detail, columns, 4, &[]));
            }
        }
    }
    if rows.len() > rows_shown {
        output.stdout.push_str(&text::wrap(
            &format!(
                "{rows_shown} shown; {} more in this result.",
                rows.len() - rows_shown
            ),
            columns,
            2,
            &[],
        ));
    }
    output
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
            stdout: text::help(&data.text, context),
            stderr: String::new(),
        },
        CommandData::Version(data) => text::summary(
            &Summary {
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
                .map(|entry| PreviewRow {
                    name: entry.schema.id.clone(),
                    detail: format!("revision {}", entry.schema.revision),
                })
                .collect();
            let mut output = preview(
                &format!("{} schemas available.", rows.len()),
                &rows,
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
                .map(|capability| PreviewRow {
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
                &rows,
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
    fn previews_are_bounded_and_unicode_columns_reflow_without_invented_totals() {
        let rows: Vec<_> = (0..8)
            .map(|index| PreviewRow {
                name: format!("환경/서울-{index}"),
                detail: "Specification available".into(),
            })
            .collect();
        let wide = preview("8 declarations returned.", &rows, &options(), &context(73));
        assert!(wide.stdout.contains("5 shown; 3 more in this result."));
        assert!(!wide.stdout.contains("서울-5"));
        for line in wide.stdout.lines() {
            assert!(UnicodeWidthStr::width(line) <= 72);
        }
        let narrow = preview("8 declarations returned.", &rows, &options(), &context(30));
        for line in narrow.stdout.lines() {
            assert!(UnicodeWidthStr::width(line) <= 29);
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
