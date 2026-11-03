//! Human layout only. Callers supply task facts from the actual typed result;
//! this module never reassesses effects or fetches additional information.
use migra_contracts::{
    cli::{ColorMode, InvocationOptions},
    text::{TextPresentationContext, TextStatus, TextStream},
};
use unicode_segmentation::UnicodeSegmentation;
use unicode_width::UnicodeWidthStr;

pub struct Summary<'a> {
    pub status: TextStatus,
    pub headline: &'a str,
    pub context: Option<&'a str>,
    /// Safety/effect/acceptance facts are mandatory and never line-budgeted away.
    pub consequences: &'a [String],
    pub diagnostics: &'a [String],
    pub action: Option<&'a Action>,
}
pub struct Action {
    pub message: String,
    /// Advisory only. Unsafe/nonportable argv is described instead of quoted
    /// as executable advice. No shell is launched by rendering.
    pub argv: Vec<String>,
    /// Actual original identity for nonportable command advice. Never inferred
    /// by treating a positional argument or display name as recovery authority.
    pub original_reference: Option<String>,
}
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Transcript {
    pub stdout: String,
    pub stderr: String,
}

pub fn columns(context: &TextPresentationContext, stream: TextStream) -> usize {
    let (terminal, columns) = match stream {
        TextStream::Stdout => (context.stdout_is_terminal, context.stdout_columns),
        TextStream::Stderr => (context.stderr_is_terminal, context.stderr_columns),
    };
    if terminal {
        columns
            .filter(|value| *value > 0)
            .map_or(72, |value| value.saturating_sub(1).max(1) as usize)
            .min(72)
    } else {
        72
    }
}
/// Terminal control and bidi formatting characters cannot become active output.
/// Unicode names remain readable; line breaks in one user value stay one value.
pub fn safe(value: &str) -> String {
    let mut output = String::new();
    for ch in value.chars() {
        if ch.is_control() || matches!(ch, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}') {
            output.push_str(&format!("\\u{{{:x}}}", ch as u32));
        } else {
            output.push(ch);
        }
    }
    output
}
fn width(value: &str) -> usize {
    UnicodeWidthStr::width(value)
}

/// Word wrapping falls back to extended grapheme clusters. An explicitly
/// supplied original recovery token may exceed width, but is never truncated.
pub fn wrap(value: &str, columns: usize, indent: usize, recovery: &[&str]) -> String {
    let value = safe(value);
    let recovery: Vec<_> = recovery.iter().map(|value| safe(value)).collect();
    let columns = columns.max(1);
    let indent = indent.min(columns.saturating_sub(1));
    let capacity = columns - indent;
    let prefix = " ".repeat(indent);
    let mut output = String::new();
    let mut line = String::new();
    let flush = |output: &mut String, line: &mut String| {
        if !line.is_empty() {
            output.push_str(&prefix);
            output.push_str(line);
            output.push('\n');
            line.clear();
        }
    };
    let mut remaining = value.as_str();
    while !remaining.trim_start().is_empty() {
        remaining = remaining.trim_start();
        let protected = recovery
            .iter()
            .filter(|token| {
                !token.is_empty()
                    && remaining.starts_with(token.as_str())
                    && remaining[token.len()..]
                        .chars()
                        .next()
                        .is_none_or(char::is_whitespace)
            })
            .max_by_key(|token| token.len());
        let length = protected.map_or_else(
            || {
                remaining
                    .find(char::is_whitespace)
                    .unwrap_or(remaining.len())
            },
            |token| token.len(),
        );
        let word = &remaining[..length];
        remaining = &remaining[length..];
        if width(&line) + usize::from(!line.is_empty()) + width(word) <= capacity {
            if !line.is_empty() {
                line.push(' ');
            }
            line.push_str(word);
            continue;
        }
        flush(&mut output, &mut line);
        if width(word) <= capacity || protected.is_some() {
            line.push_str(word);
            continue;
        }
        for grapheme in word.graphemes(true) {
            if !line.is_empty() && width(&line) + width(grapheme) > capacity {
                flush(&mut output, &mut line);
            }
            line.push_str(grapheme);
        }
    }
    flush(&mut output, &mut line);
    output
}
fn glyph(status: TextStatus) -> char {
    match status {
        TextStatus::Ok => '✓',
        TextStatus::Accepted => '→',
        TextStatus::Incomplete => '…',
        TextStatus::Blocked => '!',
        TextStatus::Failed => '×',
        TextStatus::Unknown => '?',
    }
}
fn color(status: TextStatus) -> &'static str {
    match status {
        TextStatus::Ok => "32",
        TextStatus::Accepted => "36",
        TextStatus::Failed => "31",
        _ => "33",
    }
}
fn colored(
    options: &InvocationOptions,
    context: &TextPresentationContext,
    stream: TextStream,
) -> bool {
    if options.output != migra_contracts::OutputMode::Text {
        return false;
    }
    match options.color {
        ColorMode::Never => false,
        ColorMode::Always => true,
        ColorMode::Auto => {
            !context.no_color
                && match stream {
                    TextStream::Stdout => context.stdout_is_terminal,
                    TextStream::Stderr => context.stderr_is_terminal,
                }
        }
    }
}
fn portable(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_./:-".contains(&byte))
}
pub fn summary(
    summary: &Summary<'_>,
    options: &InvocationOptions,
    context: &TextPresentationContext,
) -> Transcript {
    let columns = columns(context, TextStream::Stdout);
    let mut output = Transcript::default();
    let headline = wrap(
        &format!("{} {}", glyph(summary.status), safe(summary.headline)),
        columns,
        0,
        &[],
    );
    if colored(options, context, TextStream::Stdout) {
        // SGR affects emphasis only; removing it preserves every visible byte.
        for line in headline.lines() {
            output
                .stdout
                .push_str(&format!("\x1b[1;{}m{line}\x1b[0m\n", color(summary.status)));
        }
    } else {
        output.stdout.push_str(&headline);
    }
    if let Some(caption) = summary.context {
        output
            .stdout
            .push_str(&wrap(&safe(caption), columns, 2, &[]));
    }
    for fact in summary.consequences {
        output.stdout.push_str(&wrap(&safe(fact), columns, 2, &[]));
    }
    if let Some(action) = summary.action {
        output.stdout.push('\n');
        output
            .stdout
            .push_str(&wrap(&safe(&action.message), columns, 2, &[]));
        if !action.argv.is_empty() {
            if action.argv[0] == "migra" && action.argv.iter().all(|word| portable(word)) {
                let tokens: Vec<_> = action
                    .original_reference
                    .iter()
                    .map(String::as_str)
                    .collect();
                output
                    .stdout
                    .push_str(&wrap(&action.argv.join(" "), columns, 4, &tokens));
            } else {
                output.stdout.push_str(&wrap(
                    "Use structured input for this action.",
                    columns,
                    4,
                    &[],
                ));
                if let Some(reference) = &action.original_reference {
                    // A single exact JSON string is a copyable original
                    // reference, not an invented shell quoting convention.
                    let json = serde_json::to_string(reference).expect("string encoding");
                    let reference = json.chars().fold(String::new(), |mut text, ch| {
                        if matches!(ch, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}') {
                            text.push_str(&format!("\\u{:04x}", ch as u32));
                        } else {
                            text.push(ch);
                        }
                        text
                    });
                    output
                        .stdout
                        .push_str(&wrap(&reference, columns, 4, &[&reference]));
                }
            }
        }
    }
    if let Some(diagnostic) = summary.diagnostics.first() {
        output.stderr.push_str(&wrap(
            &safe(diagnostic),
            self::columns(context, TextStream::Stderr),
            0,
            &[],
        ));
        if summary.diagnostics.len() > 1 {
            output.stderr.push_str(&wrap(
                &format!(
                    "{} more diagnostics are available in structured output.",
                    summary.diagnostics.len() - 1
                ),
                self::columns(context, TextStream::Stderr),
                0,
                &[],
            ));
        }
    }
    output
}
/// Help retains paragraph boundaries and metadata indentation, while using the
/// same terminal-safe Unicode reflow as ordinary summaries.
pub fn help(value: &str, context: &TextPresentationContext) -> String {
    let mut output = String::new();
    for line in value.lines() {
        if line.is_empty() {
            output.push('\n');
            continue;
        }
        let indent = line.len() - line.trim_start_matches(' ').len();
        output.push_str(&wrap(
            &safe(line.trim_start_matches(' ')),
            columns(context, TextStream::Stdout),
            indent,
            &[],
        ));
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    use migra_contracts::OutputMode;
    fn context(columns: u16) -> TextPresentationContext {
        TextPresentationContext {
            stdout_is_terminal: true,
            stderr_is_terminal: false,
            stdout_columns: Some(columns),
            stderr_columns: None,
            no_color: true,
        }
    }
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
    #[test]
    fn accepted_screen_keeps_original_run_action_and_never_claims_completion() {
        let action = Action {
            message: "Follow the original run:".into(),
            argv: ["migra", "run", "events", "run_02", "--follow"]
                .map(String::from)
                .to_vec(),
            original_reference: Some("run_02".into()),
        };
        let facts = vec!["Execution hasn't started; checks haven't run.".into()];
        let result = summary(
            &Summary {
                status: TextStatus::Accepted,
                headline: "Migration queued.",
                context: None,
                consequences: &facts,
                diagnostics: &[],
                action: Some(&action),
            },
            &options(),
            &context(73),
        );
        assert_eq!(
            result.stdout,
            "→ Migration queued.\n  Execution hasn't started; checks haven't run.\n\n  Follow the original run:\n    migra run events run_02 --follow\n"
        );
        assert!(result.stderr.is_empty());
    }
    #[test]
    fn unicode_and_tiny_widths_keep_graphemes_and_exact_original_tokens() {
        let family = "👩‍👩‍👧‍👦";
        let result = wrap(&format!("가나다 {family}"), 1, 4, &[]);
        assert!(result.contains(family));
        assert!(result.lines().all(|line| line.graphemes(true).count() == 1));
        let token = "original_run_123456789";
        assert_eq!(wrap(token, 4, 2, &[token]), format!("  {token}\n"));
        assert_eq!(columns(&context(1), TextStream::Stdout), 1);
    }
    #[test]
    fn terminal_controls_are_inert_and_unicode_names_are_retained() {
        assert_eq!(
            safe("preview/서울\x1b[2J\n\u{202e}"),
            "preview/서울\\u{1b}[2J\\u{a}\\u{202e}"
        );
        let text = help("Commands\n  환경 설명\n", &context(20));
        assert!(text.contains("환경"));
        assert!(!text.contains('\x1b'));
    }
    #[test]
    fn nonportable_action_preserves_one_exact_reference_without_shell_quoting() {
        let original = "원래 run\u{202e}";
        let action = Action {
            message: "Inspect the original run:".into(),
            argv: ["migra", "run", "show", original]
                .map(String::from)
                .to_vec(),
            original_reference: Some(original.into()),
        };
        let output = summary(
            &Summary {
                status: TextStatus::Unknown,
                headline: "Outcome is unconfirmed.",
                context: None,
                consequences: &[],
                diagnostics: &[],
                action: Some(&action),
            },
            &options(),
            &context(16),
        );
        assert!(!output.stdout.contains("migra run show"));
        assert!(!output.stdout.contains('\u{202e}'));
        let literal = output
            .stdout
            .lines()
            .map(str::trim_start)
            .find(|line| line.starts_with('"'))
            .unwrap();
        assert_eq!(serde_json::from_str::<String>(literal).unwrap(), original);
    }
    #[test]
    fn quiet_preserves_result_and_diagnostics_color_changes_only_emphasis() {
        let facts = vec!["Changes may already be in place.".into()];
        let diagnostics = vec!["Outcome could not be established.".into()];
        let data = Summary {
            status: TextStatus::Unknown,
            headline: "Couldn't confirm the migration outcome.",
            context: None,
            consequences: &facts,
            diagnostics: &diagnostics,
            action: None,
        };
        let plain = summary(&data, &options(), &context(73));
        let mut quiet = options();
        quiet.quiet = true;
        assert_eq!(summary(&data, &quiet, &context(73)), plain);
        quiet.color = ColorMode::Always;
        let colorful = summary(&data, &quiet, &context(73));
        assert!(colorful.stdout.starts_with("\x1b[1;33m?"));
        assert_eq!(colorful.stderr, plain.stderr);
    }
}
