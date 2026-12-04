//! Human layout only. Callers supply task facts from the actual typed result;
//! this module never reassesses effects or fetches additional information.
pub use migra_contracts::text::TextStatus;
use migra_contracts::{
    CommandDiagnostic, CommandOutcome, EffectStatus, OutputMode, Severity,
    cli::{ColorMode, InvocationOptions},
    text::{TextPolicy, TextPresentationContext, TextProfile, TextStream},
};
use std::{
    ffi::{OsStr, OsString},
    sync::OnceLock,
};
use unicode_segmentation::UnicodeSegmentation;
use unicode_width::UnicodeWidthStr;

pub struct Summary<'a> {
    pub profile: TextProfile,
    pub status: TextStatus,
    pub headline: &'a str,
    pub context: Option<&'a str>,
    pub consequences: &'a [Detail],
    pub diagnostics: &'a [String],
    pub action: Option<&'a Action>,
}

pub enum Detail {
    Prose(String),
    Required(String),
    Exact { label: &'static str, value: String },
    Rows { rows: Vec<Row>, has_next: bool },
}

impl Detail {
    pub fn exact(label: &'static str, value: impl Into<String>) -> Self {
        Self::Exact {
            label,
            value: value.into(),
        }
    }
}

impl From<String> for Detail {
    fn from(value: String) -> Self {
        Self::Prose(value)
    }
}

impl From<&str> for Detail {
    fn from(value: &str) -> Self {
        Self::Prose(value.into())
    }
}

pub struct Row {
    pub name: String,
    pub detail: String,
}

pub struct Help {
    pub title: String,
    pub summary: Option<String>,
    pub usage: String,
    pub sections: Vec<HelpSection>,
    pub next: Option<String>,
}

pub struct HelpSection {
    pub title: &'static str,
    pub rows: Vec<Row>,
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

pub fn policy() -> &'static TextPolicy {
    static POLICY: OnceLock<TextPolicy> = OnceLock::new();
    POLICY.get_or_init(TextPolicy::builtin)
}

pub fn suppress_auto_color(no_color: Option<&OsStr>, term: Option<&OsStr>) -> bool {
    no_color.is_some_and(|value| !value.is_empty()) || term == Some(OsStr::new("dumb"))
}

/// Read presentation preference even when the command cannot be admitted.
pub fn color_selection(arguments: &[OsString]) -> ColorMode {
    let mut arguments = arguments.iter();
    let mut selected = None;
    while let Some(argument) = arguments.next() {
        let argument = argument.as_encoded_bytes();
        if argument == b"--" {
            break;
        }
        let value = if argument == b"--color" {
            arguments.next().map(|value| value.as_encoded_bytes())
        } else if let Some(value) = argument.strip_prefix(b"--color=") {
            Some(value)
        } else {
            continue;
        };
        if selected.is_some() {
            return ColorMode::Never;
        }
        selected = Some(match value {
            Some(b"auto") => ColorMode::Auto,
            Some(b"always") => ColorMode::Always,
            Some(b"never") => ColorMode::Never,
            _ => return ColorMode::Never,
        });
    }
    selected.unwrap_or(ColorMode::Auto)
}

pub fn status(outcome: CommandOutcome, effect: EffectStatus) -> TextStatus {
    match (outcome, effect) {
        (_, EffectStatus::Unknown) => TextStatus::Unknown,
        (CommandOutcome::Succeeded, _) => TextStatus::Ok,
        (CommandOutcome::Accepted, _) => TextStatus::Accepted,
        (CommandOutcome::Incomplete, _) | (_, EffectStatus::Partial) => TextStatus::Incomplete,
        (CommandOutcome::Rejected, _) => TextStatus::Blocked,
        (CommandOutcome::Failed, _) => TextStatus::Failed,
    }
}

pub fn diagnostic_messages(diagnostics: &[CommandDiagnostic]) -> Vec<String> {
    let primary = diagnostics
        .iter()
        .position(|diagnostic| diagnostic.severity == Severity::Error)
        .unwrap_or(0);
    diagnostics
        .get(primary)
        .into_iter()
        .chain(
            diagnostics
                .iter()
                .enumerate()
                .filter_map(|(index, diagnostic)| (index != primary).then_some(diagnostic)),
        )
        .map(|diagnostic| diagnostic.message.clone())
        .collect()
}

pub fn columns(context: &TextPresentationContext, stream: TextStream) -> usize {
    let (terminal, columns) = match stream {
        TextStream::Stdout => (context.stdout_is_terminal, context.stdout_columns),
        TextStream::Stderr => (context.stderr_is_terminal, context.stderr_columns),
    };
    let preferred = usize::from(policy().preferred_columns);
    if terminal {
        columns
            .filter(|value| *value > 0)
            .map_or(preferred, |value| value.saturating_sub(1).max(1) as usize)
            .min(preferred)
    } else {
        preferred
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
pub fn display_width(value: &str) -> usize {
    UnicodeWidthStr::width(value)
}
use display_width as width;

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
        TextStatus::Failed | TextStatus::Blocked => "31",
        _ => "33",
    }
}
fn colored(
    options: &InvocationOptions,
    context: &TextPresentationContext,
    stream: TextStream,
) -> bool {
    options.output == OutputMode::Text && prefers_color(options.color, context, stream)
}

fn prefers_color(color: ColorMode, context: &TextPresentationContext, stream: TextStream) -> bool {
    match color {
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

fn json_literal(value: serde_json::Value) -> String {
    let json = value.to_string();
    let mut encoded = String::new();
    for ch in json.chars() {
        if ch.is_control() || matches!(ch, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}') {
            encoded.push_str(&format!("\\u{:04x}", ch as u32));
        } else {
            encoded.push(ch);
        }
    }
    encoded
}

fn exact(output: &mut String, label: &str, value: &str, columns: usize, indent: usize) {
    let value = safe(value);
    let indent = indent.min(columns.saturating_sub(1));
    let prefix = " ".repeat(indent);
    if label.is_empty() {
        output.push_str(&format!("{prefix}{value}\n"));
    } else if indent + width(label) + 2 + width(&value) <= columns {
        output.push_str(&format!("{prefix}{label}  {value}\n"));
    } else {
        output.push_str(&wrap(label, columns, indent, &[]));
        let indent = (indent + 2).min(columns.saturating_sub(1));
        output.push_str(&format!("{:indent$}{value}\n", ""));
    }
}

fn preview(output: &mut String, rows: &[Row], has_next: bool, columns: usize, indent: usize) {
    let count = rows.len().min(usize::from(policy().preview_rows));
    if rows.is_empty() {
        output.push_str(&wrap("No entries in this result.", columns, indent, &[]));
    }
    let names: Vec<_> = rows[..count].iter().map(|row| safe(&row.name)).collect();
    let label_width = names
        .iter()
        .map(|name| width(name))
        .max()
        .unwrap_or(0)
        .min(32);
    for (name, row) in names.iter().zip(&rows[..count]) {
        if columns >= usize::from(policy().stack_below_columns)
            && width(name) <= label_width
            && columns > indent + label_width + 2
        {
            let offset = indent + label_width + 2;
            let detail = wrap(&row.detail, columns, offset, &[]);
            if let Some(first) = detail.lines().next() {
                output.push_str(&format!(
                    "{:indent$}{name}{:padding$}{}\n",
                    "",
                    "",
                    first.trim_start(),
                    padding = label_width - width(name) + 2,
                ));
                for line in detail.lines().skip(1) {
                    output.push_str(line);
                    output.push('\n');
                }
            } else {
                exact(output, "", &row.name, columns, indent);
            }
        } else {
            exact(output, "", &row.name, columns, indent);
            output.push_str(&wrap(&row.detail, columns, indent + 2, &[]));
        }
    }
    if count < rows.len() {
        output.push_str(&wrap(
            &format!("{count} shown. {} more in this result.", rows.len() - count),
            columns,
            indent,
            &[],
        ));
    }
    if has_next {
        output.push_str(&wrap(
            "More entries are available on the next page.",
            columns,
            indent,
            &[],
        ));
    }
}

pub fn summary(
    summary: &Summary<'_>,
    options: &InvocationOptions,
    context: &TextPresentationContext,
) -> Transcript {
    let stream = match summary.status {
        TextStatus::Ok | TextStatus::Accepted => TextStream::Stdout,
        _ => TextStream::Stderr,
    };
    let width = columns(context, stream);
    let indent = usize::from(policy().indent_columns);
    let mut screen = String::new();
    let headline = wrap(
        &format!("{} {}", glyph(summary.status), summary.headline),
        width,
        0,
        &[],
    );
    if colored(options, context, stream) {
        // SGR affects emphasis only; removing it preserves every visible byte.
        for line in headline.lines() {
            screen.push_str(&format!("\x1b[1;{}m{line}\x1b[0m\n", color(summary.status)));
        }
    } else {
        screen.push_str(&headline);
    }
    if let Some(caption) = summary.context {
        screen.push_str(&wrap(caption, width, indent, &[]));
    }
    let reserved = 1
        + usize::from(summary.context.is_some())
        + summary
            .consequences
            .iter()
            .filter(|fact| !matches!(fact, Detail::Prose(_)))
            .count()
        + usize::from(!summary.diagnostics.is_empty())
        + usize::from(summary.diagnostics.len() > 1)
        + summary
            .action
            .map_or(0, |action| 1 + usize::from(!action.argv.is_empty()));
    let mut available = usize::from(policy().summary_line_budget).saturating_sub(reserved);
    if summary.consequences.len().saturating_add(reserved)
        > usize::from(policy().summary_line_budget)
        && summary
            .consequences
            .iter()
            .filter(|fact| matches!(fact, Detail::Prose(_)))
            .count()
            > available
    {
        available = available.saturating_sub(1);
    }
    let mut omitted = 0;
    for fact in summary.consequences {
        match fact {
            Detail::Prose(_) if summary.profile == TextProfile::Summary && available == 0 => {
                omitted += 1
            }
            Detail::Prose(text) => {
                available = available.saturating_sub(1);
                screen.push_str(&wrap(text, width, indent, &[]));
            }
            Detail::Required(text) => screen.push_str(&wrap(text, width, indent, &[])),
            Detail::Exact { label, value } => exact(&mut screen, label, value, width, indent),
            Detail::Rows { rows, has_next } => preview(&mut screen, rows, *has_next, width, indent),
        }
    }
    if omitted > 0 {
        screen.push_str(&wrap(
            &format!("{omitted} additional details omitted."),
            width,
            indent,
            &[],
        ));
    }
    let mut separate_diagnostics = String::new();
    if let Some(diagnostic) = summary.diagnostics.first() {
        let diagnostics = if stream == TextStream::Stderr {
            &mut screen
        } else {
            &mut separate_diagnostics
        };
        let diagnostic_width = columns(context, TextStream::Stderr);
        diagnostics.push_str(&wrap(
            diagnostic,
            diagnostic_width,
            if stream == TextStream::Stderr {
                indent
            } else {
                0
            },
            &[],
        ));
        if summary.diagnostics.len() > 1 {
            diagnostics.push_str(&wrap(
                &format!(
                    "{} additional diagnostics in the result.",
                    summary.diagnostics.len() - 1
                ),
                diagnostic_width,
                indent,
                &[],
            ));
        }
    }
    if let Some(action) = summary.action {
        screen.push_str(&advisory(action, width));
    }
    match stream {
        TextStream::Stdout => Transcript {
            stdout: screen,
            stderr: separate_diagnostics,
        },
        TextStream::Stderr => Transcript {
            stdout: String::new(),
            stderr: screen,
        },
    }
}

pub fn advisory(action: &Action, width: usize) -> String {
    let indent = usize::from(policy().indent_columns);
    let mut screen = String::new();
    screen.push('\n');
    screen.push_str(&wrap(&action.message, width, indent, &[]));
    if !action.argv.is_empty() {
        if matches!(action.argv[0].as_str(), "migra" | "migra-install")
            && action.argv.iter().all(|word| portable(word))
        {
            exact(&mut screen, "", &action.argv.join(" "), width, indent + 2);
        } else {
            screen.push_str(&wrap(
                "Run the first item with the remaining items as separate arguments, in order.",
                width,
                indent + 2,
                &[],
            ));
            let argv = json_literal(serde_json::json!(action.argv));
            exact(&mut screen, "Arguments", &argv, width, indent + 2);
        }
    }
    if let Some(reference) = &action.original_reference
        && (!portable(reference) || !action.argv.contains(reference))
    {
        let reference = json_literal(serde_json::json!(reference));
        exact(&mut screen, "Reference", &reference, width, indent + 2);
    }
    screen
}
/// Help uses one description column, with a stacked layout
/// when the terminal cannot fit the labels and a readable amount of prose.
pub fn help(document: &Help, color: ColorMode, context: &TextPresentationContext) -> String {
    let columns = columns(context, TextStream::Stdout);
    let indent = usize::from(policy().indent_columns);
    let style = prefers_color(color, context, TextStream::Stdout);
    let mut output = String::new();
    let heading = |value| styled_help_lines(wrap(value, columns, 0, &[]), "1", style);
    output.push_str(&heading(&document.title));
    if let Some(summary) = &document.summary {
        output.push_str(&wrap(summary, columns, 0, &[]));
    }
    output.push('\n');
    output.push_str(&heading("Usage"));
    output.push_str(&help_syntax(&document.usage, columns, indent));
    let label_width = document
        .sections
        .iter()
        .flat_map(|section| &section.rows)
        .filter(|row| !row.detail.trim().is_empty())
        .map(|row| width(&safe(&row.name)))
        .max()
        .unwrap_or(0);
    let description_column = indent + label_width + 2;
    let aligned = columns >= usize::from(policy().stack_below_columns)
        && columns.saturating_sub(description_column) >= 26;
    for section in document
        .sections
        .iter()
        .filter(|section| !section.rows.is_empty())
    {
        output.push('\n');
        output.push_str(&heading(section.title));
        for row in &section.rows {
            let name = help_syntax(&row.name, columns, indent);
            if aligned && !row.detail.trim().is_empty() {
                let description = wrap(&row.detail, columns, description_column, &[]);
                output.push_str(&styled_help_lines(name.trim_end().to_owned(), "36", style));
                output.push_str(&description[width(name.trim_end())..]);
            } else {
                output.push_str(&styled_help_lines(name, "36", style));
                output.push_str(&wrap(&row.detail, columns, indent * 2, &[]));
            }
        }
    }
    if let Some(next) = &document.next {
        output.push('\n');
        output.push_str(&heading("More help"));
        output.push_str(&help_syntax(next, columns, indent));
    }
    output
}

fn help_syntax(value: &str, columns: usize, indent: usize) -> String {
    let tokens: Vec<_> = value.split_whitespace().collect();
    wrap(value, columns, indent, &tokens)
}

fn styled_help_lines(value: String, sgr: &str, style: bool) -> String {
    if !style {
        return value;
    }
    let mut styled = String::new();
    for line in value.split_inclusive('\n') {
        let text = line.trim_start_matches(' ').trim_end_matches('\n');
        let indent = line.len() - line.trim_start_matches(' ').len();
        styled.push_str(&line[..indent]);
        styled.push_str(&format!("\x1b[{sgr}m{text}\x1b[0m"));
        if line.ends_with('\n') {
            styled.push('\n');
        }
    }
    styled
}

#[cfg(test)]
mod tests {
    use super::*;
    use migra_contracts::OutputMode;
    fn context(columns: u16) -> TextPresentationContext {
        TextPresentationContext {
            stdout_is_terminal: true,
            stderr_is_terminal: true,
            stdout_columns: Some(columns),
            stderr_columns: Some(columns),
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
    fn help_aligns_wrapped_descriptions_and_stacks_them_in_narrow_outputs() {
        let document = Help {
            title: "migra plan".into(),
            summary: None,
            usage: "migra plan <command> [options]".into(),
            sections: vec![HelpSection {
                title: "Commands",
                rows: vec![
                    Row {
                        name: "show".into(),
                        detail: "Read the fixed plan.".into(),
                    },
                    Row {
                        name: "export".into(),
                        detail: "Export the exact typed plan closure to an absent output path."
                            .into(),
                    },
                ],
            }],
            next: None,
        };
        let wide = help(&document, ColorMode::Never, &context(51));
        assert!(wide.contains("  show    Read the fixed plan.\n  export  Export the exact typed plan closure to\n          an absent output path.\n"), "{wide}");
        let narrow = help(&document, ColorMode::Never, &context(41));
        assert!(narrow.contains("  show\n    Read the fixed plan.\n  export\n    Export the exact typed plan closure\n    to an absent output path.\n"), "{narrow}");
        assert!(narrow.lines().all(|line| width(line) <= 40));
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
                profile: TextProfile::Summary,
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
        let document = Help {
            title: "migra env".into(),
            summary: Some("환경 설명".into()),
            usage: "migra env <command>".into(),
            sections: Vec::new(),
            next: None,
        };
        let text = help(&document, ColorMode::Auto, &context(20));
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
                profile: TextProfile::Summary,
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
        assert!(output.stdout.is_empty());
        assert!(!output.stderr.contains("migra run show"));
        assert!(!output.stderr.contains('\u{202e}'));
        let literal = output
            .stderr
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
            profile: TextProfile::Summary,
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
        assert!(colorful.stdout.is_empty());
        assert!(colorful.stderr.starts_with("\x1b[1;33m?"));
        assert_eq!(
            colorful
                .stderr
                .replace("\x1b[1;33m", "")
                .replace("\x1b[0m", ""),
            plain.stderr
        );
    }

    #[test]
    fn narrow_exact_fields_and_actions_are_copyable() {
        let reference = "draft:record:0123456789abcdef".to_owned();
        let data = Summary {
            profile: TextProfile::Summary,
            status: TextStatus::Ok,
            headline: "Draft saved",
            context: None,
            consequences: &[Detail::exact("Draft", reference.clone())],
            diagnostics: &[],
            action: None,
        };
        let screen = summary(&data, &options(), &context(18));
        assert!(screen.stdout.lines().any(|line| line.trim() == reference));
    }

    #[test]
    fn installer_help_renders_a_complete_advisory_command() {
        let action = Action {
            message: "Check the required installer arguments.".into(),
            argv: vec!["migra-install".into(), "--help".into()],
            original_reference: None,
        };
        let data = Summary {
            profile: TextProfile::Summary,
            status: TextStatus::Blocked,
            headline: "Installer request rejected",
            context: None,
            consequences: &[],
            diagnostics: &[],
            action: Some(&action),
        };
        let screen = summary(&data, &options(), &context(12));
        assert!(screen.stdout.is_empty());
        assert!(
            screen
                .stderr
                .lines()
                .any(|line| line.trim() == "migra-install --help")
        );
    }
}
