#![cfg(feature = "schema")]

#[path = "support/catalog.rs"]
mod catalog_support;

use catalog_support::toml_value;
use migra_contracts::text::*;
use schemars::schema_for;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use unicode_segmentation::UnicodeSegmentation;
use unicode_width::UnicodeWidthStr;

const POLICY: &str = include_str!("../policy/text-rules.toml");
const SCREENS: &str = include_str!("../fixtures/text-screens.toml");
const COMMANDS: &str = include_str!("../catalog/commands.toml");

fn policy() -> TextPolicy {
    serde_json::from_value(toml_value(POLICY).unwrap()).unwrap()
}

fn corpus() -> TextScreenCorpus {
    serde_json::from_value(toml_value(SCREENS).unwrap()).unwrap()
}

fn registry() -> Value {
    toml_value(COMMANDS).unwrap()
}

fn check_policy(policy: &TextPolicy) -> Result<(), String> {
    if policy.kind != "migra.text_policy"
        || policy.api_version != 1
        || policy.section_order
            != [
                TextSection::Headline,
                TextSection::Scope,
                TextSection::Result,
                TextSection::Diagnostics,
                TextSection::Next,
            ]
        || policy.preferred_columns != 72
        || policy.stack_below_columns != 48
        || policy.indent_columns != 2
        || policy.summary_line_budget != 12
        || policy.preview_rows != 5
        || policy.diagnostic_limit != 1
        || policy.next_action_limit != 1
    {
        return Err("the human summary profile requires new independent expectations".into());
    }
    let expected: BTreeSet<_> = registry()["commands"]
        .as_array()
        .unwrap()
        .iter()
        .map(|command| command["id"].as_str().unwrap().to_owned())
        .collect();
    let mut actual = BTreeSet::new();
    for family in &policy.command_profiles {
        if family.commands.is_empty() {
            return Err("empty presentation family".into());
        }
        for command in &family.commands {
            if !actual.insert(command.clone()) {
                return Err("duplicate command profile".into());
            }
        }
    }
    if actual != expected {
        return Err("presentation profiles must cover the registry exactly".into());
    }
    Ok(())
}

fn columns(policy: &TextPolicy, context: &TextPresentationContext, stream: TextStream) -> usize {
    let (terminal, observed) = match stream {
        TextStream::Stdout => (context.stdout_is_terminal, context.stdout_columns),
        TextStream::Stderr => (context.stderr_is_terminal, context.stderr_columns),
    };
    let preferred = usize::from(policy.preferred_columns);
    if terminal {
        observed
            .filter(|columns| *columns > 0)
            .map_or(preferred, |columns| {
                usize::from(columns.saturating_sub(1)).max(1)
            })
            .min(preferred)
    } else {
        preferred
    }
}

fn marker(status: TextStatus) -> char {
    match status {
        TextStatus::Ok => '✓',
        TextStatus::Accepted => '→',
        TextStatus::Incomplete => '…',
        TextStatus::Blocked => '!',
        TextStatus::Failed => '×',
        TextStatus::Unknown => '?',
    }
}

// Verification-only concatenation of independently authored pieces. These
// specimens do not use the product renderer as their source of expectations.
fn transcript(blocks: &[TextBlock]) -> String {
    let mut text = String::new();
    for block in blocks {
        if block.section == TextSection::Next && !text.is_empty() {
            text.push('\n');
        }
        text.push_str(&block.text);
    }
    text
}

fn safe_text(text: &str) -> bool {
    text.ends_with('\n')
        && !text.contains("\n\n\n")
        && !text.chars().any(|ch| {
            (ch.is_control() && ch != '\n')
                || matches!(ch, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
        && text.lines().all(|line| line.trim_end() == line)
}

fn field_dump(line: &str) -> bool {
    [
        "Plan",
        "Changes",
        "Checks",
        "Run",
        "Request",
        "State",
        "Lookup",
        "Expected",
        "Observed",
        "Completion",
        "Coverage",
        "Total",
        "Code",
        "Environment",
        "Target",
    ]
    .iter()
    .any(|label| {
        line.trim_start()
            .strip_prefix(label)
            .is_some_and(|rest| rest.starts_with("  ") || rest.starts_with(':'))
    })
}

fn portable_advice(line: &str) -> bool {
    let tokens: Vec<_> = line.split_ascii_whitespace().collect();
    if tokens.first() != Some(&"migra")
        || !tokens.iter().all(|token| {
            token
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || "_./:-".contains(ch))
        })
    {
        return false;
    }
    registry()["commands"]
        .as_array()
        .unwrap()
        .iter()
        .any(|command| {
            let path = command["path"].as_array().unwrap();
            tokens.len() > path.len()
                && path
                    .iter()
                    .enumerate()
                    .all(|(i, part)| tokens[i + 1] == part.as_str().unwrap())
        })
}

fn check_screen(policy: &TextPolicy, sample: &TextScreenSample) -> Result<(), String> {
    if sample.id.is_empty() || sample.justification.is_empty() {
        return Err("unexplained specimen".into());
    }
    let profile = match &sample.command {
        Some(command) => policy
            .command_profiles
            .iter()
            .find(|family| family.commands.contains(command))
            .map(|family| family.profile)
            .ok_or("unregistered specimen command")?,
        None => TextProfile::Summary,
    };
    let content = profile == TextProfile::Content;
    let framed = matches!(profile, TextProfile::Summary | TextProfile::List);
    let stdout = transcript(&sample.stdout);
    let stderr = transcript(&sample.stderr);
    let leading = sample
        .stdout
        .first()
        .or_else(|| sample.stderr.first())
        .ok_or("empty specimen")?;
    let glyph = marker(sample.status);
    if framed
        && (leading.section != TextSection::Headline
            || !(leading.text.starts_with(&format!("{glyph} "))
                || leading.text.starts_with(&format!("{glyph}\n"))))
    {
        return Err("lead with a human outcome sentence, not a status enum".into());
    }
    if content && (sample.stdout.len() != 1 || leading.section != TextSection::Result) {
        return Err("explicit source must retain its own syntax".into());
    }
    if framed
        && !matches!(sample.status, TextStatus::Ok | TextStatus::Accepted)
        && !sample.stdout.is_empty()
    {
        return Err("a failure is a single screen on stderr".into());
    }
    for (stream, blocks) in [
        (TextStream::Stdout, &sample.stdout),
        (TextStream::Stderr, &sample.stderr),
    ] {
        let mut previous = None;
        for block in blocks {
            let position = policy
                .section_order
                .iter()
                .position(|section| *section == block.section)
                .unwrap();
            if previous.is_some_and(|previous| position <= previous) {
                return Err("inconsistent section order".into());
            }
            previous = Some(position);
            if stream == TextStream::Stdout && block.section == TextSection::Diagnostics {
                return Err("diagnostics belong to stderr".into());
            }
            if !safe_text(&block.text)
                || block.text.starts_with('\n')
                || block.text.ends_with("\n\n")
            {
                return Err("unsafe or padded human text".into());
            }
            if block.section == TextSection::Diagnostics && block.text.contains("\n\n") {
                return Err("show one primary cause, then summarize additional issues".into());
            }
            for line in block.text.lines() {
                if !content && field_dump(line) {
                    return Err("a field/value dump is not a human summary".into());
                }
                let budget = columns(policy, &sample.context, stream);
                if !(content && stream == TextStream::Stdout) && line.width() > budget {
                    let exact = sample.width_exceptions.iter().any(|exception| {
                        exception.stream == stream
                            && line.trim() == exception.token
                            && !exception.token.chars().any(char::is_whitespace)
                            && exception.token.width() > budget
                    });
                    if !exact && line.trim().graphemes(true).count() != 1 {
                        return Err(format!("line exceeds {budget} display cells: {line:?}"));
                    }
                }
                if !content
                    && line.trim_start().starts_with("migra ")
                    && (block.section != TextSection::Next
                        || !line.starts_with("    ")
                        || !portable_advice(line))
                {
                    return Err(
                        "runnable advice must use registered commands and exact portable tokens"
                            .into(),
                    );
                }
            }
            // This describes the independently authored env-list specimens,
            // not a stable parser for all future human list output.
            if sample.command.as_deref() == Some("env_list") && block.section == TextSection::Result
            {
                let rows = block
                    .text
                    .lines()
                    .filter(|line| line.ends_with(" binding") || line.ends_with(" bindings"))
                    .count();
                if rows > usize::from(policy.preview_rows) {
                    return Err("list preview is too long".into());
                }
            }
        }
    }
    if sample
        .stderr
        .iter()
        .filter(|block| block.section == TextSection::Diagnostics)
        .count()
        > usize::from(policy.diagnostic_limit)
    {
        return Err("too many primary causes".into());
    }
    if framed
        && columns(policy, &sample.context, TextStream::Stdout)
            >= usize::from(policy.stack_below_columns)
        && stdout.lines().count() + stderr.lines().count() > usize::from(policy.summary_line_budget)
    {
        return Err("compact summary exceeds its line budget".into());
    }
    for required in &sample.required_facts {
        let text = match required.stream {
            TextStream::Stdout => &stdout,
            TextStream::Stderr => &stderr,
        };
        if required.text.is_empty() || !text.contains(&required.text) {
            return Err(format!("lost required meaning: {:?}", required.text));
        }
    }
    for exception in &sample.width_exceptions {
        if !sample
            .required_facts
            .iter()
            .any(|fact| fact.stream == exception.stream && fact.text.contains(&exception.token))
        {
            return Err("only an independently required recovery token may overflow".into());
        }
    }
    for forbidden in sample.forbidden_text.iter().map(String::as_str).chain([
        "ResultEnvelope {",
        "effect_status",
        "condition_status",
        "api_version",
        "expected_revisions",
        "postgres://",
        "postgresql://",
        "password=",
        "Code: migra.",
    ]) {
        if stdout.contains(forbidden) || stderr.contains(forbidden) {
            return Err(format!("raw or misleading detail leaked: {forbidden}"));
        }
    }
    if sample.quiet && !sample.progress.is_empty() {
        return Err("quiet must suppress stages".into());
    }
    for stage in &sample.progress {
        if !safe_text(stage)
            || stage.lines().count() != 1
            || stage.trim_end().width() > columns(policy, &sample.context, TextStream::Stderr)
        {
            return Err("progress is a short plain stderr stage notice".into());
        }
    }
    Ok(())
}

#[test]
fn independent_human_screens_obey_the_outcome_first_contract() {
    let policy = policy();
    check_policy(&policy).unwrap();
    assert_eq!(policy, TextPolicy::builtin());
    for (_, path) in migra_contracts::cli::COMMAND_PATHS {
        assert!(policy.profile(path).is_some(), "{path:?}");
    }
    let corpus = corpus();
    assert_eq!(corpus.kind, "migra.text_screens");
    assert_eq!(corpus.api_version, 1);
    assert!(
        !corpus.provider_verified,
        "the expected screens are authored independently of the renderer"
    );
    let mut ids = BTreeSet::new();
    for sample in &corpus.samples {
        assert!(ids.insert(sample.id.as_str()));
        check_screen(&policy, sample).unwrap_or_else(|error| panic!("{}: {error}", sample.id));
    }
    for required in [
        "apply_success",
        "apply_accepted",
        "conflict",
        "partial_failure",
        "effect_unknown",
        "wait_incomplete",
        "run_subject_unknown",
        "empty_list",
        "paged_list",
        "plan_set_mixed",
        "progress",
        "quiet",
        "narrow",
        "unicode",
        "hostile_value",
        "invocation_failure",
        "long_recovery_token",
        "completion_source",
        "no_changes",
    ] {
        assert!(ids.contains(required), "missing scenario {required}");
    }
}

#[test]
fn schemas_close_policy_context_and_screens_without_claiming_provider_conformance() {
    for (schema, instance) in [
        (
            serde_json::to_value(schema_for!(TextPolicy)).unwrap(),
            toml_value(POLICY).unwrap(),
        ),
        (
            serde_json::to_value(schema_for!(TextScreenCorpus)).unwrap(),
            toml_value(SCREENS).unwrap(),
        ),
    ] {
        let validator = jsonschema::draft202012::options().build(&schema).unwrap();
        assert!(validator.is_valid(&instance));
        let mut invalid = instance.clone();
        invalid["api_version"] = json!(2);
        assert!(!validator.is_valid(&invalid));
        invalid = instance;
        invalid["renderer_implemented"] = json!(true);
        assert!(!validator.is_valid(&invalid));
    }
    let schema = serde_json::to_value(schema_for!(TextPresentationContext)).unwrap();
    let validator = jsonschema::draft202012::options().build(&schema).unwrap();
    let mut context = serde_json::to_value(corpus().samples[0].context).unwrap();
    context["stdout_columns"] = json!(-1);
    assert!(!validator.is_valid(&context));
    context["stdout_columns"] = Value::Null;
    assert!(validator.is_valid(&context));
}

#[test]
fn presentation_profiles_reject_missing_duplicate_and_invented_commands() {
    let original = policy();
    let mut changed = original.clone();
    changed.command_profiles[0].commands.pop();
    assert!(check_policy(&changed).is_err());
    changed = original.clone();
    changed
        .command_profiles
        .push(changed.command_profiles[0].clone());
    assert!(check_policy(&changed).is_err());
    changed = original.clone();
    changed.command_profiles[0]
        .commands
        .push("batch_apply".into());
    assert!(check_policy(&changed).is_err());
    changed = original.clone();
    changed.section_order.swap(0, 4);
    assert!(check_policy(&changed).is_err());
    changed = original;
    changed.preview_rows = 100;
    assert!(check_policy(&changed).is_err());
}

#[test]
fn successful_routine_output_contains_no_tracking_footer_or_field_inventory() {
    let corpus = corpus();
    for id in ["apply_success", "no_changes", "empty_list"] {
        let sample = corpus
            .samples
            .iter()
            .find(|sample| sample.id == id)
            .unwrap();
        let text = transcript(&sample.stdout);
        assert_eq!(
            text.lines().count(),
            1,
            "routine outcome should finish in one sentence"
        );
        for raw in ["plan_", "run_", "request_", "revision_", "sha256:"] {
            assert!(!text.contains(raw));
        }
    }
}

#[test]
fn mutations_reject_field_dumps_hidden_uncertainty_and_unsafe_or_unhelpful_advice() {
    let policy = policy();
    let corpus = corpus();
    let original = corpus
        .samples
        .iter()
        .find(|sample| sample.id == "effect_unknown")
        .unwrap();
    let mut changed = original.clone();
    changed.stderr[0].text = "✓ Migration completed.\n".into();
    assert!(check_screen(&policy, &changed).is_err());
    for text in [
        "  Changes      unknown\n",
        "  effect_status: none\n",
        "\x1b[2J\n",
        "\u{202e}completed\n",
    ] {
        changed = original.clone();
        changed.stderr[1].text.push_str(text);
        assert!(check_screen(&policy, &changed).is_err());
    }
    changed = original.clone();
    changed.stderr.reverse();
    assert!(check_screen(&policy, &changed).is_err());
    changed = original.clone();
    changed.stderr[0]
        .text
        .push_str(&format!("{}\n", "wide output ".repeat(10)));
    assert!(check_screen(&policy, &changed).is_err());
    changed = original.clone();
    changed.stdout.push(changed.stderr.remove(0));
    assert!(check_screen(&policy, &changed).is_err());
    changed = original.clone();
    changed.stderr[2]
        .text
        .push_str("\nA second unrelated failure.\n");
    assert!(check_screen(&policy, &changed).is_err());
    changed = original.clone();
    changed
        .stderr
        .last_mut()
        .unwrap()
        .text
        .push_str("    migra run show $(whoami)\n");
    assert!(check_screen(&policy, &changed).is_err());
    changed = original.clone();
    changed
        .stderr
        .last_mut()
        .unwrap()
        .text
        .push_str("    migra batch apply\n");
    assert!(check_screen(&policy, &changed).is_err());
    let quiet = corpus
        .samples
        .iter()
        .find(|sample| sample.id == "quiet")
        .unwrap();
    changed = quiet.clone();
    changed.progress.push("Checking the plan\n".into());
    assert!(check_screen(&policy, &changed).is_err());
}

#[test]
fn list_preview_omission_counts_and_child_order_cannot_be_hidden() {
    let policy = policy();
    let corpus = corpus();
    let original = corpus
        .samples
        .iter()
        .find(|sample| sample.id == "paged_list")
        .unwrap();
    let mut changed = original.clone();
    changed.stdout[2]
        .text
        .push_str("  extra-record  1 binding\n");
    assert!(check_screen(&policy, &changed).is_err());
    changed = original.clone();
    changed.stdout[1].text = "  5 environments.\n".into();
    assert!(check_screen(&policy, &changed).is_err());
    let children = corpus
        .samples
        .iter()
        .find(|sample| sample.id == "plan_set_mixed")
        .unwrap();
    changed = children.clone();
    changed.stderr[2].text = "  All 3 target plans are ready.\n".into();
    assert!(check_screen(&policy, &changed).is_err());
}

#[test]
fn widths_use_each_sink_display_cells_and_graphemes_without_a_false_minimum() {
    let policy = policy();
    let mut context = TextPresentationContext {
        stdout_is_terminal: true,
        stderr_is_terminal: true,
        stdout_columns: Some(41),
        stderr_columns: Some(121),
        no_color: false,
    };
    assert_eq!(columns(&policy, &context, TextStream::Stdout), 40);
    assert_eq!(columns(&policy, &context, TextStream::Stderr), 72);
    context.stdout_columns = Some(1);
    assert_eq!(columns(&policy, &context, TextStream::Stdout), 1);
    context.stdout_columns = Some(0);
    assert_eq!(columns(&policy, &context, TextStream::Stdout), 72);
    context.stdout_columns = Some(41);
    context.stdout_is_terminal = false;
    assert_eq!(columns(&policy, &context, TextStream::Stdout), 72);
    for (text, cells, graphemes) in [
        ("주문", 4, 2),
        ("e\u{301}", 1, 1),
        ("👩‍💻", 2, 1),
        ("✓", 1, 1),
    ] {
        assert_eq!(text.width(), cells);
        assert_eq!(text.graphemes(true).count(), graphemes);
    }
    // Measured assumptions are not a claim about all terminal/font pairs.
}

#[test]
fn tiny_viewports_need_no_atomic_enum_word_and_recovery_tokens_remain_exact() {
    let policy = policy();
    for (usable, headline) in [(1, "?\nR\nu\nn\n"), (2, "?\nRu\nn\n"), (8, "? Run\n")] {
        let sample = TextScreenSample {
            id: format!("tiny_{usable}"),
            justification:
                "Independent tiny samples preserve the outcome cue and original recovery identity"
                    .into(),
            command: Some("run_show".into()),
            status: TextStatus::Unknown,
            context: TextPresentationContext {
                stdout_is_terminal: true,
                stderr_is_terminal: true,
                stdout_columns: Some(usable + 1),
                stderr_columns: Some(usable + 1),
                no_color: true,
            },
            quiet: false,
            stdout: vec![],
            stderr: vec![
                TextBlock {
                    section: TextSection::Headline,
                    text: headline.into(),
                },
                TextBlock {
                    section: TextSection::Next,
                    text: "run_1\n".into(),
                },
            ],
            progress: vec![],
            required_facts: vec![TextRequiredFact {
                stream: TextStream::Stderr,
                text: "run_1".into(),
            }],
            forbidden_text: vec![],
            width_exceptions: if usable < 5 {
                vec![TextWidthException {
                    stream: TextStream::Stderr,
                    token: "run_1".into(),
                }]
            } else {
                vec![]
            },
        };
        check_screen(&policy, &sample).unwrap();
    }
    let sample = corpus()
        .samples
        .into_iter()
        .find(|sample| sample.id == "long_recovery_token")
        .unwrap();
    let mut changed = sample.clone();
    changed.width_exceptions.clear();
    assert!(check_screen(&policy, &changed).is_err());
    changed = sample.clone();
    let token = &sample.width_exceptions[0].token;
    for block in &mut changed.stderr {
        block.text = block.text.replace(token, "request_...");
    }
    assert!(check_screen(&policy, &changed).is_err());
    changed = sample;
    changed.width_exceptions[0].token = "an overlong prose sentence".into();
    assert!(check_screen(&policy, &changed).is_err());
}
