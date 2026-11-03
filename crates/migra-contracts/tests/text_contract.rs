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

fn command_ids() -> BTreeSet<String> {
    toml_value(COMMANDS).unwrap()["commands"]
        .as_array()
        .unwrap()
        .iter()
        .map(|command| command["id"].as_str().unwrap().to_owned())
        .collect()
}

// Verification-only consumer rules. No layout, wrapping, presentation selection,
// coloring, terminal probing, or bytes-to-sink implementation exists here.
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
        || policy.preferred_columns != 80
        || policy.stack_below_columns != 60
        || policy.label_columns != 12
        || policy.indent_columns != 2
        || policy.summary_line_budget != 24
        || policy.preview_rows != 8
        || policy.diagnostic_limit != 3
        || policy.next_action_limit != 1
    {
        return Err("compact presentation profile changed without new expectations".into());
    }
    let mut covered = BTreeSet::new();
    for family in &policy.command_profiles {
        if family.commands.is_empty() {
            return Err("empty command family".into());
        }
        for command in &family.commands {
            if !covered.insert(command.clone()) {
                return Err(format!("duplicate text profile for {command}"));
            }
        }
    }
    if covered != command_ids() {
        return Err("text profiles must cover the actual command registry exactly".into());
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
            .filter(|value| *value > 0)
            .map_or(preferred, |value| {
                usize::from(value.saturating_sub(1)).max(1)
            })
            .min(preferred)
    } else {
        preferred
    }
}

fn status_word(status: TextStatus) -> &'static str {
    match status {
        TextStatus::Ok => "OK",
        TextStatus::Accepted => "ACCEPTED",
        TextStatus::Incomplete => "INCOMPLETE",
        TextStatus::Blocked => "BLOCKED",
        TextStatus::Failed => "FAILED",
        TextStatus::Unknown => "UNKNOWN",
    }
}

fn transcript(blocks: &[TextBlock]) -> String {
    blocks
        .iter()
        .map(|block| block.text.as_str())
        .collect::<Vec<_>>()
        .join("\n")
}

fn public_sample(text: &str) -> bool {
    text.ends_with('\n')
        && !text.contains("\n\n\n")
        && !text.chars().any(|ch| {
            (ch.is_control() && ch != '\n')
                || matches!(ch, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
        && text.lines().all(|line| line.trim_end() == line)
}

fn check_screen(policy: &TextPolicy, sample: &TextScreenSample) -> Result<(), String> {
    if sample.id.is_empty() || sample.justification.is_empty() {
        return Err("sample must explain its consumer requirement".into());
    }
    if sample
        .command
        .as_ref()
        .is_some_and(|command| !command_ids().contains(command))
    {
        return Err("sample refers to an unregistered command".into());
    }
    let stdout = transcript(&sample.stdout);
    let stderr = transcript(&sample.stderr);
    let content = sample.command.as_ref().is_some_and(|command| {
        policy.command_profiles.iter().any(|family| {
            family.profile == TextProfile::Content && family.commands.contains(command)
        })
    });
    let leading = sample
        .stdout
        .first()
        .or_else(|| sample.stderr.first())
        .ok_or("empty sample")?;
    let word = status_word(sample.status);
    let status_only = columns(policy, &sample.context, TextStream::Stdout) < word.len() + 2
        && leading.text.starts_with(&format!("{word}\n"));
    if !content
        && (leading.section != TextSection::Headline
            || !(leading.text.starts_with(&format!("{word}  ")) || status_only))
    {
        return Err("status word and meaningful headline must lead".into());
    }
    if content && (sample.stdout.len() != 1 || leading.section != TextSection::Result) {
        return Err("explicit generated source must preserve its own syntax".into());
    }
    for (stream, blocks) in [
        (TextStream::Stdout, &sample.stdout),
        (TextStream::Stderr, &sample.stderr),
    ] {
        let mut previous = None;
        let mut seen = BTreeSet::new();
        for block in blocks {
            let position = policy
                .section_order
                .iter()
                .position(|section| *section == block.section)
                .unwrap();
            if previous.is_some_and(|previous| position <= previous) || !seen.insert(position) {
                return Err("sections must occur once in the fixed per-stream order".into());
            }
            previous = Some(position);
            if stream == TextStream::Stdout && block.section == TextSection::Diagnostics {
                return Err("full diagnostic blocks belong to stderr".into());
            }
            if !public_sample(&block.text)
                || block.text.starts_with('\n')
                || block.text.ends_with("\n\n")
            {
                return Err("public text must be plain, LF-terminated and safely escaped".into());
            }
            let budget = columns(policy, &sample.context, stream);
            if !content
                && budget >= usize::from(policy.label_columns) + 3
                && budget < usize::from(policy.stack_below_columns)
                && matches!(block.section, TextSection::Scope | TextSection::Result)
            {
                // Curated narrow record specimens use label/value pairs. This
                // checks those examples, not a public parser for human text.
                let lines: Vec<_> = block.text.lines().collect();
                if lines.len() % 2 != 0
                    || lines
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .any(|pair| pair[0].starts_with(' ') || !pair[1].starts_with("  "))
                {
                    return Err("narrow record labels must stack above their values".into());
                }
            }
            let lines: Vec<_> = block.text.lines().collect();
            for (position, line) in lines.iter().enumerate() {
                // These two independently authored tables are the compact list
                // and child-plan examples, not a universal text table format.
                if line.starts_with("NAME ") || line.starts_with("TARGET ") {
                    if line.split_whitespace().count() > 3 {
                        return Err("compact tables permit at most three columns".into());
                    }
                    let records = lines[position + 1..]
                        .iter()
                        .take_while(|line| !line.is_empty())
                        .count();
                    if records > usize::from(policy.preview_rows) {
                        return Err("compact table exceeds its record preview budget".into());
                    }
                }
            }
            for line in block.text.lines() {
                let budget = columns(policy, &sample.context, stream);
                if !(content && stream == TextStream::Stdout) && line.width() > budget {
                    let token_exception = sample.width_exceptions.iter().any(|exception| {
                        exception.stream == stream
                            && line.trim() == exception.token
                            && !exception.token.chars().any(char::is_whitespace)
                            && exception.token.width() > budget
                    });
                    let indivisible_grapheme = line.trim().graphemes(true).count() == 1;
                    let status_exception = block.section == TextSection::Headline && line == word;
                    if !token_exception && !indivisible_grapheme && !status_exception {
                        return Err(format!("line exceeds {budget} display cells: {line:?}"));
                    }
                }
            }
        }
    }
    let diagnostic_count = sample
        .stderr
        .iter()
        .filter(|block| block.section == TextSection::Diagnostics)
        .flat_map(|block| block.text.lines())
        .filter(|line| {
            ["ERROR  ", "WARN  ", "INFO  "]
                .iter()
                .any(|prefix| line.starts_with(prefix))
        })
        .count();
    if diagnostic_count > usize::from(policy.diagnostic_limit) {
        return Err("diagnostic preview exceeds its limit; summarize the remainder".into());
    }
    // The compact budget is deliberately soft below 60 columns. Explicit help,
    // content and event streams have their own task-sized extent.
    let compact = sample.command.as_ref().is_none_or(|command| {
        policy.command_profiles.iter().any(|family| {
            matches!(family.profile, TextProfile::Summary | TextProfile::List)
                && family.commands.contains(command)
        })
    });
    if compact
        && columns(policy, &sample.context, TextStream::Stdout)
            >= usize::from(policy.stack_below_columns)
        && stdout.lines().count() + stderr.lines().count() > usize::from(policy.summary_line_budget)
    {
        return Err("compact specimen exceeds the agreed final-screen budget".into());
    }
    for required in &sample.required_facts {
        let text = match required.stream {
            TextStream::Stdout => &stdout,
            TextStream::Stderr => &stderr,
        };
        if required.text.is_empty() || !text.contains(&required.text) {
            return Err(format!("required public fact lost: {:?}", required.text));
        }
    }
    for exception in &sample.width_exceptions {
        if !sample
            .required_facts
            .iter()
            .any(|fact| fact.stream == exception.stream && fact.text.contains(&exception.token))
        {
            return Err("overflow must preserve an independently required exact token".into());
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
    ]) {
        if stdout.contains(forbidden) || stderr.contains(forbidden) {
            return Err(format!("raw or misleading detail leaked: {forbidden}"));
        }
    }
    if sample.quiet && !sample.progress.is_empty() {
        return Err("quiet suppresses progress, not results or diagnostics".into());
    }
    for progress in &sample.progress {
        if !public_sample(progress) || progress.lines().count() != 1 {
            return Err("progress must be a plain append-only stage notice".into());
        }
        if progress.trim_end().width() > columns(policy, &sample.context, TextStream::Stderr) {
            return Err("stage notice exceeds its own stderr width".into());
        }
    }
    Ok(())
}

#[test]
fn independently_authored_text_screens_obey_the_shared_presentation_policy() {
    let policy = policy();
    check_policy(&policy).unwrap();
    let corpus = corpus();
    assert_eq!(corpus.kind, "migra.text_screens");
    assert_eq!(corpus.api_version, 1);
    assert!(
        !corpus.provider_verified,
        "no text provider has emitted these screens"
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
    ] {
        assert!(
            ids.contains(required),
            "missing meaningful presentation scenario {required}"
        );
    }
}

#[test]
fn schemas_close_the_policy_context_and_screen_corpus_without_claiming_provider_conformance() {
    for (schema, document) in [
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
        assert!(validator.is_valid(&document));
        let mut invalid = document.clone();
        invalid["api_version"] = json!(2);
        assert!(!validator.is_valid(&invalid));
        invalid = document;
        invalid["renderer_implemented"] = json!(true);
        assert!(!validator.is_valid(&invalid));
    }
    let schema = serde_json::to_value(schema_for!(TextPresentationContext)).unwrap();
    let validator = jsonschema::draft202012::options().build(&schema).unwrap();
    let mut context = serde_json::to_value(corpus().samples[0].context).unwrap();
    assert!(validator.is_valid(&context));
    context["stdout_columns"] = json!(-1);
    assert!(!validator.is_valid(&context));
    context["stdout_columns"] = Value::Null;
    assert!(validator.is_valid(&context));
}

#[test]
fn profile_coverage_rejects_missing_duplicate_and_invented_commands() {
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
fn unsafe_or_misleading_screen_mutations_are_rejected() {
    let policy = policy();
    let corpus = corpus();
    let sample = corpus
        .samples
        .iter()
        .find(|sample| sample.id == "effect_unknown")
        .unwrap();
    let mut changed = sample.clone();
    changed.stdout[0].text = "OK  Migration completed\n".into();
    assert!(check_screen(&policy, &changed).is_err());
    changed = sample.clone();
    changed.stdout.reverse();
    assert!(check_screen(&policy, &changed).is_err());
    changed = sample.clone();
    changed.stdout[0].text.push_str("\x1b[2J");
    assert!(check_screen(&policy, &changed).is_err());
    changed = sample.clone();
    changed.stdout[0].text.push_str("\u{202e}completed\n");
    assert!(check_screen(&policy, &changed).is_err());
    changed = sample.clone();
    changed.stdout[0].text.push_str("effect_status: none\n");
    assert!(check_screen(&policy, &changed).is_err());
    changed = sample.clone();
    changed.stdout[0]
        .text
        .push_str(&format!("{}\n", "very wide output ".repeat(10)));
    assert!(check_screen(&policy, &changed).is_err());
    changed = sample.clone();
    changed.stdout.clear();
    assert!(check_screen(&policy, &changed).is_err());
    let quiet = corpus
        .samples
        .iter()
        .find(|sample| sample.id == "quiet")
        .unwrap();
    changed = quiet.clone();
    changed.progress.push("Applying changes\n".into());
    assert!(check_screen(&policy, &changed).is_err());
    changed = sample.clone();
    changed.stderr[0]
        .text
        .push_str("ERROR  Extra A\nERROR  Extra B\nERROR  Extra C\n");
    assert!(check_screen(&policy, &changed).is_err());
}

#[test]
fn narrow_records_and_list_previews_reject_density_regressions() {
    let policy = policy();
    let corpus = corpus();
    let narrow = corpus
        .samples
        .iter()
        .find(|sample| sample.id == "narrow")
        .unwrap();
    let mut changed = narrow.clone();
    changed.stdout[1].text = "Environment  preview-team-a\nTarget       orders / app\n".into();
    assert!(check_screen(&policy, &changed).is_err());
    let list = corpus
        .samples
        .iter()
        .find(|sample| sample.id == "paged_list")
        .unwrap();
    changed = list.clone();
    changed.stdout[2].text = changed.stdout[2].text.replace(
        "NAME                 BINDINGS",
        "NAME  BINDINGS  EXTRA  DETAIL",
    );
    assert!(check_screen(&policy, &changed).is_err());
    changed = list.clone();
    changed.stdout[2].text = changed.stdout[2].text.replace(
        "recovery-rehearsal    2",
        "recovery-rehearsal    2\nextra-record         1",
    );
    assert!(check_screen(&policy, &changed).is_err());
}

#[test]
fn very_small_viewports_preserve_the_status_word_and_original_recovery_token() {
    let policy = policy();
    // Independent, deliberately tiny human screen samples, not an algorithm
    // that wraps production output. Status/token exceptions are bounded and
    // explicit; all other text still obeys the real viewport.
    for (usable, headline) in [
        (1, "UNKNOWN\nR\nu\nn\n"),
        (2, "UNKNOWN\nRu\nn\n"),
        (8, "UNKNOWN\nRun\n"),
    ] {
        let sample = TextScreenSample {
            id: format!("tiny_{usable}"),
            justification:
                "Status meaning and original identity survive a pathological narrow viewport".into(),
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
            stdout: vec![
                TextBlock {
                    section: TextSection::Headline,
                    text: headline.into(),
                },
                TextBlock {
                    section: TextSection::Result,
                    text: "run_1\n".into(),
                },
            ],
            stderr: vec![],
            progress: vec![],
            required_facts: vec![TextRequiredFact {
                stream: TextStream::Stdout,
                text: "run_1".into(),
            }],
            forbidden_text: vec![],
            width_exceptions: if usable < 5 {
                vec![TextWidthException {
                    stream: TextStream::Stdout,
                    token: "run_1".into(),
                }]
            } else {
                vec![]
            },
        };
        check_screen(&policy, &sample).unwrap();
    }
}

#[test]
fn width_is_per_sink_not_bytes_and_never_clamped_to_a_fictitious_minimum() {
    let policy = policy();
    let mut context = TextPresentationContext {
        stdout_is_terminal: true,
        stderr_is_terminal: true,
        stdout_columns: Some(41),
        stderr_columns: Some(121),
        no_color: false,
    };
    assert_eq!(columns(&policy, &context, TextStream::Stdout), 40);
    assert_eq!(columns(&policy, &context, TextStream::Stderr), 80);
    context.stdout_columns = Some(1);
    assert_eq!(columns(&policy, &context, TextStream::Stdout), 1);
    context.stdout_columns = Some(0);
    assert_eq!(columns(&policy, &context, TextStream::Stdout), 80);
    context.stdout_columns = Some(41);
    context.stdout_is_terminal = false;
    assert_eq!(columns(&policy, &context, TextStream::Stdout), 80);
    for (text, expected_cells, expected_graphemes) in [
        ("주문", 4, 2),
        ("e\u{301}", 1, 1),
        ("👩‍💻", 2, 1),
        ("·", 1, 1),
    ] {
        assert_eq!(text.width(), expected_cells);
        assert_eq!(text.graphemes(true).count(), expected_graphemes);
    }
    // These establish the profile's measuring assumptions, not all fonts or
    // terminals. Neither test helper performs a production wrap operation.
}

#[test]
fn exact_recovery_tokens_cannot_be_shortened_or_used_as_a_general_overflow_escape() {
    let policy = policy();
    let sample = corpus()
        .samples
        .into_iter()
        .find(|sample| sample.id == "long_recovery_token")
        .unwrap();
    check_screen(&policy, &sample).unwrap();
    assert!(!sample.width_exceptions.is_empty());
    let mut changed = sample.clone();
    changed.width_exceptions.clear();
    assert!(check_screen(&policy, &changed).is_err());
    changed = sample.clone();
    let token = &sample.width_exceptions[0].token;
    for block in &mut changed.stdout {
        block.text = block.text.replace(token, "request_...");
    }
    assert!(check_screen(&policy, &changed).is_err());
    changed = sample;
    changed.width_exceptions[0].token = "some overlong prose sentence with several words".into();
    assert!(check_screen(&policy, &changed).is_err());
}
