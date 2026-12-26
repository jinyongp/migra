//! Task order and labels for the registry's human help projection.
use crate::{clap_backend, text};
use migra_contracts::{OutputMode, commands::*};
use std::collections::BTreeMap;
use text::{Help, HelpSection, Row};

type CommandSection = (&'static str, &'static [(&'static str, &'static str)]);
const ROOT: &[CommandSection] = &[
    (
        "Start here",
        &[
            ("init", "Set up a migration project."),
            ("doctor", "Check your setup."),
            ("status", "See migration history and target status."),
        ],
    ),
    (
        "Migration workflow",
        &[
            ("change", "Draft, edit, and build changes."),
            ("plan", "Create and review migration plans."),
            ("apply", "Apply a fixed migration plan."),
            ("verify", "Check expected conditions on a target."),
            ("run", "Track runs and recover interrupted executions."),
        ],
    ),
    (
        "Environments and targets",
        &[
            ("env", "Manage environments and resource bindings."),
            ("target", "Register and manage database targets."),
            ("adapter", "Check and install database adapters."),
            ("context", "Select a context for the current worktree."),
            ("worktree", "Link checkouts to this project."),
        ],
    ),
    (
        "Inspection and testing",
        &[
            ("inspect", "Inspect a live target."),
            ("diff", "Compare two database states."),
            ("test", "Run scenarios in isolated fixtures."),
            ("report", "Export reports from recorded evidence."),
        ],
    ),
    (
        "Sources and artifacts",
        &[
            ("document", "Check, format, and upgrade TOML documents."),
            ("source", "Compose and inspect migration sources."),
            ("lock", "Check and update dependency and CLI pins."),
            ("artifact", "Inspect, exchange, and publish artifacts."),
            ("squash", "Consolidate migration history."),
        ],
    ),
    (
        "Policy and operations",
        &[
            ("policy", "Inspect policy and check plan authorization."),
            ("waiver", "Request and manage policy waivers."),
            ("worker", "Inspect or start an execution worker."),
            ("request", "Look up a request receipt."),
        ],
    ),
    (
        "CLI reference",
        &[
            (
                "capabilities",
                "See supported operations and target capabilities.",
            ),
            ("schema", "Find command, document, and operation schemas."),
            ("completion", "Generate shell completions."),
            ("version", "Show the installed CLI version."),
            ("update", "Update Migra to the stable release."),
        ],
    ),
];

fn group_sections(group: &str) -> &'static [CommandSection] {
    match group {
        "env" => &[
            (
                "Environments",
                &[
                    ("list", "List environments."),
                    ("show", "Inspect an environment."),
                    ("create", "Add an environment."),
                    ("update", "Rename an environment."),
                    ("remove", "Remove an environment from the project."),
                ],
            ),
            (
                "Resource bindings",
                &[
                    ("bind", "Bind a resource to its target or dependencies."),
                    ("unbind", "Remove a resource binding."),
                ],
            ),
        ],
        "target" => &[(
            "Commands",
            &[
                ("list", "List registered targets."),
                ("show", "Inspect a target registration."),
                ("register", "Register a database target."),
                ("update", "Update a target registration."),
                (
                    "remove",
                    "Remove a registration without dropping its database.",
                ),
                ("authorize", "Save what this machine may do with a target."),
            ],
        )],
        "adapter" => &[(
            "Commands",
            &[
                ("list", "List known adapters."),
                ("show", "Inspect an adapter and its package."),
                ("check", "Check an adapter package and its trust."),
                ("install", "Install a bundled or locked adapter."),
            ],
        )],
        "context" => &[(
            "Commands",
            &[
                ("show", "Show the current worktree selection."),
                ("set", "Save a selection for this worktree."),
                ("clear", "Clear the saved selection."),
            ],
        )],
        "worktree" => &[(
            "Commands",
            &[
                ("list", "List worktrees associated with the project."),
                ("link", "Associate a worktree with the project."),
                ("unlink", "Remove a worktree association."),
            ],
        )],
        "change" => &[
            (
                "Draft and build",
                &[
                    ("new", "Create a migration draft."),
                    ("show", "Inspect a draft and its source."),
                    ("edit", "Edit the draft's source."),
                    ("build", "Build a candidate from a fixed source."),
                ],
            ),
            (
                "Revise or remove drafts",
                &[
                    ("rebase", "Rebase a draft onto a chosen artifact."),
                    ("split", "Split a draft into specified parts."),
                    ("remove", "Remove a draft while retaining fixed artifacts."),
                ],
            ),
        ],
        "source" => &[(
            "Commands",
            &[
                ("compose", "Combine source fragments."),
                ("check", "Check a fixed source snapshot."),
                ("show", "Show the source and its fragments."),
            ],
        )],
        "document" => &[(
            "Commands",
            &[
                ("check", "Check a TOML document's syntax and semantics."),
                ("format", "Review or apply TOML formatting."),
                ("upgrade", "Write a separate conversion proposal."),
            ],
        )],
        "lock" => &[(
            "Commands",
            &[
                ("check", "Check pinned dependencies or the CLI pin."),
                ("update", "Update one declared pin."),
            ],
        )],
        "plan" => &[(
            "Commands",
            &[
                ("create", "Create a plan for one or more targets."),
                ("list", "List saved plans."),
                ("show", "Inspect a plan or plan set."),
                ("export", "Export a plan and its required artifacts."),
            ],
        )],
        "test" => &[(
            "Commands",
            &[
                ("list", "List scenarios in a test suite."),
                ("show", "Inspect the steps of a test scenario."),
                ("run", "Run a test suite in an owned fixture."),
            ],
        )],
        "run" => &[
            (
                "Monitor runs",
                &[
                    ("list", "List recorded runs."),
                    ("show", "Inspect a run and its recorded outcome."),
                    ("events", "Read or follow run events."),
                    ("wait", "Wait for a run to finish."),
                ],
            ),
            (
                "Recover or stop a run",
                &[
                    ("reconcile", "Check what happened and record the evidence."),
                    ("resume", "Continue the original run's remaining steps."),
                    ("cancel", "Request cancellation of a run."),
                ],
            ),
        ],
        "worker" => &[(
            "Commands",
            &[
                ("show", "Inspect a worker declaration or live status."),
                ("serve", "Start an authorized runner in the foreground."),
            ],
        )],
        "request" => &[(
            "Commands",
            &[("show", "Read the original request receipt.")],
        )],
        "artifact" => &[
            (
                "Browse artifacts",
                &[
                    ("list", "List retained artifacts."),
                    ("show", "Inspect an artifact and its dependencies."),
                ],
            ),
            (
                "Exchange and publish",
                &[
                    ("export", "Export an artifact and its dependencies."),
                    ("import", "Validate and import an artifact bundle."),
                    ("publish", "Publish or update a named artifact reference."),
                ],
            ),
        ],
        "squash" => &[
            (
                "Prepare and inspect",
                &[
                    ("create", "Create a squash candidate."),
                    ("check", "Check the candidate's lineage and obligations."),
                    ("show", "Inspect a squash and its publication state."),
                    ("explain", "Explain a target's route through the squash."),
                ],
            ),
            (
                "Publish and maintain",
                &[
                    ("publish", "Publish a validated squash."),
                    ("retire", "Retire support for a published squash."),
                    ("restore-source", "Recover the original source artifacts."),
                ],
            ),
        ],
        "policy" => &[(
            "Commands",
            &[
                ("show", "Show the effective policy."),
                ("check", "Check authorization for a fixed plan."),
            ],
        )],
        "waiver" => &[
            (
                "Review waivers",
                &[
                    ("list", "List waiver records."),
                    ("show", "Inspect a waiver and its policy evidence."),
                ],
            ),
            (
                "Manage waivers",
                &[
                    ("request", "Submit a waiver request."),
                    ("issue", "Issue a waiver under trusted authority."),
                    ("revoke", "Revoke an issued waiver."),
                ],
            ),
        ],
        "report" => &[(
            "Commands",
            &[("create", "Write a report from retained evidence.")],
        )],
        _ => &[],
    }
}

fn command_sections(path: &[String], specs: &[CommandSpec]) -> Vec<HelpSection> {
    let mut children = BTreeMap::new();
    for spec in specs {
        let Some(name) = spec.key.path.get(path.len()) else {
            continue;
        };
        if name == "--help" {
            continue;
        }
        let summary = children.entry(name.as_str()).or_insert("List subcommands.");
        if spec.key.path.len() == path.len() + 1 {
            *summary = &spec.summary;
        }
    }
    let layout = match path {
        [] => ROOT,
        [group] => group_sections(group),
        _ => &[],
    };
    let mut sections: Vec<_> = layout
        .iter()
        .map(|&(title, commands)| HelpSection {
            title,
            rows: commands
                .iter()
                .filter_map(|&(name, detail)| {
                    children.remove(name).map(|_| Row {
                        name: name.into(),
                        detail: detail.into(),
                    })
                })
                .collect(),
        })
        .collect();
    if !children.is_empty() {
        sections.push(HelpSection {
            title: "Other commands",
            rows: children
                .into_iter()
                .map(|(name, detail)| Row {
                    name: name.into(),
                    detail: detail.into(),
                })
                .collect(),
        });
    }
    sections
}

fn scalar_label(value: &ScalarType) -> String {
    match value.kind {
        ScalarKind::Enum => value.enum_values.join("|"),
        ScalarKind::String => "value".into(),
        ScalarKind::Bool => "bool".into(),
        ScalarKind::Uint32 => "number".into(),
        ScalarKind::Duration => "duration".into(),
        ScalarKind::Id => "id".into(),
        ScalarKind::Revision => "revision".into(),
        ScalarKind::Path => "path".into(),
    }
}

fn option_sections(spec: &CommandSpec) -> Vec<HelpSection> {
    let mut sections: Vec<_> = [
        "Command options",
        "Project selection",
        "Output and interaction",
        "Automation",
    ]
    .into_iter()
    .map(|title| HelpSection {
        title,
        rows: Vec::new(),
    })
    .collect();
    for parameter in &spec.parameters {
        let ParameterSpelling::Flag { long } = &parameter.spelling else {
            continue;
        };
        let field = parameter.field_path.as_str();
        let name = match &parameter.value {
            _ if field == "/options/output" => {
                let modes: Vec<_> = spec
                    .output_modes
                    .iter()
                    .map(|mode| match mode {
                        OutputMode::Text => "text",
                        OutputMode::Json => "json",
                        OutputMode::Jsonl => "jsonl",
                    })
                    .collect();
                format!("{long} <{}>", modes.join("|"))
            }
            ParameterValue::Scalar { scalar } if scalar.kind == ScalarKind::Bool => long.clone(),
            ParameterValue::Scalar { scalar } | ParameterValue::Repeated { item: scalar } => {
                format!("{long} <{}>", scalar_label(scalar))
            }
            ParameterValue::JsonOnly { .. } => continue,
        };
        let section = match field {
            "/options/project" | "/options/config" => 1,
            "/options/output"
            | "/options/color"
            | "/options/quiet"
            | "/options/interactive"
            | "/options/no_input" => 2,
            "/transport/input" | "/api_version" | "/request_id" | "/options/wait_timeout" => 3,
            _ => 0,
        };
        sections[section].rows.push(Row {
            name,
            detail: if parameter.required {
                "Required.".into()
            } else {
                String::new()
            },
        });
    }
    sections[2].rows.push(Row {
        name: "--help".into(),
        detail: "Show this help.".into(),
    });
    sections
}

pub(crate) fn document(path: &[String], specs: &[CommandSpec]) -> Help {
    let invocation = std::iter::once("migra")
        .chain(path.iter().map(String::as_str))
        .collect::<Vec<_>>()
        .join(" ");
    let mut document = Help {
        title: invocation.clone(),
        summary: match path {
            [] => Some("Plan and run database migrations.".into()),
            [group] => ROOT
                .iter()
                .flat_map(|(_, rows)| *rows)
                .find_map(|&(name, description)| (name == group).then(|| description.into())),
            _ => None,
        },
        usage: format!("{invocation} <command> [options]"),
        sections: Vec::new(),
        next: None,
    };
    if let Some(spec) = specs.iter().find(|spec| spec.key.path == path) {
        document.summary = Some(spec.summary.clone());
        let usage = clap_backend::usage(spec);
        document.usage = usage.strip_prefix("Usage: ").unwrap_or(&usage).into();
        document.sections = option_sections(spec);
    } else {
        document.sections = command_sections(path, specs);
        document.next = Some(format!("{invocation} <command> --help"));
    }
    document
}
