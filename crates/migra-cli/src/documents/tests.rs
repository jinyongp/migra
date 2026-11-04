use super::*;
use crate::{diagnostics::AdmissionBoundary, parse};
use std::ffi::OsString;
use w::{protocol::ProtocolCodec, text::TextPresentationContext};

fn registry() -> BuiltinRegistry<impl Fn(CodecFailure) -> CodecError> {
    BuiltinRegistry::load(|cause| CodecError {
        code: cause.code,
        diagnostics: vec![],
    })
    .unwrap()
}
fn presentation() -> TextPresentationContext {
    TextPresentationContext {
        stdout_is_terminal: false,
        stderr_is_terminal: false,
        stdout_columns: None,
        stderr_columns: None,
        no_color: true,
    }
}
#[test]
fn shipped_documents_use_actual_fixed_schemas_and_report_unchecked_scope() {
    let registry = registry();
    for (kind, bytes) in [
        (
            "migra.project",
            include_bytes!("../../../migra-authoring/fixtures/project.toml").as_slice(),
        ),
        (
            "migra.change",
            include_bytes!("../../../migra-authoring/fixtures/change.toml").as_slice(),
        ),
        (
            "migra.fragment",
            include_bytes!("../../../migra-authoring/fixtures/fragment.toml").as_slice(),
        ),
        (
            "migra.values",
            include_bytes!("../../../migra-authoring/fixtures/values.toml").as_slice(),
        ),
        (
            "migra.targets",
            include_bytes!("../../../migra-authoring/fixtures/rollout.targets.toml").as_slice(),
        ),
        (
            "migra.test_suite",
            include_bytes!("../../../migra-authoring/fixtures/labels.migra-test.toml").as_slice(),
        ),
    ] {
        let result = check(&registry, bytes, Revision("source-observed".into())).unwrap();
        assert_eq!(result.kind, kind);
        assert!(!result.locked);
        assert_eq!(
            result.schema,
            *registry
                .contract(&ContractId {
                    kind: kind.into(),
                    revision: 1
                })
                .unwrap()
        );
        assert_eq!(result.source_revision.0, "source-observed");
        assert_eq!(
            result.gate.checked_layers,
            ["toml.syntax", "document.schema", "document.normalization"]
        );
        assert!(
            result
                .gate
                .unchecked_layers
                .iter()
                .any(|layer| layer.layer == "target.live")
        );
        assert!(
            result
                .gate
                .unchecked_layers
                .iter()
                .any(|layer| layer.layer == "core.static")
        );
        assert!(
            result
                .gate
                .checks
                .iter()
                .all(|check| check.evidence_refs.is_empty())
        );
    }
}
#[test]
fn invalid_documents_are_input_errors_including_fixed_schema_type_mismatches() {
    let registry = registry();
    let engine = w::classifier::AssessmentEngine::builtin().unwrap();
    for bytes in [
        b"kind = [".as_slice(),
        b"kind = 'migra.project'\nversion = 1\n".as_slice(),
        b"kind = 'migra.project'\nproject_id = 7\n".as_slice(),
    ] {
        let failure = check(&registry, bytes, Revision("source-observed".into())).unwrap_err();
        let assessed =
            crate::admission::assess(&engine, &failure.cause, AdmissionBoundary::RequestDocument)
                .unwrap();
        assert_eq!(assessed.assessment.code, 2);
        assert_eq!(assessed.effect_status, EffectStatus::None);
    }
}

struct NoInputs;
impl parse::InvocationInputs for NoInputs {
    fn request(&self, _: &str, _: &CodecLimits) -> Result<Vec<u8>, ParseFailure> {
        panic!("unexpected request read")
    }
    fn targets(&self, _: &str, _: &CodecLimits) -> Result<serde_json::Value, ParseFailure> {
        panic!("unexpected targets read")
    }
}
#[test]
fn checked_document_uses_the_existing_result_schema_and_bounded_human_layout() {
    let registry = registry();
    let codec = ProtocolCodec::new(&registry);
    let bytes = include_bytes!("../../../migra-authoring/fixtures/project.toml");
    for mode in ["json", "text"] {
        let invocation = parse::parse(
            &registry,
            &codec,
            &NoInputs,
            &[
                "document",
                "check",
                "--source-file",
                "migra.toml",
                "--output",
                mode,
            ]
            .map(OsString::from),
            CodecLimits {
                max_bytes: UInt64Decimal("1048576".into()),
                max_depth: 64,
                max_items: UInt64Decimal("65536".into()),
            },
        )
        .unwrap();
        let data = check(&registry, bytes, Revision("source-observed".into())).unwrap();
        let output = prepare(
            &registry,
            &codec,
            &invocation,
            OpaqueId("inv-original".into()),
            data,
            &presentation(),
        )
        .unwrap_or_else(|_| panic!("document result reporting failed"));
        assert_eq!(output.exit.code, 0);
        let mut stdout = vec![];
        let mut stderr = vec![];
        output.deliver(&mut stdout, &mut stderr).unwrap();
        assert!(stderr.is_empty());
        let stdout = String::from_utf8(stdout).unwrap();
        if mode == "json" {
            let result: serde_json::Value = serde_json::from_str(&stdout).unwrap();
            assert_eq!(result["command"], serde_json::json!(["document", "check"]));
            assert_eq!(result["data"]["locked"], false);
            assert_eq!(result["data"]["source_revision"], "source-observed");
            assert_eq!(result["condition_status"], "satisfied");
        } else {
            assert!(stdout.contains("Document checked"));
            assert!(!stdout.contains("source-observed"));
            assert!(stdout.lines().count() <= 10);
            assert!(
                stdout
                    .lines()
                    .all(|line| unicode_width::UnicodeWidthStr::width(line) <= 72)
            );
        }
    }
}

#[test]
fn formatting_preserves_semantic_digest_and_check_distinguishes_changed_from_already_formatted() {
    let registry = registry();
    let codec = ProtocolCodec::new(&registry);
    let bytes = b"# keep this comment\nkind='migra.values'\ndsl_version=1\n[values]\n";
    let returned = format(
        bytes,
        Revision("source-r1".into()),
        &DocumentFormatMode::Return,
    )
    .unwrap();
    assert!(returned.changed);
    assert!(matches!(returned.written_revision, Nullable::Null));
    assert_eq!(
        returned.semantic_digest_before,
        returned.semantic_digest_after
    );
    let Nullable::Value(content) = returned.content else {
        panic!("formatter omitted source")
    };
    assert!(content.contains("# keep this comment"));
    for (input, expected_exit, changed) in
        [(bytes.as_slice(), 5, true), (content.as_bytes(), 0, false)]
    {
        let invocation = parse::parse(
            &registry,
            &codec,
            &NoInputs,
            &[
                "document",
                "format",
                "--source-file",
                "values.toml",
                "--check",
                "--output",
                "json",
            ]
            .map(OsString::from),
            CodecLimits {
                max_bytes: UInt64Decimal("1048576".into()),
                max_depth: 64,
                max_items: UInt64Decimal("65536".into()),
            },
        )
        .unwrap();
        let data = format(
            input,
            Revision("source-r1".into()),
            &DocumentFormatMode::Check,
        )
        .unwrap();
        assert_eq!(data.changed, changed);
        assert!(matches!(data.content, Nullable::Null));
        let result = prepare_format(
            &registry,
            &codec,
            &invocation,
            OpaqueId("inv-original".into()),
            data,
            &DocumentFormatMode::Check,
            &presentation(),
        )
        .unwrap_or_else(|failure| match failure {
            DocumentFailure::Admission(cause) => panic!("format gate admission: {cause:?}"),
            DocumentFailure::Reporting(cause) => panic!("format gate reporting: {:?}", cause.cause),
        });
        assert_eq!(result.exit.code, expected_exit);
        assert_eq!(result.result.effect_status, EffectStatus::None);
        let mut stdout = vec![];
        let mut stderr = vec![];
        result.deliver(&mut stdout, &mut stderr).unwrap();
        let result: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(result["data"]["changed"], changed);
        assert!(result["data"]["content"].is_null());
        assert!(result["data"]["written_revision"].is_null());
    }
}

#[test]
fn format_return_is_verbatim_source_on_text_stdout_and_never_implies_a_write() {
    let registry = registry();
    let codec = ProtocolCodec::new(&registry);
    let bytes = b"kind='migra.values'\ndsl_version=1\n[values]\n";
    let invocation = parse::parse(
        &registry,
        &codec,
        &NoInputs,
        &[
            "document",
            "format",
            "--source-file",
            "values.toml",
            "--output",
            "text",
        ]
        .map(OsString::from),
        CodecLimits {
            max_bytes: UInt64Decimal("1048576".into()),
            max_depth: 64,
            max_items: UInt64Decimal("65536".into()),
        },
    )
    .unwrap();
    let data = format(
        bytes,
        Revision("source-r1".into()),
        &DocumentFormatMode::Return,
    )
    .unwrap();
    let Nullable::Value(expected) = data.content.clone() else {
        panic!("missing formatted source")
    };
    let result = prepare_format(
        &registry,
        &codec,
        &invocation,
        OpaqueId("inv-original".into()),
        data,
        &DocumentFormatMode::Return,
        &presentation(),
    )
    .unwrap_or_else(|_| panic!("format reporting failed"));
    assert_eq!(result.exit.code, 0);
    let mut stdout = vec![];
    let mut stderr = vec![];
    result.deliver(&mut stdout, &mut stderr).unwrap();
    assert_eq!(String::from_utf8(stdout).unwrap(), expected);
    assert!(stderr.is_empty());
    assert!(
        format(
            bytes,
            Revision("source-r1".into()),
            &DocumentFormatMode::Write {
                if_revision: Revision("source-r1".into())
            }
        )
        .is_err()
    );
}
