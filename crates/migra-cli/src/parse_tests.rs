use super::*;
use migra_contracts::{
    UInt64Decimal, cli::CommandInput, protocol::ProtocolCodec, registry::BuiltinRegistry,
};
use std::cell::Cell;
fn registry() -> BuiltinRegistry<impl Fn(CodecFailure) -> CodecError> {
    BuiltinRegistry::load(|cause| CodecError {
        code: cause.code,
        diagnostics: vec![],
    })
    .unwrap()
}
struct Inputs {
    reads: Cell<usize>,
    bytes: Vec<u8>,
}
impl InvocationInputs for Inputs {
    fn request(&self, _: &str, _: &CodecLimits) -> Result<Vec<u8>, ParseFailure> {
        self.reads.set(self.reads.get() + 1);
        Ok(self.bytes.clone())
    }
    fn targets(&self, _: &str, _: &CodecLimits) -> Result<Value, ParseFailure> {
        panic!("unexpected targets input")
    }
}
fn limits() -> CodecLimits {
    CodecLimits {
        max_bytes: UInt64Decimal("1048576".into()),
        max_depth: 64,
        max_items: UInt64Decimal("65536".into()),
    }
}
fn args(values: &[&str]) -> Vec<OsString> {
    values.iter().map(OsString::from).collect()
}
#[test]
fn output_preflight_is_bounded_and_does_not_read_positional_values_or_allow_duplicate_winners() {
    for (words, expected) in [
        (vec![], FormatSelection::Default),
        (vec!["unknown", "--output", "json"], FormatSelection::Json),
        (vec!["--output=jsonl"], FormatSelection::Jsonl),
        (vec!["--output=text"], FormatSelection::Text),
        (vec!["--", "--output=json"], FormatSelection::Default),
        (vec!["--config=--output=json"], FormatSelection::Default),
        (
            vec!["--output=json", "--output=json"],
            FormatSelection::Ambiguous,
        ),
        (
            vec!["--output=json", "--output=text"],
            FormatSelection::Ambiguous,
        ),
        (vec!["--output"], FormatSelection::Ambiguous),
        (vec!["--output", "--"], FormatSelection::Ambiguous),
        (vec!["--output=yaml"], FormatSelection::Ambiguous),
    ] {
        assert_eq!(output_selection(&args(&words)), expected);
    }
    assert_eq!(
        output_selection(&vec![OsString::from("x"); 4097]),
        FormatSelection::Ambiguous
    );
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        assert_eq!(
            output_selection(&[OsString::from_vec(b"--output=\xff".to_vec())]),
            FormatSelection::Ambiguous
        );
    }
}
#[test]
fn admission_retains_the_actual_format_selection_command_and_read_boundary_once() {
    use crate::diagnostics::AdmissionBoundary as Boundary;
    let registry = registry();
    let codec = ProtocolCodec::new(&registry);
    let inputs = Inputs {
        reads: Cell::new(0),
        bytes: b"{".to_vec(),
    };
    let unknown = admit(
        &registry,
        &codec,
        &inputs,
        &args(&["unknown", "--output=json"]),
        limits(),
    )
    .err()
    .unwrap();
    assert!(unknown.command.is_none());
    assert_eq!(unknown.format, FormatSelection::Json);
    assert_eq!(unknown.boundary, Boundary::CommandSelection);
    let ambiguous = admit(
        &registry,
        &codec,
        &inputs,
        &args(&["schema", "--input=-", "--output=json", "--output=text"]),
        limits(),
    )
    .err()
    .unwrap();
    assert_eq!(ambiguous.format, FormatSelection::Ambiguous);
    assert_eq!(ambiguous.boundary, Boundary::Arguments);
    assert_eq!(inputs.reads.get(), 0);
    let invalid = admit(
        &registry,
        &codec,
        &inputs,
        &args(&["schema", "--document=project", "--input=-", "--output=json"]),
        limits(),
    )
    .err()
    .unwrap();
    assert_eq!(invalid.command.unwrap().key.path, ["schema"]);
    assert_eq!(invalid.format, FormatSelection::Json);
    assert_eq!(invalid.boundary, Boundary::RequestDocument);
    assert_eq!(
        invalid.error.cause.codec().unwrap().code,
        CodecErrorCode::InvalidJson
    );
    assert_eq!(inputs.reads.get(), 1);
    let oversized = admit(
        &registry,
        &codec,
        &inputs,
        &vec![OsString::from("x"); 4097],
        limits(),
    )
    .err()
    .unwrap();
    assert_eq!(oversized.format, FormatSelection::Ambiguous);
    assert_eq!(
        oversized.error.cause.codec().unwrap().code,
        CodecErrorCode::ResourceLimit
    );
    assert_eq!(inputs.reads.get(), 1);
}
#[test]
fn bare_group_and_leaf_help_are_static_and_do_not_read_inputs() {
    let registry = registry();
    let codec = ProtocolCodec::new(&registry);
    let inputs = Inputs {
        reads: Cell::new(0),
        bytes: vec![],
    };
    for (arguments, path) in [
        (vec![], vec![]),
        (vec!["env"], vec!["env"]),
        (vec!["env", "create", "--help"], vec!["env", "create"]),
        (vec!["--help", "env", "create"], vec!["env", "create"]),
    ] {
        let parsed = parse(&registry, &codec, &inputs, &args(&arguments), limits()).unwrap();
        let CommandInput::Help(value) = parsed.request else {
            panic!("expected help")
        };
        assert_eq!(value.body.path, path);
        assert!(parsed.services.is_empty());
    }
    assert_eq!(inputs.reads.get(), 0);
}
#[test]
fn global_prefix_and_once_only_stdin_bind_disjoint_fields() {
    let registry = registry();
    let codec = ProtocolCodec::new(&registry);
    let inputs = Inputs {
        reads: Cell::new(0),
        bytes: br#"{"body":{"name":"preview/arbitrary"}}"#.to_vec(),
    };
    let parsed = parse(
        &registry,
        &codec,
        &inputs,
        &args(&[
            "--output=json",
            "env",
            "create",
            "--input=-",
            "--request-id=req-1",
        ]),
        limits(),
    )
    .unwrap();
    let CommandInput::EnvCreate(value) = parsed.request else {
        panic!("expected env/create")
    };
    assert_eq!(value.body.name, "preview/arbitrary");
    assert_eq!(inputs.reads.get(), 1);
    assert!(parsed.options.no_input);
}
#[test]
fn typo_paths_never_dispatch_and_secret_unknown_flags_are_not_repeated() {
    let registry = registry();
    for words in [
        &["en", "create"][..],
        &["env", "creat"],
        &["--password=secret", "version"],
    ] {
        let error = match select(&registry, &args(words)) {
            Err(value) => value,
            Ok(_) => panic!("unexpected dispatch"),
        };
        assert!(error.cause.codec().unwrap().field.is_none());
        assert!(error.diagnostics.is_empty());
    }
}
#[test]
fn duplicate_json_keys_unknown_transport_and_unavailable_output_are_rejected() {
    let registry = registry();
    let codec = ProtocolCodec::new(&registry);
    for (bytes, words, code) in [
        (
            br#"{"body":{"name":"a","name":"a"}}"#.to_vec(),
            vec!["env", "create", "--input=-"],
            CodecErrorCode::DuplicateKey,
        ),
        (
            br#"{"body":{},"options":{"quiet":true}}"#.to_vec(),
            vec!["version", "--input=-"],
            CodecErrorCode::UnknownField,
        ),
        (
            vec![],
            vec!["version", "--output=jsonl"],
            CodecErrorCode::InvalidValue,
        ),
    ] {
        let inputs = Inputs {
            reads: Cell::new(0),
            bytes,
        };
        let error = match parse(&registry, &codec, &inputs, &args(&words), limits()) {
            Err(error) => error,
            Ok(_) => panic!("expected rejection"),
        };
        assert_eq!(error.cause.codec().unwrap().code, code);
    }
}
#[test]
fn help_looking_option_value_and_terminated_operand_remain_literal() {
    let registry = registry();
    let codec = ProtocolCodec::new(&registry);
    let inputs = Inputs {
        reads: Cell::new(0),
        bytes: vec![],
    };
    let parsed = parse(
        &registry,
        &codec,
        &inputs,
        &args(&["env", "create", "--", "--help"]),
        limits(),
    )
    .unwrap();
    let CommandInput::EnvCreate(value) = parsed.request else {
        panic!("expected literal")
    };
    assert_eq!(value.body.name, "--help");
    let selected = select(&registry, &args(&["env", "create", "--config", "--help"])).unwrap();
    assert_eq!(selected.spec.key.path, ["env", "create"]);
    let parsed = parse(
        &registry,
        &codec,
        &inputs,
        &args(&["env", "create", "--output=json", "--help"]),
        limits(),
    )
    .unwrap();
    assert_eq!(parsed.options.output, migra_contracts::OutputMode::Json);
}

#[test]
fn preflight_conflicts_reject_before_consuming_unneeded_inputs() {
    let registry = registry();
    let codec = ProtocolCodec::new(&registry);
    let inputs = Inputs {
        reads: Cell::new(0),
        bytes: br#"{"body":{"selection":{"type":"targets","targets":[]}}}"#.to_vec(),
    };
    let result = parse(
        &registry,
        &codec,
        &inputs,
        &args(&["env", "create", "--input=-", "--interactive"]),
        limits(),
    );
    assert!(result.is_err());
    assert_eq!(inputs.reads.get(), 0);
    let error = match parse(
        &registry,
        &codec,
        &inputs,
        &args(&["plan", "create", "--input=-", "--targets-file=missing.toml"]),
        limits(),
    ) {
        Err(error) => error,
        Ok(_) => panic!("expected conflict"),
    };
    assert_eq!(
        error.cause.codec().unwrap().code,
        CodecErrorCode::DuplicateKey
    );
    assert_eq!(inputs.reads.get(), 1);
}

#[test]
fn unsupported_output_rejects_before_request_or_targets_input_is_read() {
    let registry = registry();
    let codec = ProtocolCodec::new(&registry);
    let inputs = Inputs {
        reads: Cell::new(0),
        bytes: b"not a request".to_vec(),
    };
    for words in [
        vec!["schema", "--output=jsonl", "--input=missing.json"],
        vec!["schema", "--output=jsonl", "--input=-"],
    ] {
        let error = match parse(&registry, &codec, &inputs, &args(&words), limits()) {
            Err(error) => error,
            Ok(_) => panic!("unsupported output accepted"),
        };
        assert_eq!(
            error.cause.codec().unwrap().code,
            CodecErrorCode::InvalidValue
        );
    }
    assert_eq!(inputs.reads.get(), 0);
}
