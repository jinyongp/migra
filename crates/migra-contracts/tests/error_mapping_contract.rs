//! Independent declaration/admissibility checks, not a native provider mapper.
//! These tests never select outcome/exit/retry or execute/retry an operation.

#[path = "support/catalog.rs"]
mod catalog_support;

use migra_contracts::error_mapping::*;
use migra_contracts::{DiagnosticCode, EffectStatus, Retry};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
};
use syn::{
    Item, Token,
    parse::{Parse, ParseStream},
    punctuated::Punctuated,
};

const SOURCE: &str = include_str!("../catalog/error-mappings.toml");
type Key = (String, String);
type Enums = BTreeMap<Key, BTreeSet<String>>;
type Structs = BTreeMap<Key, BTreeMap<String, syn::Type>>;

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_owned()
}

fn registry() -> ErrorMappingCatalog {
    serde_json::from_value(catalog_support::toml_value(SOURCE).unwrap()).unwrap()
}

struct Label(syn::Ident, Punctuated<syn::Ident, Token![,]>);
impl Parse for Label {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        let name = input.parse()?;
        let body;
        syn::braced!(body in input);
        Ok(Self(name, Punctuated::parse_terminated(&body)?))
    }
}

struct Record(syn::Ident, Vec<syn::Field>);
impl Parse for Record {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        let _ = input.call(syn::Attribute::parse_outer)?;
        let name = input.parse()?;
        let body;
        syn::braced!(body in input);
        let mut fields: Vec<_> = Punctuated::<syn::Field, Token![,]>::parse_terminated_with(
            &body,
            syn::Field::parse_named,
        )?
        .into_iter()
        .collect();
        if !input.is_empty() {
            let keyword: syn::Ident = input.parse()?;
            if keyword != "optional" {
                return Err(input.error("expected optional record fields"));
            }
            let body;
            syn::braced!(body in input);
            for mut field in Punctuated::<syn::Field, Token![,]>::parse_terminated_with(
                &body,
                syn::Field::parse_named,
            )? {
                let ty = field.ty;
                let mut wrapper: syn::Type = syn::parse_str("Option<()>")?;
                let syn::Type::Path(path) = &mut wrapper else {
                    unreachable!()
                };
                let syn::PathArguments::AngleBracketed(arguments) =
                    &mut path.path.segments.last_mut().unwrap().arguments
                else {
                    unreachable!()
                };
                arguments.args.clear();
                arguments.args.push(syn::GenericArgument::Type(ty));
                field.ty = wrapper;
                fields.push(field);
            }
        }
        Ok(Self(name, fields))
    }
}

fn tracked(name: &str) -> bool {
    name.ends_with("ErrorCode")
        || name.ends_with("FailureCode")
        || name.ends_with("Error")
        || name == "DomainViolationCode"
        || name == "AuthoringBoundaryFailure"
}

fn field_types(fields: impl IntoIterator<Item = syn::Field>) -> BTreeMap<String, syn::Type> {
    fields
        .into_iter()
        .filter_map(|field| field.ident.map(|name| (name.to_string(), field.ty)))
        .collect()
}

fn collect(
    items: Vec<Item>,
    source: &str,
    namespace: &str,
    enums: &mut Enums,
    structs: &mut Structs,
) {
    for item in items {
        match item {
            Item::Enum(value) if tracked(&value.ident.to_string()) => {
                let key = (source.into(), format!("{namespace}{}", value.ident));
                assert!(
                    enums
                        .insert(
                            key,
                            value
                                .variants
                                .into_iter()
                                .map(|variant| variant.ident.to_string())
                                .collect()
                        )
                        .is_none(),
                    "duplicate enum"
                );
            }
            Item::Struct(value) => {
                structs.insert(
                    (source.into(), format!("{namespace}{}", value.ident)),
                    field_types(value.fields),
                );
            }
            Item::Mod(module) => {
                if let Some((_, items)) = module.content {
                    collect(
                        items,
                        source,
                        &format!("{namespace}{}::", module.ident),
                        enums,
                        structs,
                    );
                }
            }
            Item::Macro(value) if !value.mac.path.is_ident("macro_rules") => {
                if let Ok(file) = syn::parse2::<syn::File>(value.mac.tokens.clone()) {
                    collect(file.items, source, namespace, enums, structs);
                } else if value.mac.path.is_ident("label") || value.mac.path.is_ident("states") {
                    let Label(name, variants) =
                        syn::parse2(value.mac.tokens).expect("closed label declaration");
                    if tracked(&name.to_string()) {
                        assert!(
                            enums
                                .insert(
                                    (source.into(), format!("{namespace}{name}")),
                                    variants.into_iter().map(|v| v.to_string()).collect()
                                )
                                .is_none()
                        );
                    }
                } else if value.mac.path.is_ident("record") {
                    let Record(name, fields) =
                        syn::parse2(value.mac.tokens).expect("closed record declaration");
                    structs.insert(
                        (source.into(), format!("{namespace}{name}")),
                        field_types(fields),
                    );
                }
            }
            _ => {}
        }
    }
}

fn source_files(directory: &Path, files: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            source_files(&path, files);
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            files.push(path);
        }
    }
}

fn inventory() -> (Enums, Structs) {
    let mut files = Vec::new();
    for entry in fs::read_dir(root().join("crates")).unwrap() {
        let source = entry.unwrap().path().join("src");
        if source.is_dir() {
            source_files(&source, &mut files);
        }
    }
    files.sort();
    let mut enums = Enums::new();
    let mut structs = Structs::new();
    for path in files {
        let source = path
            .strip_prefix(root())
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();
        let file = syn::parse_file(&fs::read_to_string(&path).unwrap()).unwrap();
        collect(file.items, &source, "", &mut enums, &mut structs);
    }
    (enums, structs)
}

fn variants<'a>(
    catalog: &'a ErrorMappingCatalog,
    id: &str,
    visited: &mut BTreeSet<String>,
) -> Result<&'a BTreeMap<String, NativeVariantMapping>, String> {
    if !visited.insert(id.into()) {
        return Err(format!("cyclic mirror {id}"));
    }
    let family = catalog
        .families
        .iter()
        .find(|family| family.id == id)
        .ok_or_else(|| format!("missing mirror {id}"))?;
    match &family.policy {
        NativeVariantPolicy::Mapped { variants } => Ok(variants),
        NativeVariantPolicy::Mirror { family } => variants(catalog, family, visited),
    }
}

fn family_variants<'a>(
    catalog: &'a ErrorMappingCatalog,
    id: &str,
) -> Result<&'a BTreeMap<String, NativeVariantMapping>, String> {
    variants(catalog, id, &mut BTreeSet::new())
}

fn unique<T: Ord + Clone>(items: &[T]) -> bool {
    items.iter().cloned().collect::<BTreeSet<_>>().len() == items.len()
}

fn validate(catalog: &ErrorMappingCatalog, enums: &Enums, structs: &Structs) -> Result<(), String> {
    let public = catalog_support::load_catalog()?;
    if catalog.kind != "migra.error_mapping_catalog" || catalog.api_version != 1 {
        return Err("unsupported mapping source".into());
    }
    if catalog.assessment_policy != "policy/assessment-rules.toml"
        || catalog.diagnostic_catalog != "catalog/diagnostics.toml"
    {
        return Err("policy owner changed".into());
    }
    if catalog.unrecognized_reason.0 != "migra.protocol.unknown_native_reason"
        || catalog.invalid_claim.0 != "migra.protocol.invalid_diagnostic"
    {
        return Err("unsafe fallback".into());
    }
    let required_invariants: BTreeSet<_> = [
        MappingInvariant::ValidateCatalogParametersContextAndEvidence,
        MappingInvariant::PreserveOriginalIdentityAndRecovery,
        MappingInvariant::PreserveEffectKnowledge,
        MappingInvariant::UnknownMutationRequiresReconciliation,
        MappingInvariant::ObservationFailurePreservesQueriedSubject,
        MappingInvariant::ReportingFailureNeverRedispatchesProducer,
        MappingInvariant::NoRetryOrExitFromNativeCodeAlone,
        MappingInvariant::PartialOutcomeRetainsEveryMember,
        MappingInvariant::NativeTextAndOsCodesAreNotPublicMessages,
        MappingInvariant::ProtocolErrorDoesNotProveNoEffect,
        MappingInvariant::AssessmentPolicyOwnsPrecedence,
        MappingInvariant::MissingEvidenceNeverProvesRejectionOrRollback,
    ]
    .into();
    if !unique(&catalog.invariants)
        || catalog.invariants.iter().copied().collect::<BTreeSet<_>>() != required_invariants
    {
        return Err("missing preservation invariant".into());
    }
    let keys: BTreeSet<_> = catalog
        .families
        .iter()
        .map(|family| (family.source.clone(), family.item.clone()))
        .collect();
    let discovered: BTreeSet<_> = enums.keys().cloned().collect();
    if keys.len() != catalog.families.len() || keys != discovered {
        return Err(format!(
            "error family inventory differs from actual source. missing {:?}, stale {:?}",
            discovered.difference(&keys).collect::<Vec<_>>(),
            keys.difference(&discovered).collect::<Vec<_>>()
        ));
    }
    if !unique(
        &catalog
            .families
            .iter()
            .map(|family| family.id.clone())
            .collect::<Vec<_>>(),
    ) {
        return Err("duplicate family id".into());
    }
    let minimum: BTreeSet<_> = [
        MappingFact::ResponsibilityScope,
        MappingFact::Phase,
        MappingFact::OriginalIdentity,
        MappingFact::DispatchBoundary,
        MappingFact::EffectKnowledge,
        MappingFact::SupplierClaimEvidence,
    ]
    .into();
    for family in &catalog.families {
        let actual = &enums[&(family.source.clone(), family.item.clone())];
        let mappings = family_variants(catalog, &family.id)?;
        if mappings.keys().cloned().collect::<BTreeSet<_>>() != *actual {
            return Err(format!("unmapped/new variant in {}", family.id));
        }
        if !unique(&family.required_facts)
            || !minimum.is_subset(&family.required_facts.iter().copied().collect())
        {
            return Err("family loses required facts".into());
        }
        if let NativeVariantPolicy::Mirror { family: parent } = &family.policy {
            let parent = catalog
                .families
                .iter()
                .find(|family| &family.id == parent)
                .ok_or("missing mirror")?;
            if !parent
                .required_facts
                .iter()
                .all(|fact| family.required_facts.contains(fact))
            {
                return Err("mirror weakens required facts".into());
            }
        }
        for mapping in mappings.values() {
            if mapping.candidates.is_empty()
                || !unique(&mapping.candidates)
                || !unique(&mapping.required_facts)
            {
                return Err("empty/duplicate variant mapping".into());
            }
            for code in &mapping.candidates {
                if !public.diagnostics.contains_key(&code.0) {
                    return Err(format!("unregistered code {}", code.0));
                }
            }
        }
    }
    let mut contextual_keys = BTreeSet::new();
    for context in &catalog.contextual_candidates {
        if !contextual_keys.insert((context.family.clone(), context.subject)) {
            return Err("duplicate subject policy".into());
        }
        let mappings = family_variants(catalog, &context.family)?;
        if context.candidates.is_empty()
            || !unique(&context.candidates)
            || context.candidates.iter().any(|code| {
                !mappings
                    .values()
                    .any(|mapping| mapping.candidates.contains(code))
            })
        {
            return Err("invalid context candidates".into());
        }
    }
    let codec_subjects: BTreeSet<_> = catalog
        .contextual_candidates
        .iter()
        .filter(|context| context.family == "codec")
        .map(|context| context.subject)
        .collect();
    if codec_subjects
        != [
            MappingSubject::UserInput,
            MappingSubject::FixedArtifact,
            MappingSubject::ProviderMessage,
            MappingSubject::ResultEncoding,
        ]
        .into()
    {
        return Err("codec subject source omitted".into());
    }
    let expected_carriers: BTreeSet<_> = [
        ("crates/migra-cli/src/lib.rs".into(), "CliInputError".into()),
        (
            "crates/migra-installer/src/lib.rs".into(),
            "InstallerInputError".into(),
        ),
        (
            "crates/migra-contracts/src/execution.rs".into(),
            "AdapterRpcErrorBody".into(),
        ),
    ]
    .into();
    if catalog
        .carriers
        .iter()
        .map(|carrier| (carrier.source.clone(), carrier.item.clone()))
        .collect::<BTreeSet<_>>()
        != expected_carriers
        || catalog.carriers.len() != expected_carriers.len()
    {
        return Err("carrier coverage changed".into());
    }
    for carrier in &catalog.carriers {
        let fields = structs
            .get(&(carrier.source.clone(), carrier.item.clone()))
            .ok_or("missing carrier declaration")?;
        if !unique(&carrier.required_facts)
            || !minimum.is_subset(&carrier.required_facts.iter().copied().collect())
        {
            return Err("carrier loses original facts".into());
        }
        match carrier.kind {
            ErrorCarrierKind::PreDispatchDiagnosticClaims
                if fields.get("diagnostics")
                    != Some(&syn::parse_str::<syn::Type>("Vec<CommandDiagnostic>").unwrap()) =>
            {
                return Err("diagnostic carrier lost typed claims".into());
            }
            ErrorCarrierKind::ProtocolNumericWithOptionalDiagnostic
                if fields.get("code") != Some(&syn::parse_str::<syn::Type>("i32").unwrap())
                    || fields.get("data")
                        != Some(&syn::parse_str::<syn::Type>("Option<ErrorDto>").unwrap()) =>
            {
                return Err("RPC carrier is not numeric plus optional diagnostics".into());
            }
            _ => {}
        }
    }
    Ok(())
}

#[test]
fn all_actual_error_enums_and_every_variant_have_closed_mapping_policies() {
    let (enums, structs) = inventory();
    validate(&registry(), &enums, &structs).unwrap();
    assert_eq!(
        enums.len(),
        28,
        "current independently reviewed layer families"
    );
    assert_eq!(enums.values().map(BTreeSet::len).sum::<usize>(), 273);
}

fn mapped_core_variants(
    catalog: &mut ErrorMappingCatalog,
) -> &mut BTreeMap<String, NativeVariantMapping> {
    let family = catalog
        .families
        .iter_mut()
        .find(|family| family.id == "core_port")
        .expect("core port error family");
    let NativeVariantPolicy::Mapped { variants } = &mut family.policy else {
        panic!("core port errors own their mapping");
    };
    variants
}

#[test]
fn newly_added_enum_variant_missing_mapping_and_broken_mirror_fail() {
    let (enums, structs) = inventory();
    let original = registry();
    let mut changed = enums.clone();
    changed
        .values_mut()
        .next()
        .unwrap()
        .insert("NewNativeFailure".into());
    assert!(validate(&original, &changed, &structs).is_err());
    let mut changed = enums.clone();
    collect(
        syn::parse_file("pub enum NewErrorCode { Unexpected }")
            .unwrap()
            .items,
        "crates/new/src/lib.rs",
        "",
        &mut changed,
        &mut Structs::new(),
    );
    assert!(validate(&original, &changed, &structs).is_err());
    let mut changed = original.clone();
    changed.families.pop();
    assert!(validate(&changed, &enums, &structs).is_err());
    let mut changed = original.clone();
    assert!(
        mapped_core_variants(&mut changed)
            .remove("InvalidInput")
            .is_some()
    );
    assert!(validate(&changed, &enums, &structs).is_err());
    let mut changed = original.clone();
    changed.families[0].policy = NativeVariantPolicy::Mirror {
        family: "wire_port".into(),
    };
    assert!(validate(&changed, &enums, &structs).is_err());
    let mut changed = enums;
    changed
        .get_mut(&(
            "crates/migra-contracts/src/domain.rs".into(),
            "DomainViolationCode".into(),
        ))
        .unwrap()
        .remove("UnresolvedEffect");
    assert!(validate(&original, &changed, &structs).is_err());
}

#[test]
fn registry_mutants_cannot_drop_facts_invariants_or_register_unknown_diagnostics() {
    let (enums, structs) = inventory();
    let original = registry();
    let mut mutants = Vec::new();
    let mut changed = original.clone();
    changed.invariants.pop();
    mutants.push(changed);
    let mut changed = original.clone();
    changed.invariants.push(changed.invariants[0]);
    mutants.push(changed);
    let mut changed = original.clone();
    changed.families[0].required_facts.clear();
    mutants.push(changed);
    let mut changed = original.clone();
    changed.carriers.pop();
    mutants.push(changed);
    let mut changed = original.clone();
    changed.contextual_candidates.pop();
    mutants.push(changed);
    let mut changed = original.clone();
    changed.unrecognized_reason.0 = "migra.input.invalid".into();
    mutants.push(changed);
    let mut changed = original;
    mapped_core_variants(&mut changed)
        .get_mut("InvalidInput")
        .unwrap()
        .candidates
        .push(DiagnosticCode("migra.fake.reason".into()));
    mutants.push(changed);
    for (index, mutant) in mutants.iter().enumerate() {
        assert!(
            validate(mutant, &enums, &structs).is_err(),
            "mutant {index}"
        );
    }
}

#[test]
fn carrier_field_type_mutations_cannot_replace_typed_diagnostics_with_text() {
    let (enums, _) = inventory();
    let catalog = registry();
    for (source, item, field, ty) in [
        (
            "crates/migra-cli/src/lib.rs",
            "CliInputError",
            "diagnostics",
            "Vec<String>",
        ),
        (
            "crates/migra-installer/src/lib.rs",
            "InstallerInputError",
            "diagnostics",
            "String",
        ),
        (
            "crates/migra-contracts/src/execution.rs",
            "AdapterRpcErrorBody",
            "code",
            "Vec<i32>",
        ),
        (
            "crates/migra-contracts/src/execution.rs",
            "AdapterRpcErrorBody",
            "data",
            "String",
        ),
    ] {
        let (_, mut changed) = inventory();
        changed
            .get_mut(&(source.into(), item.into()))
            .unwrap()
            .insert(field.into(), syn::parse_str(ty).unwrap());
        assert!(
            validate(&catalog, &enums, &changed).is_err(),
            "{item}.{field}: {ty}"
        );
    }
}

#[test]
fn mapping_source_is_closed_and_has_no_native_code_retry_or_exit_lookup() {
    let original = catalog_support::toml_value(SOURCE).unwrap();
    for key in [
        "exit_code",
        "retry",
        "effect",
        "outcome",
        "message_template",
        "raw_os_code",
    ] {
        let mut changed = original.clone();
        changed
            .as_object_mut()
            .unwrap()
            .insert(key.into(), serde_json::json!("forbidden"));
        assert!(serde_json::from_value::<ErrorMappingCatalog>(changed).is_err());
    }
    for key in ["exit_code", "retry", "effect", "outcome", "first_match"] {
        let mut changed = original.clone();
        changed["families"][0]["policy"]["variants"]["InvalidInput"][key] =
            serde_json::json!("forbidden");
        assert!(serde_json::from_value::<ErrorMappingCatalog>(changed).is_err());
    }
    let policy =
        catalog_support::toml_value(include_str!("../policy/assessment-rules.toml")).unwrap();
    assert_eq!(
        policy["required_unknown_priority"],
        serde_json::json!([
            "required_effect_unknown",
            "required_condition_unknown",
            "required_completion_unknown"
        ])
    );
    assert_eq!(
        policy["evaluation"],
        "validate_facts_then_required_unknown_then_causal_minimum_then_typed_tiebreaker_then_exactly_one_key"
    );
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct PreservedFacts {
    request: String,
    operation: String,
    effect: EffectStatus,
    members: BTreeMap<String, EffectStatus>,
    recovery: String,
    retry: Retry,
    queried_subject_effect: EffectStatus,
    producer_dispatches: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ProposalResult {
    Admissible,
    InvalidClaim,
    UnrecognizedReason,
}

// This oracle only checks a proposed diagnostic and immutable facts. It cannot
// classify failures, choose diagnostics, change effects/retry or call providers.
fn inspect_proposal(
    catalog: &ErrorMappingCatalog,
    family_id: &str,
    variant: &str,
    subject: Option<MappingSubject>,
    claim: &str,
    absent: &[MappingFact],
    facts: (&PreservedFacts, &PreservedFacts),
) -> ProposalResult {
    let Some(family) = catalog
        .families
        .iter()
        .find(|family| family.id == family_id)
    else {
        return ProposalResult::UnrecognizedReason;
    };
    let Some(mapping) = family_variants(catalog, family_id).unwrap().get(variant) else {
        return ProposalResult::UnrecognizedReason;
    };
    if facts.0 != facts.1
        || family
            .required_facts
            .iter()
            .chain(&mapping.required_facts)
            .any(|fact| absent.contains(fact))
        || !mapping.candidates.iter().any(|code| code.0 == claim)
    {
        return ProposalResult::InvalidClaim;
    }
    let scoped: Vec<_> = catalog
        .contextual_candidates
        .iter()
        .filter(|context| context.family == family_id)
        .collect();
    if !scoped.is_empty()
        && !scoped.iter().any(|context| {
            Some(context.subject) == subject
                && context.candidates.iter().any(|code| code.0 == claim)
        })
    {
        return ProposalResult::InvalidClaim;
    }
    ProposalResult::Admissible
}

fn protected(effect: EffectStatus) -> PreservedFacts {
    let members = match effect {
        EffectStatus::None => BTreeMap::new(),
        EffectStatus::NotStarted => [("target-a".into(), EffectStatus::NotStarted)].into(),
        EffectStatus::Complete => [("target-a".into(), EffectStatus::Complete)].into(),
        EffectStatus::Partial => [
            ("target-a".into(), EffectStatus::Complete),
            ("target-b".into(), EffectStatus::NotStarted),
        ]
        .into(),
        EffectStatus::Unknown => [
            ("target-a".into(), EffectStatus::Complete),
            ("target-b".into(), EffectStatus::Unknown),
        ]
        .into(),
    };
    PreservedFacts {
        request: "request-original".into(),
        operation: "operation-original".into(),
        effect,
        members,
        recovery: "original-reconcile-key".into(),
        retry: if matches!(effect, EffectStatus::Unknown | EffectStatus::Partial) {
            Retry::ReconcileFirst
        } else {
            Retry::Never
        },
        queried_subject_effect: EffectStatus::Unknown,
        producer_dispatches: u32::from(!matches!(
            effect,
            EffectStatus::None | EffectStatus::NotStarted
        )),
    }
}

#[test]
fn independently_selected_native_fallbacks_require_context_and_keep_original_facts() {
    let catalog = registry();
    let cases = [
        (
            "postgres_transport_after_submit_does_not_prove_rollback",
            "postgres_driver",
            "TransportOrProtocol",
            None,
            "migra.execution.outcome_unknown",
            EffectStatus::Unknown,
        ),
        (
            "postgres_server_error_without_receipt_keeps_original_uncertainty",
            "postgres_driver",
            "ServerRejected",
            None,
            "migra.execution.outcome_unknown",
            EffectStatus::Unknown,
        ),
        (
            "postgres_poisoned_session_does_not_erase_prior_effects",
            "postgres_driver",
            "SessionUnavailable",
            None,
            "migra.guard.session_lost",
            EffectStatus::Partial,
        ),
        (
            "catalog_busy_after_commit",
            "catalog",
            "Busy",
            None,
            "migra.storage.catalog_busy",
            EffectStatus::Unknown,
        ),
        (
            "platform_io_may_have_mutated",
            "platform",
            "Io",
            None,
            "migra.dependency.unavailable",
            EffectStatus::Unknown,
        ),
        (
            "release_publish_partial",
            "release",
            "PublishFailed",
            None,
            "migra.dependency.unavailable",
            EffectStatus::Partial,
        ),
        (
            "renderer_broken_pipe_after_commit",
            "cli_render",
            "BrokenPipe",
            None,
            "migra.reporting.stdout_unavailable",
            EffectStatus::Complete,
        ),
        (
            "installer_render_partial",
            "installer_render",
            "WriteFailed",
            None,
            "migra.reporting.failed",
            EffectStatus::Partial,
        ),
        (
            "query_failure_keeps_subject_unknown",
            "core_port",
            "Unavailable",
            None,
            "migra.observation.unavailable",
            EffectStatus::None,
        ),
        (
            "codec_result_type_after_commit",
            "codec",
            "InvalidType",
            Some(MappingSubject::ResultEncoding),
            "migra.reporting.serialization_failed",
            EffectStatus::Complete,
        ),
        (
            "codec_result_value_after_unknown",
            "codec",
            "InvalidValue",
            Some(MappingSubject::ResultEncoding),
            "migra.internal.invalid_result",
            EffectStatus::Unknown,
        ),
        (
            "codec_result_limit_after_partial",
            "codec",
            "ResourceLimit",
            Some(MappingSubject::ResultEncoding),
            "migra.reporting.serialization_failed",
            EffectStatus::Partial,
        ),
        (
            "codec_artifact_bad_bytes",
            "codec",
            "InvalidJson",
            Some(MappingSubject::FixedArtifact),
            "migra.storage.integrity_mismatch",
            EffectStatus::None,
        ),
        (
            "codec_provider_unknown_field",
            "codec",
            "UnknownField",
            Some(MappingSubject::ProviderMessage),
            "migra.adapter.protocol_violation",
            EffectStatus::Unknown,
        ),
        (
            "codec_user_unknown_field",
            "codec",
            "UnknownField",
            Some(MappingSubject::UserInput),
            "migra.input.unknown_field",
            EffectStatus::NotStarted,
        ),
    ];
    for (name, family, variant, subject, claim, effect) in cases {
        let original = protected(effect);
        assert_eq!(
            inspect_proposal(
                &catalog,
                family,
                variant,
                subject,
                claim,
                &[],
                (&original, &original)
            ),
            ProposalResult::Admissible,
            "{name}"
        );
        for missing in [
            MappingFact::OriginalIdentity,
            MappingFact::EffectKnowledge,
            MappingFact::SupplierClaimEvidence,
        ] {
            assert_eq!(
                inspect_proposal(
                    &catalog,
                    family,
                    variant,
                    subject,
                    claim,
                    &[missing],
                    (&original, &original)
                ),
                ProposalResult::InvalidClaim,
                "{name}: missing {missing:?}"
            );
        }
        let mut changed = original.clone();
        changed.effect = if effect == EffectStatus::NotStarted {
            EffectStatus::Complete
        } else {
            EffectStatus::NotStarted
        };
        assert_eq!(
            inspect_proposal(
                &catalog,
                family,
                variant,
                subject,
                claim,
                &[],
                (&original, &changed)
            ),
            ProposalResult::InvalidClaim,
            "{name}: do not rewrite effect"
        );
    }
}

#[test]
fn context_fallbacks_cannot_blame_users_or_use_native_errors_as_retry_permission() {
    let catalog = registry();
    let original = protected(EffectStatus::Unknown);
    for (variant, claim) in [
        ("InvalidType", "migra.input.schema_mismatch"),
        ("InvalidValue", "migra.input.invalid_value"),
        ("ResourceLimit", "migra.input.budget_exceeded"),
    ] {
        assert_eq!(
            inspect_proposal(
                &catalog,
                "codec",
                variant,
                Some(MappingSubject::ResultEncoding),
                claim,
                &[],
                (&original, &original)
            ),
            ProposalResult::InvalidClaim
        );
    }
    assert_eq!(
        inspect_proposal(
            &catalog,
            "codec",
            "InvalidType",
            None,
            "migra.reporting.serialization_failed",
            &[],
            (&original, &original)
        ),
        ProposalResult::InvalidClaim
    );
    for mutation in [
        "request",
        "operation",
        "recovery",
        "retry",
        "members",
        "queried_subject_effect",
        "producer_dispatches",
    ] {
        let mut value = serde_json::to_value(&original).unwrap();
        value[mutation] = match mutation {
            "retry" => serde_json::json!("same_request"),
            "members" => serde_json::json!({}),
            "queried_subject_effect" => serde_json::json!("not_started"),
            "producer_dispatches" => serde_json::json!(2),
            _ => serde_json::json!("replacement"),
        };
        let changed = serde_json::from_value(value).unwrap();
        assert_eq!(
            inspect_proposal(
                &catalog,
                "core_port",
                "Unavailable",
                None,
                "migra.dependency.unavailable",
                &[],
                (&original, &changed)
            ),
            ProposalResult::InvalidClaim,
            "lost {mutation}"
        );
    }
    for (family, variant) in [
        ("unregistered_driver", "Timeout"),
        ("platform", "NewNativeCode"),
    ] {
        assert_eq!(
            inspect_proposal(
                &catalog,
                family,
                variant,
                None,
                "migra.input.invalid",
                &[],
                (&original, &original)
            ),
            ProposalResult::UnrecognizedReason
        );
    }
}

fn detailed_diagnostic(code: &str) -> migra_contracts::CommandDiagnostic {
    use migra_contracts::catalog::ContextSlot;
    use migra_contracts::{
        CommandDiagnostic, CommandErrorSummary, ConditionKnowledge, ContextObservedValue,
        ContextSlotValue, DiagnosticFactsDto, DiagnosticOrigin, DiagnosticScope, DispatchKnowledge,
        EffectKnowledge, EvidenceSlotValue, FailureCategory, Location, OpaqueId, Phase, Program,
        Severity,
    };
    let catalog = catalog_support::load_catalog().unwrap();
    let spec = &catalog.diagnostics[code];
    assert!(
        spec.parameters.is_empty(),
        "fixture intentionally needs no parameters"
    );
    let mut context_slots: BTreeMap<_, _> = catalog.source.contexts[&spec.rules.context]
        .slots
        .iter()
        .map(|slot| (*slot, ContextSlotValue::NotCreated))
        .collect();
    for (slot, value) in [
        (
            ContextSlot::Invocation,
            ContextObservedValue::Identity {
                namespace: ContextSlot::Invocation,
                value: OpaqueId("mapping-invocation-original".into()),
            },
        ),
        (
            ContextSlot::Command,
            ContextObservedValue::Command {
                program: Program::Migra,
                path: vec!["build".into()],
            },
        ),
        (
            ContextSlot::Phase,
            ContextObservedValue::Phase {
                value: Phase::BeforeDispatch,
            },
        ),
        (
            ContextSlot::ResponsibilityScope,
            ContextObservedValue::Scope {
                value: DiagnosticScope::Invocation,
            },
        ),
    ] {
        context_slots.insert(
            slot,
            ContextSlotValue::Observed {
                value: value.into(),
            },
        );
    }
    CommandDiagnostic {
        code: DiagnosticCode(code.into()),
        severity: Severity::Error,
        message: spec.template.clone(),
        parameters: BTreeMap::new(),
        path: Location::None,
        related: vec![],
        redacted_details: BTreeMap::new(),
        scope: DiagnosticScope::Invocation,
        retry: Retry::AfterInput,
        error: Some(CommandErrorSummary {
            category: FailureCategory::Input,
            phase: Phase::BeforeDispatch,
        }),
        facts: Some(DiagnosticFactsDto {
            origin: DiagnosticOrigin::Builtin {
                component: "migra-authoring".into(),
            },
            responsibility: DiagnosticScope::Invocation,
            authority_scope: None,
            request: None,
            dispatch: DispatchKnowledge::NotApplicable,
            effect: EffectKnowledge::None,
            condition: ConditionKnowledge::NotChecked,
            context_slots,
            evidence_slots: catalog.source.evidence[&spec.rules.evidence]
                .slots
                .iter()
                .map(|slot| (*slot, EvidenceSlotValue::NotObserved))
                .collect(),
            evidence_refs: vec![],
            missing_facts: vec![],
        }),
    }
}

#[test]
fn already_public_detailed_diagnostics_are_validated_and_preserved_without_native_fallback_filtering()
 {
    use migra_contracts::domain::{PortErrorDto, ProviderErrorCode};
    let mappings = registry();
    assert_eq!(
        mappings.supplied_diagnostics,
        SuppliedDiagnosticPolicy::ValidateAndPreserveRegisteredScopedClaims
    );
    let public = catalog_support::load_catalog().unwrap();
    for code in ["migra.input.invalid_toml", "migra.input.unknown_field"] {
        let diagnostic = detailed_diagnostic(code);
        assert!(
            !family_variants(&mappings, "wire_port").unwrap()["InvalidInput"]
                .candidates
                .contains(&diagnostic.code),
            "detailed claims are not native fallback candidates"
        );
        let original = PortErrorDto {
            code: ProviderErrorCode::InvalidInput,
            diagnostics: vec![diagnostic],
            retry: Retry::AfterInput,
            phase: migra_contracts::Phase::BeforeDispatch,
        };
        for diagnostic in &original.diagnostics {
            catalog_support::validate_diagnostic(&public, diagnostic).unwrap();
        }
        let decoded: PortErrorDto =
            serde_json::from_value(serde_json::to_value(&original).unwrap()).unwrap();
        assert_eq!(
            decoded, original,
            "original detailed claims survive the wire"
        );
        let mut invalid = original.diagnostics[0].clone();
        invalid.code.0 = "migra.unregistered.failure".into();
        assert!(catalog_support::validate_diagnostic(&public, &invalid).is_err());
        let mut invalid = original.diagnostics[0].clone();
        invalid.facts = None;
        assert!(catalog_support::validate_diagnostic(&public, &invalid).is_err());
        let mut invalid = original.diagnostics[0].clone();
        invalid.parameters.insert(
            "raw_exception".into(),
            migra_contracts::DiagnosticParameterValue::TextSafe {
                value: "untrusted".into(),
            },
        );
        assert!(catalog_support::validate_diagnostic(&public, &invalid).is_err());
    }
    let original = protected(EffectStatus::Unknown);
    assert_eq!(
        inspect_proposal(
            &mappings,
            "wire_port",
            "InvalidInput",
            None,
            "migra.input.invalid_toml",
            &[],
            (&original, &original)
        ),
        ProposalResult::InvalidClaim,
        "no supplied diagnostics means a new native fallback must obey its narrower bounds"
    );
}

#[test]
fn numeric_rpc_failures_are_protocol_metadata_and_cannot_discard_original_effects() {
    let catalog = registry();
    let carrier = catalog
        .carriers
        .iter()
        .find(|carrier| carrier.item == "AdapterRpcErrorBody")
        .unwrap();
    assert_eq!(
        carrier.kind,
        ErrorCarrierKind::ProtocolNumericWithOptionalDiagnostic
    );
    let original = protected(EffectStatus::Unknown);
    for code in [-32700, -32600, -32601, -32602, -32603, -32000, 409] {
        let error: migra_contracts::execution::AdapterRpcErrorBody = serde_json::from_value(
            serde_json::json!({"code": code, "message": "untrusted protocol message"}),
        )
        .unwrap();
        assert_eq!(error.code, code);
        // No native business family is invented for a numeric RPC code. Its
        // optional data still requires the public diagnostic boundary checks.
        assert_eq!(
            inspect_proposal(
                &catalog,
                "rpc_numeric",
                &code.to_string(),
                None,
                "migra.input.invalid",
                &[],
                (&original, &original)
            ),
            ProposalResult::UnrecognizedReason
        );
        assert_eq!(original.effect, EffectStatus::Unknown);
        assert_eq!(original.retry, Retry::ReconcileFirst);
    }
    assert!(
        catalog
            .invariants
            .contains(&MappingInvariant::NativeTextAndOsCodesAreNotPublicMessages)
    );
    assert!(
        catalog
            .invariants
            .contains(&MappingInvariant::ProtocolErrorDoesNotProveNoEffect)
    );
}

#[cfg(feature = "schema")]
#[test]
fn mapping_schema_and_serde_reject_open_policy_and_explicit_nulls() {
    let schema = serde_json::to_value(schemars::schema_for!(ErrorMappingCatalog)).unwrap();
    let validator = jsonschema::validator_for(&schema).unwrap();
    let original = catalog_support::toml_value(SOURCE).unwrap();
    assert!(validator.is_valid(&original));
    for field in [
        "selection",
        "supplied_diagnostics",
        "families",
        "contextual_candidates",
        "unrecognized_reason",
    ] {
        let mut changed = original.clone();
        changed[field] = serde_json::Value::Null;
        assert!(!validator.is_valid(&changed), "null {field}");
        assert!(serde_json::from_value::<ErrorMappingCatalog>(changed).is_err());
    }
    let mut changed = original;
    changed["families"][0]["policy"]["kind"] = serde_json::json!("wildcard");
    assert!(!validator.is_valid(&changed));
}
