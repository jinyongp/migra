//! Declaration inventory, independent of generated schemas and provider output.
//! These AST checks cannot establish semantic validation or provider conformance.

use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
};
use syn::{
    Attribute, Fields, Item, Token,
    parse::{Parse, ParseStream},
    punctuated::Punctuated,
};

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Inventory {
    revision: u32,
    verification: String,
    provider_status: String,
    scope: Vec<String>,
    surface: Vec<Surface>,
    shape: Vec<Shape>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Surface {
    area: String,
    source: String,
    items: Vec<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Shape {
    source: String,
    item: String,
    #[serde(default)]
    fields: Option<Vec<String>>,
    #[serde(default)]
    variants: Option<Vec<String>>,
    #[serde(default)]
    methods: Option<Vec<String>>,
    #[serde(default)]
    supertraits: Option<Vec<String>>,
    #[serde(default)]
    default_methods: Vec<String>,
}

#[derive(Clone, Debug, Default)]
struct Declaration {
    fields: BTreeSet<String>,
    variants: BTreeSet<String>,
    methods: BTreeSet<String>,
    supertraits: BTreeSet<String>,
    default_methods: BTreeSet<String>,
}

type Declarations = BTreeMap<String, Declaration>;
type Sources = BTreeMap<String, Declarations>;

fn names<'a>(items: impl IntoIterator<Item = &'a String>) -> BTreeSet<String> {
    items.into_iter().cloned().collect()
}

fn field_names(fields: &Fields) -> BTreeSet<String> {
    fields
        .iter()
        .filter_map(|f| {
            f.ident
                .as_ref()
                .map(|i| i.to_string().trim_start_matches("r#").to_owned())
        })
        .collect()
}

/// Accepted declaration macro grammar, not a general macro expander. Unknown
/// item-producing macros fail rather than disappearing from the inventory.
struct Records(Vec<(String, Declaration)>);

impl Parse for Records {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        let mut output = Vec::new();
        while !input.is_empty() {
            let _ = input.call(Attribute::parse_outer)?;
            let name: syn::Ident = input.parse()?;
            let body;
            syn::braced!(body in input);
            let fields = Punctuated::<syn::Field, Token![,]>::parse_terminated_with(
                &body,
                syn::Field::parse_named,
            )?;
            let mut declaration = Declaration::default();
            for field in fields {
                declaration.fields.insert(
                    field
                        .ident
                        .unwrap()
                        .to_string()
                        .trim_start_matches("r#")
                        .to_owned(),
                );
            }
            if !input.is_empty()
                && input
                    .fork()
                    .parse::<syn::Ident>()
                    .is_ok_and(|ident| ident == "optional")
            {
                let _: syn::Ident = input.parse()?;
                let optional;
                syn::braced!(optional in input);
                let fields = Punctuated::<syn::Field, Token![,]>::parse_terminated_with(
                    &optional,
                    syn::Field::parse_named,
                )?;
                for field in fields {
                    declaration.fields.insert(
                        field
                            .ident
                            .unwrap()
                            .to_string()
                            .trim_start_matches("r#")
                            .to_owned(),
                    );
                }
            }
            output.push((name.to_string(), declaration));
        }
        Ok(Self(output))
    }
}

struct Labels(Vec<(String, Declaration)>);

impl Parse for Labels {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        let mut output = Vec::new();
        while !input.is_empty() {
            let name: syn::Ident = input.parse()?;
            let body;
            syn::braced!(body in input);
            let variants = Punctuated::<syn::Ident, Token![,]>::parse_terminated(&body)?;
            output.push((
                name.to_string(),
                Declaration {
                    variants: variants.into_iter().map(|v| v.to_string()).collect(),
                    ..Declaration::default()
                },
            ));
        }
        Ok(Self(output))
    }
}

fn insert(output: &mut Declarations, name: String, value: Declaration) -> Result<(), String> {
    if output.insert(name.clone(), value).is_some() {
        return Err(format!("duplicate declaration {name}"));
    }
    Ok(())
}

fn collect(items: Vec<Item>, output: &mut Declarations) -> Result<(), String> {
    for item in items {
        match item {
            Item::Struct(s) => insert(
                output,
                s.ident.to_string(),
                Declaration {
                    fields: field_names(&s.fields),
                    ..Declaration::default()
                },
            )?,
            Item::Enum(e) => insert(
                output,
                e.ident.to_string(),
                Declaration {
                    variants: e
                        .variants
                        .into_iter()
                        .map(|v| v.ident.to_string())
                        .collect(),
                    ..Declaration::default()
                },
            )?,
            Item::Type(t) => insert(output, t.ident.to_string(), Declaration::default())?,
            Item::Trait(t) => {
                let mut declaration = Declaration {
                    supertraits: t
                        .supertraits
                        .iter()
                        .filter_map(|bound| match bound {
                            syn::TypeParamBound::Trait(bound) => {
                                bound.path.get_ident().map(ToString::to_string)
                            }
                            _ => None,
                        })
                        .collect(),
                    ..Declaration::default()
                };
                for item in t.items {
                    if let syn::TraitItem::Fn(f) = item {
                        declaration.methods.insert(f.sig.ident.to_string());
                        if f.default.is_some() {
                            declaration.default_methods.insert(f.sig.ident.to_string());
                        }
                    }
                }
                insert(output, t.ident.to_string(), declaration)?;
            }
            // Preserve qualified identity tags rather than treating a nested
            // tag as a record with the same spelling in the parent namespace.
            Item::Mod(module) => {
                if let Some((_, items)) = module.content {
                    let mut nested = BTreeMap::new();
                    collect(items, &mut nested)?;
                    for (name, declaration) in nested {
                        insert(output, format!("{}::{name}", module.ident), declaration)?;
                    }
                }
            }
            Item::Use(_) | Item::Const(_) => {}
            Item::Macro(m) if m.mac.path.is_ident("macro_rules") => {}
            Item::Macro(m) => {
                let name = m.mac.path.segments.last().unwrap().ident.to_string();
                let input = m.mac.tokens.to_string();
                match name.as_str() {
                    "record" => {
                        // Both grammars allow leading record attributes. A '#'
                        // prefix therefore cannot distinguish a complete Rust
                        // item from `#[meta] Name { fields } optional { ... }`.
                        if let Ok(file) = syn::parse_str::<syn::File>(&input) {
                            collect(file.items, output)?;
                        } else {
                            for (name, declaration) in syn::parse2::<Records>(m.mac.tokens)
                                .map_err(|e| format!("record: {e}"))?
                                .0
                            {
                                insert(output, name, declaration)?;
                            }
                        }
                    }
                    "records" => {
                        for (name, declaration) in syn::parse2::<Records>(m.mac.tokens)
                            .map_err(|e| format!("{name}: {e}"))?
                            .0
                        {
                            insert(output, name, declaration)?;
                        }
                    }
                    "states" => {
                        if let Ok(file) = syn::parse_str::<syn::File>(&input) {
                            collect(file.items, output)?;
                        } else {
                            for (name, declaration) in syn::parse2::<Labels>(m.mac.tokens)
                                .map_err(|e| format!("states: {e}"))?
                                .0
                            {
                                insert(output, name, declaration)?;
                            }
                        }
                    }
                    "label" | "values" => {
                        for (name, declaration) in syn::parse2::<Labels>(m.mac.tokens)
                            .map_err(|e| format!("{name}: {e}"))?
                            .0
                        {
                            insert(output, name, declaration)?;
                        }
                    }
                    "union" => {
                        collect(
                            syn::parse_str::<syn::File>(&format!("pub enum {input}"))
                                .map_err(|e| format!("union: {e}"))?
                                .items,
                            output,
                        )?;
                    }
                    // The command registry has its own exhaustive typed binding
                    // and metadata checks. RPC wrappers are checked by schemas.
                    "for_each_cli_command" | "rpc_request" => {}
                    other => return Err(format!("unreviewed item-producing macro {other}")),
                }
            }
            Item::Fn(f) => {
                return Err(format!(
                    "runtime function {} in declaration surface",
                    f.sig.ident
                ));
            }
            Item::Impl(implementation) => {
                let approved = implementation.trait_.is_none()
                    && matches!(implementation.self_ty.as_ref(), syn::Type::Path(path)
                        if path.path.segments.len() == 1
                            && ["HandleIssuer", "SourceRole", "ValidatedOperation", "ReleaseContext", "UseCaseResult", "VerifiedReleaseToken"]
                                .iter().any(|name| path.path.segments[0].ident == *name));
                if !approved {
                    return Err("runtime impl in declaration surface".into());
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn declarations(source: &str) -> Result<Declarations, String> {
    let mut output = BTreeMap::new();
    collect(
        syn::parse_file(source).map_err(|e| e.to_string())?.items,
        &mut output,
    )?;
    Ok(output)
}

fn inventory() -> Inventory {
    let parsed = taplo::parser::parse(include_str!("../contracts/layer-coverage.toml"));
    assert!(
        parsed.errors.is_empty(),
        "inventory TOML syntax: {:?}",
        parsed.errors
    );
    let dom = parsed.into_dom();
    assert!(dom.validate().is_ok(), "duplicate inventory keys");
    serde_json::from_value(serde_json::to_value(dom).unwrap()).unwrap()
}

fn sources(inventory: &Inventory) -> Sources {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let paths: BTreeSet<_> = inventory
        .surface
        .iter()
        .map(|s| &s.source)
        .chain(inventory.shape.iter().map(|s| &s.source))
        .collect();
    paths
        .into_iter()
        .map(|path| {
            let source =
                fs::read_to_string(root.join(path)).unwrap_or_else(|e| panic!("{path}: {e}"));
            let declarations = declarations(&source).unwrap_or_else(|e| panic!("{path}: {e}"));
            (path.clone(), declarations)
        })
        .collect()
}

fn check(inventory: &Inventory, sources: &Sources) -> Vec<String> {
    let mut errors = Vec::new();
    let scope: BTreeSet<_> = inventory.scope.iter().collect();
    for surface in &inventory.surface {
        if !scope.contains(&surface.area) {
            errors.push(format!("undeclared scope {}", surface.area));
        }
        if surface.items.is_empty() || names(&surface.items).len() != surface.items.len() {
            errors.push(format!("empty or duplicate inventory {}", surface.source));
        }
        for item in &surface.items {
            if !sources
                .get(&surface.source)
                .is_some_and(|s| s.contains_key(item))
            {
                errors.push(format!("missing {}::{item}", surface.source));
            }
        }
    }
    for shape in &inventory.shape {
        let Some(item) = sources.get(&shape.source).and_then(|s| s.get(&shape.item)) else {
            errors.push(format!("missing shape {}::{}", shape.source, shape.item));
            continue;
        };
        for (label, expected, actual) in [
            ("fields", &shape.fields, &item.fields),
            ("variants", &shape.variants, &item.variants),
            ("methods", &shape.methods, &item.methods),
            ("supertraits", &shape.supertraits, &item.supertraits),
        ] {
            if let Some(expected) = expected {
                let expected = names(expected);
                if &expected != actual {
                    errors.push(format!(
                        "{}::{} {label}: expected {expected:?}, actual {actual:?}",
                        shape.source, shape.item
                    ));
                }
            }
        }
        if item.default_methods != names(&shape.default_methods) {
            errors.push(format!(
                "{}::{} has unexpected default methods {:?}",
                shape.source, shape.item, item.default_methods
            ));
        }
    }
    for area in scope {
        if !inventory.surface.iter().any(|s| &s.area == area) {
            errors.push(format!("scope {area} has no declarations"));
        }
    }
    errors
}

#[test]
fn all_named_layer_declarations_and_reviewed_shapes_are_present() {
    let inventory = inventory();
    assert_eq!(inventory.revision, 1);
    assert_eq!(inventory.verification, "declaration_surface");
    assert_eq!(inventory.provider_status, "not_run");
    assert_eq!(
        names(&inventory.scope),
        BTreeSet::from(
            [
                "foundation",
                "domain_authoring",
                "execution",
                "storage_platform",
                "delivery_cli",
                "conformance",
                "management"
            ]
            .map(str::to_owned)
        )
    );
    let errors = check(&inventory, &sources(&inventory));
    assert!(errors.is_empty(), "{}", errors.join("\n"));
}

#[test]
fn missing_shape_member_and_whole_layer_are_detected_independently() {
    let inventory = inventory();
    let original = sources(&inventory);
    for (source, item, member, kind) in [
        (
            "crates/migra-core/src/foundation.rs",
            "HistoryKey",
            "target_incarnation",
            "field",
        ),
        (
            "crates/migra-core/src/domain.rs",
            "PlanIntent",
            "Down",
            "variant",
        ),
        (
            "crates/migra-app/src/execution.rs",
            "TargetAdapter",
            "open_control",
            "method",
        ),
    ] {
        let mut mutated = original.clone();
        let declaration = mutated.get_mut(source).unwrap().get_mut(item).unwrap();
        let removed = match kind {
            "field" => declaration.fields.remove(member),
            "variant" => declaration.variants.remove(member),
            _ => declaration.methods.remove(member),
        };
        assert!(removed, "mutation precondition {item}.{member}");
        assert!(
            check(&inventory, &mutated).iter().any(|e| e.contains(item)),
            "missing {item}.{member} was accepted"
        );
    }
    let mut mutated = original.clone();
    mutated.remove("crates/migra-contracts/src/storage.rs");
    assert!(
        check(&inventory, &mutated)
            .iter()
            .any(|e| e.contains("storage.rs"))
    );
}

#[test]
fn macro_declarations_have_real_shape_and_unknown_macros_fail_closed() {
    let records =
        declarations("records! { A { important: u64 } optional { later: String } }").unwrap();
    assert_eq!(
        records["A"].fields,
        BTreeSet::from(["important".into(), "later".into()])
    );
    let union = declarations("union!(Closed { Known { value: u64 }, Unknown });").unwrap();
    assert_eq!(
        union["Closed"].variants,
        BTreeSet::from(["Known".into(), "Unknown".into()])
    );
    let attributed = declarations("record!(#[serde(deny_unknown_fields)] Safe { #[serde(default)] important: u64 } optional { later: String });").unwrap();
    assert_eq!(
        attributed["Safe"].fields,
        BTreeSet::from(["important".into(), "later".into()])
    );
    let rust_item =
        declarations("record!(#[derive(Clone)] pub struct Other { pub important: u64 });").unwrap();
    assert_eq!(
        rust_item["Other"].fields,
        BTreeSet::from(["important".into()])
    );
    assert!(declarations("unreviewed! { Hidden {} }").is_err());
    assert!(declarations("fn run() {}").is_err());
    assert!(declarations("impl Provider {}").is_err());
}

#[test]
fn nested_identity_tags_preserve_qualified_namespace_and_missing_tag_is_detected() {
    let declaration = declarations(
        "pub struct Receipt { pub reference: u64 }
         pub mod identity {
             pub enum Receipt {}
             pub mod nested { pub enum Receipt {} }
         }
         pub type ReceiptId = Id<identity::Receipt>;",
    )
    .unwrap();
    assert_eq!(
        declaration.keys().map(String::as_str).collect::<Vec<_>>(),
        [
            "Receipt",
            "ReceiptId",
            "identity::Receipt",
            "identity::nested::Receipt"
        ]
    );
    assert_eq!(
        declaration["Receipt"].fields,
        BTreeSet::from(["reference".into()])
    );
    assert!(declaration["identity::Receipt"].fields.is_empty());

    let mut inventory = inventory();
    inventory.scope = vec!["foundation".into()];
    inventory.shape.clear();
    inventory.surface = vec![Surface {
        area: "foundation".into(),
        source: "fake.rs".into(),
        items: vec![
            "Receipt".into(),
            "ReceiptId".into(),
            "identity::Receipt".into(),
        ],
    }];
    let mut sources = BTreeMap::from([("fake.rs".into(), declaration)]);
    assert!(check(&inventory, &sources).is_empty());
    sources
        .get_mut("fake.rs")
        .unwrap()
        .remove("identity::Receipt");
    assert_eq!(
        check(&inventory, &sources),
        ["missing fake.rs::identity::Receipt"]
    );
}

#[test]
fn runtime_trait_default_body_is_not_a_protocol_declaration() {
    let mut inventory = inventory();
    inventory.surface.clear();
    inventory.scope.clear();
    inventory.shape = vec![Shape {
        source: "fake.rs".into(),
        item: "Provider".into(),
        methods: Some(vec!["run".into()]),
        ..Shape::default()
    }];
    let sources = BTreeMap::from([(
        "fake.rs".into(),
        declarations("trait Provider { fn run(&self) {} }").unwrap(),
    )]);
    assert!(
        check(&inventory, &sources)
            .iter()
            .any(|e| e.contains("unexpected default methods"))
    );
}
