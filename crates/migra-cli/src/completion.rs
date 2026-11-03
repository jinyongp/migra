//! Generated static shell source. No command execution, network, credential,
//! installation or dynamic-completion feature participates in generation.
use crate::{clap_backend, parse::ParseFailure};
use migra_contracts::{
    cli::{AlwaysFalse, CompletionData, Shell},
    codec::CodecFailure,
    commands::{CodecErrorCode, CommandRegistry},
};
pub fn generate(
    registry: &impl CommandRegistry,
    shell: Shell,
) -> Result<CompletionData, ParseFailure> {
    let backend = match shell {
        Shell::Bash => clap_complete::Shell::Bash,
        Shell::Zsh => clap_complete::Shell::Zsh,
        Shell::Fish => clap_complete::Shell::Fish,
        Shell::Powershell => clap_complete::Shell::PowerShell,
        Shell::Elvish => clap_complete::Shell::Elvish,
    };
    let mut command = clap_backend::tree(registry);
    let mut bytes = Vec::new();
    clap_complete::generate(backend, &mut command, "migra", &mut bytes);
    let content = String::from_utf8(bytes)
        .map_err(|_| ParseFailure::from(CodecFailure::from(CodecErrorCode::InvalidUtf8)))?;
    Ok(CompletionData {
        shell,
        content,
        installed: AlwaysFalse(false),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use migra_contracts::{commands::*, registry::BuiltinRegistry};
    fn registry() -> BuiltinRegistry<impl Fn(CodecFailure) -> CodecError> {
        BuiltinRegistry::load(|error| CodecError {
            code: error.code,
            diagnostics: vec![],
        })
        .unwrap()
    }
    #[test]
    fn all_registered_lexical_models_and_completion_tree_are_consistent() {
        let registry = registry();
        for spec in registry.index() {
            clap_backend::selected(spec).debug_assert();
        }
        clap_backend::tree(&registry).debug_assert();
    }
    #[test]
    fn all_five_static_shell_backends_generate_deterministically_without_installation() {
        let registry = registry();
        for shell in [
            Shell::Bash,
            Shell::Zsh,
            Shell::Fish,
            Shell::Powershell,
            Shell::Elvish,
        ] {
            let first = generate(&registry, shell).unwrap();
            let second = generate(&registry, shell).unwrap();
            assert_eq!(first, second);
            assert!(!first.installed.0);
            assert!(first.content.contains("migra"));
            assert!(first.content.contains("squash"));
            assert!(!first.content.contains("http://"));
            assert!(!first.content.contains("https://"));
        }
    }
}
