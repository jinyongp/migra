//! CLI composition boundaries and registry-driven argument binding.

#![forbid(unsafe_code)]

#[cfg(migra_native_local)]
mod adapter_command;
pub mod admission;
#[cfg(migra_native_local)]
mod apply_command;
#[cfg(migra_native_local)]
mod archive_file;
pub mod argv;
#[cfg(migra_native_local)]
mod artifact_command;
#[cfg(migra_native_local)]
mod atomic_target;
#[cfg(migra_native_local)]
mod authorize_command;
#[cfg(migra_native_local)]
mod bootstrap_plan;
#[cfg(migra_native_local)]
mod build_artifacts;
#[cfg(migra_native_local)]
mod build_command;
#[cfg(migra_native_local)]
mod build_source;
#[cfg(migra_native_local)]
mod checkout;
mod clap_backend;
pub mod completion;
#[cfg(migra_native_local)]
mod data_pages;
pub mod diagnostics;
pub mod discovery;
pub mod documents;
#[cfg(migra_native_local)]
mod draft_edit;
#[cfg(migra_native_local)]
mod draft_rebase;
#[cfg(migra_native_local)]
mod draft_split;
#[cfg(migra_native_local)]
mod drafts;
#[cfg(migra_native_local)]
pub mod environment_command;
#[cfg(migra_native_local)]
mod environment_mutation;
mod environment_outcome;
pub mod event_stream;
#[cfg(migra_native_local)]
mod execution_profile;
mod help;
#[cfg(migra_native_local)]
mod history_input;
#[cfg(migra_native_local)]
mod history_query;
#[cfg(migra_native_local)]
mod history_sqlx;
#[cfg(migra_native_local)]
mod history_table;
#[cfg(migra_native_local)]
mod history_wrangler;
#[cfg(all(migra_native_local, unix))]
mod homebrew;
#[cfg(migra_native_local)]
pub mod initialization_command;
mod initialization_outcome;
pub mod inputs;
#[cfg(migra_native_local)]
mod live_status;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[cfg_attr(not(migra_native_local), allow(dead_code))]
mod local_errors;
#[cfg(migra_native_local)]
pub mod local_initialization;
#[cfg(migra_native_local)]
pub mod local_project;
#[cfg(migra_native_local)]
mod local_project_session;
#[cfg(migra_native_local)]
mod lock_command;
#[cfg(migra_native_local)]
mod lock_file;
#[cfg(migra_native_local)]
mod lock_update;
pub mod output;
pub mod parse;
pub mod pipeline;
#[cfg(migra_native_local)]
mod plan_command;
#[cfg(migra_native_local)]
mod plan_lowering;
#[cfg(migra_native_local)]
mod plan_observation;
#[cfg(migra_native_local)]
mod plan_publication;
#[cfg(migra_native_local)]
mod plan_selection;
#[cfg(migra_native_local)]
mod plan_set;
#[cfg(migra_native_local)]
mod policy_command;
#[cfg(migra_native_local)]
mod project_config;
#[cfg(migra_native_local)]
mod prune_apply;
#[cfg(migra_native_local)]
mod prune_plan;
#[cfg(migra_native_local)]
mod recovery_plan;
#[cfg(migra_native_local)]
mod report_command;
#[cfg(migra_native_local)]
pub mod request_command;
#[cfg(migra_native_local)]
mod restore_plan;
#[cfg(migra_native_local)]
mod reverse_plan;
#[cfg(migra_native_local)]
mod run_evidence;
#[cfg(migra_native_local)]
mod run_import;
#[cfg(migra_native_local)]
mod run_store;
#[cfg(migra_native_local)]
mod scenario_command;
#[cfg(migra_native_local)]
mod scope_plan;
pub mod session;
#[cfg(migra_native_local)]
mod source_command;
#[cfg(migra_native_local)]
mod sql_file_plan;
#[cfg(migra_native_local)]
mod sql_file_run;
#[cfg(migra_native_local)]
mod squash_adoption;
#[cfg(migra_native_local)]
mod squash_bootstrap;
#[cfg(migra_native_local)]
mod squash_command;
#[cfg(migra_native_local)]
mod squash_history;
#[cfg(migra_native_local)]
mod squash_package;
#[cfg(migra_native_local)]
mod state_query;
#[cfg(migra_native_local)]
mod target_registration;
pub use migra_presentation as text;
#[cfg(migra_native_local)]
pub mod update_command;
pub mod version;
pub mod views;
#[cfg(migra_native_local)]
mod waiver_command;
#[cfg(migra_native_local)]
mod worker_command;
#[cfg(migra_native_local)]
mod worktree_command;
#[cfg(migra_native_local)]
mod worktree_links;
#[cfg(migra_native_local)]
mod writer_command;

use migra_contracts::CommandDiagnostic;
use migra_contracts::cli::{AbsolutePath, CommandData, CommandInput, InvocationOptions};
use migra_contracts::commands::{CommandKey, CommandRegistry, ContractCodec, ServiceKind};
use std::{ffi::OsString, future::Future};

pub struct ExplicitServiceSet<'a, AppServices, ReleaseService, Registry, Codec> {
    pub app: Option<&'a AppServices>,
    pub release: Option<&'a ReleaseService>,
    pub registry: &'a Registry,
    pub codec: &'a Codec,
}

pub struct ParsedInvocation {
    pub request: CommandInput,
    pub options: InvocationOptions,
    pub services: Vec<ServiceKind>,
}

pub struct OutputSink<Stdout, Stderr> {
    pub stdout: Stdout,
    pub stderr: Stderr,
}

#[derive(Clone, Debug, PartialEq)]
pub struct CliInputError {
    pub diagnostics: Vec<CommandDiagnostic>,
    pub suggested_commands: Vec<CommandKey>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RenderErrorCode {
    BrokenPipe,
    Encoding,
    WriteFailed,
}

#[derive(Clone, Debug, PartialEq)]
pub struct RenderError {
    pub code: RenderErrorCode,
    pub result_receipt: Option<migra_contracts::ArtifactRef>,
    pub diagnostics: Vec<CommandDiagnostic>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RenderedResult {
    pub exit_code: u8,
}

/// Parsing cannot initialize runtime services; it only declares requirements.
/// Dispatch is a separately injected boundary, never embedded in the registry.
pub trait CliFrontend {
    type AppServices;
    type ReleaseService;
    type Registry: CommandRegistry;
    type Codec: ContractCodec;
    type Stdout;
    type Stderr;
    fn parse(
        &self,
        argv: &[OsString],
        cwd: &AbsolutePath,
    ) -> Result<ParsedInvocation, CliInputError>;
    fn dispatch(
        &self,
        request: CommandInput,
        options: InvocationOptions,
        services: ExplicitServiceSet<
            '_,
            Self::AppServices,
            Self::ReleaseService,
            Self::Registry,
            Self::Codec,
        >,
    ) -> impl Future<Output = migra_app::foundation::UseCaseResult<CommandData>>;
    fn render(
        &self,
        result: &migra_app::foundation::UseCaseResult<CommandData>,
        request: &CommandInput,
        invocation_id: &migra_contracts::OpaqueId,
        output: OutputSink<Self::Stdout, Self::Stderr>,
        options: &InvocationOptions,
        context: &migra_contracts::text::TextPresentationContext,
    ) -> Result<RenderedResult, RenderError>;
}
