//! CLI composition boundaries and registry-driven argument binding.

#![forbid(unsafe_code)]

#[cfg(all(target_os = "linux", feature = "native-local"))]
mod adapter_command;
pub mod admission;
#[cfg(all(target_os = "linux", feature = "native-local"))]
mod apply_command;
#[cfg(all(target_os = "linux", feature = "native-local"))]
mod archive_file;
pub mod argv;
#[cfg(all(target_os = "linux", feature = "native-local"))]
mod artifact_command;
#[cfg(all(target_os = "linux", feature = "native-local"))]
mod bootstrap_plan;
#[cfg(all(target_os = "linux", feature = "native-local"))]
mod build_artifacts;
#[cfg(all(target_os = "linux", feature = "native-local"))]
mod build_command;
#[cfg(all(target_os = "linux", feature = "native-local"))]
mod build_source;
mod clap_backend;
pub mod completion;
pub mod diagnostics;
pub mod discovery;
pub mod documents;
#[cfg(all(target_os = "linux", feature = "native-local"))]
mod draft_edit;
#[cfg(all(target_os = "linux", feature = "native-local"))]
mod draft_rebase;
#[cfg(all(target_os = "linux", feature = "native-local"))]
mod draft_split;
#[cfg(all(target_os = "linux", feature = "native-local"))]
mod drafts;
#[cfg(all(target_os = "linux", feature = "native-local"))]
pub mod environment_command;
#[cfg(all(target_os = "linux", feature = "native-local"))]
mod environment_mutation;
mod environment_outcome;
pub mod event_stream;
mod help;
#[cfg(all(target_os = "linux", feature = "native-local"))]
mod history_query;
#[cfg(all(target_os = "linux", feature = "native-local"))]
pub mod initialization_command;
mod initialization_outcome;
pub mod inputs;
#[cfg(all(target_os = "linux", feature = "native-local"))]
mod live_status;
#[cfg(target_os = "linux")]
#[cfg_attr(not(feature = "native-local"), allow(dead_code))]
mod local_errors;
#[cfg(all(target_os = "linux", feature = "native-local"))]
pub mod local_initialization;
#[cfg(all(target_os = "linux", feature = "native-local"))]
pub mod local_project;
#[cfg(all(target_os = "linux", feature = "native-local"))]
mod local_project_session;
#[cfg(all(target_os = "linux", feature = "native-local"))]
mod lock_command;
#[cfg(all(target_os = "linux", feature = "native-local"))]
mod lock_update;
pub mod output;
pub mod parse;
pub mod pipeline;
#[cfg(all(target_os = "linux", feature = "native-local"))]
mod plan_command;
#[cfg(all(target_os = "linux", feature = "native-local"))]
mod plan_lowering;
#[cfg(all(target_os = "linux", feature = "native-local"))]
mod plan_observation;
#[cfg(all(target_os = "linux", feature = "native-local"))]
mod plan_publication;
#[cfg(all(target_os = "linux", feature = "native-local"))]
mod plan_selection;
#[cfg(all(target_os = "linux", feature = "native-local"))]
mod plan_set;
#[cfg(all(target_os = "linux", feature = "native-local"))]
mod policy_command;
#[cfg(all(target_os = "linux", feature = "native-local"))]
mod project_config;
#[cfg(all(target_os = "linux", feature = "native-local"))]
mod prune_apply;
#[cfg(all(target_os = "linux", feature = "native-local"))]
mod prune_plan;
#[cfg(all(target_os = "linux", feature = "native-local"))]
mod recovery_plan;
#[cfg(all(target_os = "linux", feature = "native-local"))]
mod report_command;
#[cfg(all(target_os = "linux", feature = "native-local"))]
pub mod request_command;
#[cfg(all(target_os = "linux", feature = "native-local"))]
mod restore_plan;
#[cfg(all(target_os = "linux", feature = "native-local"))]
mod reverse_plan;
#[cfg(all(target_os = "linux", feature = "native-local"))]
mod run_store;
#[cfg(all(target_os = "linux", feature = "native-local"))]
mod scenario_command;
#[cfg(all(target_os = "linux", feature = "native-local"))]
mod scope_plan;
pub mod session;
#[cfg(all(target_os = "linux", feature = "native-local"))]
mod source_command;
#[cfg(all(target_os = "linux", feature = "native-local"))]
mod squash_adoption;
#[cfg(all(target_os = "linux", feature = "native-local"))]
mod squash_bootstrap;
#[cfg(all(target_os = "linux", feature = "native-local"))]
mod squash_command;
#[cfg(all(target_os = "linux", feature = "native-local"))]
mod squash_history;
#[cfg(all(target_os = "linux", feature = "native-local"))]
mod squash_package;
#[cfg(all(target_os = "linux", feature = "native-local"))]
mod state_query;
#[cfg(all(target_os = "linux", feature = "native-local"))]
mod target_registration;
pub use migra_presentation as text;
pub mod version;
pub mod views;
#[cfg(all(target_os = "linux", feature = "native-local"))]
mod waiver_command;
#[cfg(all(target_os = "linux", feature = "native-local"))]
mod worker_command;
#[cfg(all(target_os = "linux", feature = "native-local"))]
mod worktree_command;
#[cfg(all(target_os = "linux", feature = "native-local"))]
mod worktree_links;
#[cfg(all(target_os = "linux", feature = "native-local"))]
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
