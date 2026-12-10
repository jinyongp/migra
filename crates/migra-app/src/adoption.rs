//! Adoption capabilities declared by execution profiles and the external
//! history readers that rely on them.
//!
//! A profile declares what it can do with an existing database; a reader
//! declares which external history format it understands and which profiles
//! may observe that history. Neither implies the other, so the same reader can
//! be attached to profiles of different database providers.
use crate::execution::{LedgerObservationSpec, ObservedLedger};
use crate::{CallContext, PortError, PortFuture};
use migra_contracts::execution::CapabilityDeclaration;
use migra_core::{ArtifactRef, Name};
use std::{collections::BTreeSet, sync::Arc};

/// Read the live ledgers named by a registered reader.
pub const OBSERVE: &str = "adoption.observe";
/// Write a baseline and its Migra receipt in the same transaction as the
/// compatible external-ledger record, and look up the original request.
pub const WRITE: &str = "adoption.write";
/// Run pending migrations of one external format under their original rules.
pub const EXTERNAL_FILE: &str = "adoption.external_file";

/// One external history format. `format_revision` changes whenever the meaning
/// of the source files or ledger rows changes.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct SourceFormat {
    pub source_type: String,
    pub format_revision: u32,
}

/// Execution profile identity as pinned in the lock.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct ProfileKey {
    pub adapter_id: String,
    pub profile_id: String,
}

/// Normalized adoption capabilities of one execution profile.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct AdoptionCapabilities {
    pub observe: bool,
    pub write: bool,
    pub external_file: BTreeSet<SourceFormat>,
}

/// A capability declaration set that violates the adoption rules.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CapabilityViolation {
    Duplicate,
    UnknownAdoptionCapability,
    WriteWithoutObserve,
    ExternalFileWithoutWrite,
    ExternalFileWithoutSource,
    UnexpectedConstraints,
}

impl CapabilityViolation {
    pub fn code(self) -> &'static str {
        match self {
            Self::Duplicate => "adoption.capability-duplicate",
            Self::UnknownAdoptionCapability => "adoption.capability-unknown",
            Self::WriteWithoutObserve => "adoption.write-without-observe",
            Self::ExternalFileWithoutWrite => "adoption.external-file-without-write",
            Self::ExternalFileWithoutSource => "adoption.external-file-source",
            Self::UnexpectedConstraints => "adoption.capability-constraints",
        }
    }
}

impl AdoptionCapabilities {
    /// Read the declared adoption capabilities of one profile. Capabilities
    /// outside the `adoption.` namespace belong to other features and are
    /// ignored. `adoption.external_file` names its external format through
    /// `constraints`: the schema id is the source type and its revision is the
    /// format revision.
    pub fn from_declarations(
        declarations: &[CapabilityDeclaration],
    ) -> Result<Self, CapabilityViolation> {
        let mut result = Self::default();
        for declaration in declarations.iter().filter(|item| item.declared) {
            let name = declaration.name.0.as_str();
            if !name.starts_with("adoption.") {
                continue;
            }
            match name {
                OBSERVE | WRITE => {
                    if declaration.constraints.is_some() {
                        return Err(CapabilityViolation::UnexpectedConstraints);
                    }
                    let slot = if name == OBSERVE {
                        &mut result.observe
                    } else {
                        &mut result.write
                    };
                    if std::mem::replace(slot, true) {
                        return Err(CapabilityViolation::Duplicate);
                    }
                }
                EXTERNAL_FILE => {
                    let source = declaration
                        .constraints
                        .as_ref()
                        .ok_or(CapabilityViolation::ExternalFileWithoutSource)?;
                    let format = SourceFormat {
                        source_type: source.id.clone(),
                        format_revision: source.revision,
                    };
                    if !result.external_file.insert(format) {
                        return Err(CapabilityViolation::Duplicate);
                    }
                }
                _ => return Err(CapabilityViolation::UnknownAdoptionCapability),
            }
        }
        if result.write && !result.observe {
            return Err(CapabilityViolation::WriteWithoutObserve);
        }
        if !result.external_file.is_empty() && !result.write {
            return Err(CapabilityViolation::ExternalFileWithoutWrite);
        }
        Ok(result)
    }

    pub fn is_empty(&self) -> bool {
        !self.observe && !self.write && self.external_file.is_empty()
    }

    /// Declared capability names in a stable order.
    pub fn names(&self) -> Vec<&'static str> {
        let mut names = Vec::new();
        if !self.external_file.is_empty() {
            names.push(EXTERNAL_FILE);
        }
        if self.observe {
            names.push(OBSERVE);
        }
        if self.write {
            names.push(WRITE);
        }
        names
    }
}

/// What an adoption step needs from the execution profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdoptionUse {
    /// Read live external ledgers for `status`.
    Status,
    /// Freeze reader evidence into an adoption plan.
    Plan,
    /// Write the baseline, receipt and compatible external record.
    Apply,
    /// Find the original request after an interrupted apply.
    Recover,
    /// Record a Migra migration in the external ledger in its own format.
    CompatibleWrite,
    /// Run pending external migrations under their original rules.
    ExternalFile,
}

impl AdoptionUse {
    pub fn capability(self) -> &'static str {
        match self {
            Self::Status | Self::Plan => OBSERVE,
            Self::Apply | Self::Recover | Self::CompatibleWrite => WRITE,
            Self::ExternalFile => EXTERNAL_FILE,
        }
    }
}

/// Why a registered reader cannot be used with a profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdoptionRefusal {
    UnknownSource,
    ProfileNotEligible,
    MissingCapability(&'static str),
}

impl AdoptionRefusal {
    pub fn code(self) -> &'static str {
        match self {
            Self::UnknownSource => "adoption.source-format",
            Self::ProfileNotEligible => "adoption.reader-profile",
            Self::MissingCapability(OBSERVE) => "adoption.observe",
            Self::MissingCapability(WRITE) => "adoption.write",
            Self::MissingCapability(_) => "adoption.external-file",
        }
    }
}

/// Raw ledgers handed to a reader for normalization.
pub struct NormalizeRequest<'a> {
    pub ctx: &'a CallContext,
    pub source_id: &'a Name,
    pub source_files: Option<&'a ArtifactRef>,
    pub ledgers: &'a [ObservedLedger],
}

/// Interprets one external history format. Readers never talk to a database:
/// they name the ledger locations a provider must observe and convert the
/// observed rows into normalized evidence.
pub trait HistoryReader: Send + Sync {
    fn source(&self) -> SourceFormat;
    /// Revision of the normalized evidence this reader produces. Plans pin it.
    fn normalization_revision(&self) -> u32;
    /// Profiles that may observe this format. Readers stay provider-neutral;
    /// eligibility is the only coupling to execution profiles.
    fn eligible(&self, profile: &ProfileKey) -> bool;
    /// Ledger locations the provider must read for `source_id`.
    fn ledgers(&self, source_id: &Name) -> Vec<LedgerObservationSpec>;
    fn normalize<'a>(
        &'a self,
        req: NormalizeRequest<'a>,
    ) -> PortFuture<'a, Result<ArtifactRef, PortError>>;
}

/// Readers keyed by source type and format revision.
#[derive(Clone, Default)]
pub struct ReaderRegistry {
    readers: Vec<Arc<dyn HistoryReader>>,
}

/// A second reader for an already registered format.
#[derive(Debug, Eq, PartialEq)]
pub struct DuplicateReader(pub SourceFormat);

impl ReaderRegistry {
    pub fn register(&mut self, reader: Arc<dyn HistoryReader>) -> Result<(), DuplicateReader> {
        let source = reader.source();
        if self.readers.iter().any(|known| known.source() == source) {
            return Err(DuplicateReader(source));
        }
        self.readers.push(reader);
        Ok(())
    }

    pub fn get(&self, source: &SourceFormat) -> Option<&Arc<dyn HistoryReader>> {
        self.readers
            .iter()
            .find(|reader| &reader.source() == source)
    }

    /// External formats a profile can observe, in a stable order.
    pub fn readable(&self, profile: &ProfileKey) -> Vec<SourceFormat> {
        let mut sources: Vec<_> = self
            .readers
            .iter()
            .filter(|reader| reader.eligible(profile))
            .map(|reader| reader.source())
            .collect();
        sources.sort();
        sources
    }

    /// Choose the reader for `source` and check that `profile` can perform
    /// `step` with it. Callers run this before any provider request.
    pub fn admit(
        &self,
        source: &SourceFormat,
        profile: &ProfileKey,
        capabilities: &AdoptionCapabilities,
        step: AdoptionUse,
    ) -> Result<&Arc<dyn HistoryReader>, AdoptionRefusal> {
        let reader = self.get(source).ok_or(AdoptionRefusal::UnknownSource)?;
        if !reader.eligible(profile) {
            return Err(AdoptionRefusal::ProfileNotEligible);
        }
        let granted = match step {
            AdoptionUse::Status | AdoptionUse::Plan => capabilities.observe,
            AdoptionUse::Apply | AdoptionUse::Recover | AdoptionUse::CompatibleWrite => {
                capabilities.write
            }
            AdoptionUse::ExternalFile => capabilities.external_file.contains(source),
        };
        if granted {
            Ok(reader)
        } else {
            Err(AdoptionRefusal::MissingCapability(step.capability()))
        }
    }
}

#[cfg(test)]
#[path = "adoption_tests.rs"]
mod tests;
