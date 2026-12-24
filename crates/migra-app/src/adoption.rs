//! Adoption capabilities declared by execution profiles.
use migra_contracts::execution::CapabilityDeclaration;
use std::collections::BTreeSet;

/// Read the live ledgers an adoption request names.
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
    /// Freeze ledger evidence into an adoption plan.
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

/// Why a profile cannot perform an adoption step.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdoptionRefusal {
    MissingCapability(&'static str),
}

impl AdoptionRefusal {
    pub fn code(self) -> &'static str {
        match self {
            Self::MissingCapability(OBSERVE) => "adoption.observe",
            Self::MissingCapability(WRITE) => "adoption.write",
            Self::MissingCapability(_) => "adoption.external-file",
        }
    }
}

#[cfg(test)]
#[path = "adoption_tests.rs"]
mod tests;
