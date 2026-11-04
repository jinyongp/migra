//! Fixed record byte owner for this ledger profile. Restored core structures
//! are raw; no physical identity/authentication/report attestation is minted.
use crate::ledger::{AuthorityMetadata, BootstrapMetadata};
use migra_app::execution::{AdmissionRecord, BootstrapRecord, EffectTicket, Name};
use migra_contracts::{
    codec::{self, CodecFailure},
    commands::{CanonicalDocument, CodecErrorCode, CodecLimits},
    execution_record_codec::{
        self as records, ExecutionRecordDocument as Document, ExecutionRecordKind as Kind,
    },
    raw_core as raw, semantic_json as json,
};
mod budget;

pub struct PostgresRecordCodec {
    meaning_domain: Name,
    reservation_domain: Name,
    unit_domain: Name,
    limits: CodecLimits,
}
fn invalid() -> CodecFailure {
    CodecErrorCode::InvalidValue.into()
}
impl PostgresRecordCodec {
    /// Domains and limits come from trusted exact runtime/profile composition,
    /// never from stored JSON or a repository's authority claims.
    pub fn new(
        meaning_domain: Name,
        reservation_domain: Name,
        unit_domain: Name,
        limits: CodecLimits,
    ) -> Result<Self, CodecFailure> {
        if meaning_domain.as_str().len() > 4096
            || reservation_domain.as_str().len() > 4096
            || unit_domain.as_str().len() > 4096
        {
            return Err(invalid());
        }
        codec::parse_json(b"{}", &limits)?;
        Ok(Self {
            meaning_domain,
            reservation_domain,
            unit_domain,
            limits,
        })
    }
    fn budget(&self) -> raw::ValueBudget {
        raw::ValueBudget {
            nodes: self
                .limits
                .max_items
                .0
                .parse::<usize>()
                .unwrap_or(usize::MAX)
                .min(65536),
            max_depth: (self.limits.max_depth as usize).min(64),
            string_bytes: self
                .limits
                .max_bytes
                .0
                .parse::<usize>()
                .unwrap_or(usize::MAX)
                .min(1024 * 1024),
        }
    }
    pub fn freeze_bootstrap(
        &self,
        record: &BootstrapRecord,
    ) -> Result<BootstrapMetadata, CodecFailure> {
        budget::SourceBudget(self.budget()).bootstrap(record)?;
        if record.physical_target_id != record.binding.observed_physical_target_id
            || record.target_incarnation != record.binding.intended_incarnation
            || record.authority_revision.as_str() != "1"
        {
            return Err(invalid());
        }
        let wire =
            json::bootstrap_record(record, self.meaning_domain.as_str()).map_err(|_| invalid())?;
        let canonical = records::encode(&Document::Bootstrap(Box::new(wire)), self.limits.clone())?;
        Ok(BootstrapMetadata {
            physical_target_id: record.physical_target_id.clone(),
            target_incarnation: record.target_incarnation.clone(),
            request_id: record.binding.request_id.clone(),
            meaning_digest: record.binding.meaning_digest.clone(),
            record: canonical.bytes,
        })
    }
    pub fn restore_bootstrap(
        &self,
        metadata: &AuthorityMetadata,
    ) -> Result<BootstrapRecord, CodecFailure> {
        if metadata.revision < 1 {
            return Err(invalid());
        }
        let Document::Bootstrap(wire) = records::decode(
            Kind::Bootstrap,
            &metadata.bootstrap.record,
            self.limits.clone(),
        )?
        else {
            return Err(invalid());
        };
        let record =
            raw::bootstrap_record(&wire, self.meaning_domain.as_str(), &mut self.budget())?;
        // Bind the real indexed metadata to the restored immutable body. A
        // schema-valid record from another request/identity cannot replace it.
        let frozen = self.freeze_bootstrap(&record)?;
        if frozen != metadata.bootstrap {
            return Err(invalid());
        }
        Ok(record)
    }
    pub fn freeze_admission(
        &self,
        record: &AdmissionRecord,
    ) -> Result<CanonicalDocument, CodecFailure> {
        budget::SourceBudget(self.budget()).admission(record)?;
        let wire =
            json::admission_record(record, self.meaning_domain.as_str()).map_err(|_| invalid())?;
        records::encode(&Document::Admission(Box::new(wire)), self.limits.clone())
    }
    pub fn restore_admission(&self, bytes: &[u8]) -> Result<AdmissionRecord, CodecFailure> {
        let Document::Admission(wire) =
            records::decode(Kind::Admission, bytes, self.limits.clone())?
        else {
            return Err(invalid());
        };
        raw::admission_record(&wire, self.meaning_domain.as_str(), &mut self.budget())
    }
    pub fn freeze_ticket(&self, ticket: &EffectTicket) -> Result<CanonicalDocument, CodecFailure> {
        budget::SourceBudget(self.budget()).ticket(ticket)?;
        let wire = json::effect_ticket(
            ticket,
            self.meaning_domain.as_str(),
            self.unit_domain.as_str(),
        )
        .map_err(|_| invalid())?;
        records::encode(&Document::EffectTicket(Box::new(wire)), self.limits.clone())
    }
    pub fn restore_ticket(&self, bytes: &[u8]) -> Result<EffectTicket, CodecFailure> {
        let Document::EffectTicket(wire) =
            records::decode(Kind::EffectTicket, bytes, self.limits.clone())?
        else {
            return Err(invalid());
        };
        raw::effect_ticket(
            &wire,
            self.meaning_domain.as_str(),
            self.unit_domain.as_str(),
            &mut self.budget(),
        )
    }
    pub fn freeze_dispatch<F>(
        &self,
        report: &migra_app::execution::DispatchReport,
        diagnostics: &F,
    ) -> Result<CanonicalDocument, CodecFailure>
    where
        F: Fn(
            &migra_app::execution::Diagnostics,
        )
            -> Result<Vec<migra_contracts::CommandDiagnostic>, json::SemanticBridgeError>,
    {
        budget::SourceBudget(self.budget()).dispatch(report)?;
        let wire = json::dispatch_report(
            report,
            self.meaning_domain.as_str(),
            self.reservation_domain.as_str(),
            self.unit_domain.as_str(),
            diagnostics,
        )
        .map_err(|_| invalid())?;
        records::encode(
            &Document::DispatchReport(Box::new(wire)),
            self.limits.clone(),
        )
    }
    pub fn restore_dispatch<F>(
        &self,
        bytes: &[u8],
        diagnostics: &mut F,
    ) -> Result<migra_app::execution::DispatchReport, CodecFailure>
    where
        F: FnMut(
            &[migra_contracts::CommandDiagnostic],
        ) -> Result<migra_app::execution::Diagnostics, CodecFailure>,
    {
        let Document::DispatchReport(wire) =
            records::decode(Kind::DispatchReport, bytes, self.limits.clone())?
        else {
            return Err(invalid());
        };
        raw::dispatch_report(
            &wire,
            self.meaning_domain.as_str(),
            self.reservation_domain.as_str(),
            self.unit_domain.as_str(),
            &mut self.budget(),
            diagnostics,
        )
    }
    pub fn freeze_observation<F>(
        &self,
        report: &migra_app::execution::EffectObservation,
        diagnostics: &F,
    ) -> Result<CanonicalDocument, CodecFailure>
    where
        F: Fn(
            &migra_app::execution::Diagnostics,
        )
            -> Result<Vec<migra_contracts::CommandDiagnostic>, json::SemanticBridgeError>,
    {
        budget::SourceBudget(self.budget()).observation(report)?;
        let wire = json::effect_observation(report, diagnostics).map_err(|_| invalid())?;
        records::encode(
            &Document::EffectObservation(Box::new(wire)),
            self.limits.clone(),
        )
    }
    pub fn restore_observation<F>(
        &self,
        bytes: &[u8],
        diagnostics: &mut F,
    ) -> Result<migra_app::execution::EffectObservation, CodecFailure>
    where
        F: FnMut(
            &[migra_contracts::CommandDiagnostic],
        ) -> Result<migra_app::execution::Diagnostics, CodecFailure>,
    {
        let Document::EffectObservation(wire) =
            records::decode(Kind::EffectObservation, bytes, self.limits.clone())?
        else {
            return Err(invalid());
        };
        raw::effect_observation(&wire, &mut self.budget(), diagnostics)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use migra_app::execution::*;
    fn name(value: &str) -> Name {
        StandardScalars.name(value.into()).unwrap()
    }
    fn id<T>(value: &str) -> Id<T> {
        StandardScalars.identity(value.into()).unwrap()
    }
    fn rev(value: &str) -> Revision {
        StandardScalars.revision(value.into()).unwrap()
    }
    fn digest(domain: &str) -> Digest {
        StandardScalars
            .digest(name(domain), DigestAlgorithm::Sha256, [7; 32])
            .unwrap()
    }
    fn artifact(kind: &str) -> ArtifactRef {
        ArtifactRef {
            kind: name(kind),
            format_revision: StandardScalars.positive_int(1).unwrap(),
            digest: digest(&format!(
                "migra/{}/1/jcs-rfc8785-v1",
                kind.strip_prefix("migra.").unwrap()
            )),
            byte_length: 7,
        }
    }
    fn profile() -> RuntimeProfileRef {
        RuntimeProfileRef {
            adapter_id: id("postgres"),
            descriptor: artifact("migra.adapter"),
            profile_id: id("original-profile"),
            runtime_manifest: artifact("migra.release"),
        }
    }
    fn bootstrap() -> BootstrapRecord {
        BootstrapRecord {
            binding: BootstrapBinding {
                target: InspectionTarget {
                    registered_target_id: id("registered"),
                    binding: artifact("migra.binding_record"),
                    binding_revision: rev("binding-7"),
                    profile: profile(),
                    expected_identity: None,
                    requested_scope: None,
                },
                observed_physical_target_id: id("physical"),
                intended_incarnation: id("incarnation"),
                context: BootstrapContext {
                    project_id: id("project"),
                    scope_id: id("scope"),
                    graph_id: None,
                },
                candidate: artifact("migra.candidate"),
                plan: artifact("migra.plan"),
                request_id: id("request"),
                meaning_digest: digest("fixture/request-meaning"),
            },
            physical_target_id: id("physical"),
            target_incarnation: id("incarnation"),
            run_id: id("run"),
            creation_receipt: artifact("migra.data"),
            authority_revision: rev("1"),
            created_at: StandardScalars
                .timestamp("2026-11-04T00:00:00Z".into())
                .unwrap(),
        }
    }
    fn codec() -> PostgresRecordCodec {
        PostgresRecordCodec::new(
            name("fixture/request-meaning"),
            name("fixture/reservation-meaning"),
            name("fixture/unit"),
            CodecLimits {
                max_bytes: migra_contracts::UInt64Decimal("1048576".into()),
                max_depth: 64,
                max_items: migra_contracts::UInt64Decimal("10000".into()),
            },
        )
        .unwrap()
    }
    fn admission() -> AdmissionRecord {
        let bootstrap = bootstrap();
        AdmissionRecord {
            binding: ExecutionBinding {
                target: TargetBinding {
                    binding: bootstrap.binding.target.binding,
                    binding_revision: bootstrap.binding.target.binding_revision,
                    identity: BindingIdentity::DatabaseScope {
                        physical_target_id: id("physical"),
                        incarnation: id("incarnation"),
                        project_id: id("project"),
                        scope_id: id("scope"),
                        scope_revision: rev("scope-7"),
                        graphs: vec![GraphRevision {
                            graph_id: id("graph"),
                            graph_revision: rev("graph-4"),
                        }],
                    },
                    resource_name: name("tenant/db"),
                    profile: profile(),
                },
                candidate: bootstrap.binding.candidate,
                plan: bootstrap.binding.plan,
                request_id: id("request"),
                meaning_digest: digest("fixture/request-meaning"),
            },
            run_id: id("run"),
            activation_id: id("activation"),
            admission_revision: rev("2"),
            receipt: artifact("migra.data"),
            accepted_at: bootstrap.created_at,
        }
    }
    #[test]
    fn real_indexed_metadata_must_match_the_exact_restored_original_record() {
        let codec = codec();
        let original = bootstrap();
        let mut metadata = AuthorityMetadata {
            revision: 19,
            bootstrap: codec.freeze_bootstrap(&original).unwrap(),
        };
        let restored = codec.restore_bootstrap(&metadata).unwrap();
        assert_eq!(restored.authority_revision.as_str(), "1");
        assert!(codec.freeze_bootstrap(&restored).unwrap() == metadata.bootstrap);
        metadata.bootstrap.request_id = id("different-request");
        assert_eq!(
            codec.restore_bootstrap(&metadata).err().unwrap().code,
            CodecErrorCode::InvalidValue
        );
    }
    #[test]
    fn conflicting_bootstrap_identity_revision_and_domains_are_not_repaired() {
        let codec = codec();
        let mut record = bootstrap();
        record.target_incarnation = id("other");
        assert!(codec.freeze_bootstrap(&record).is_err());
        let mut record = bootstrap();
        record.authority_revision = rev("2");
        assert!(codec.freeze_bootstrap(&record).is_err());
        let mut record = bootstrap();
        record.binding.meaning_digest = digest("other-domain");
        assert!(codec.freeze_bootstrap(&record).is_err());
        let mut metadata = AuthorityMetadata {
            revision: 1,
            bootstrap: codec.freeze_bootstrap(&bootstrap()).unwrap(),
        };
        metadata.bootstrap.physical_target_id = id("foreign-physical");
        assert!(codec.restore_bootstrap(&metadata).is_err());
    }
    #[test]
    fn admission_and_effect_ticket_bytes_restore_the_original_profile_and_attempt() {
        let codec = codec();
        let admission = admission();
        let encoded = codec.freeze_admission(&admission).unwrap();
        let restored = codec.restore_admission(&encoded.bytes).unwrap();
        assert_eq!(
            codec.freeze_admission(&restored).unwrap().bytes,
            encoded.bytes
        );
        let ticket = EffectTicket {
            target: admission.binding.target.clone(),
            admission,
            attempt: AttemptRef {
                run_id: id("run"),
                activation_id: id("activation"),
                effect_id: id("effect"),
                attempt_id: id("attempt"),
                session_generation: id("session"),
            },
            qualified_step: StandardScalars
                .step_path(vec![name("root"), name("step")])
                .unwrap(),
            unit_digest: digest("fixture/unit"),
            expected_effect_revision: ExpectedRevision::Absent,
            authority_proof: artifact("migra.data"),
        };
        let encoded = codec.freeze_ticket(&ticket).unwrap();
        let restored = codec.restore_ticket(&encoded.bytes).unwrap();
        assert_eq!(restored.attempt.attempt_id.as_str(), "attempt");
        assert_eq!(
            restored.target.profile.profile_id.as_str(),
            "original-profile"
        );
        assert_eq!(codec.freeze_ticket(&restored).unwrap().bytes, encoded.bytes);
        assert!(codec.restore_admission(&encoded.bytes).is_err());
    }
    #[test]
    fn source_budgets_and_artifact_domains_are_checked_before_json_projection() {
        let mut small = codec();
        small.limits.max_bytes.0 = "16".into();
        assert_eq!(
            small.freeze_bootstrap(&bootstrap()).err().unwrap().code,
            CodecErrorCode::ResourceLimit
        );
        let mut record = bootstrap();
        record.creation_receipt.digest = digest("foreign-artifact-domain");
        assert_eq!(
            codec().freeze_bootstrap(&record).err().unwrap().code,
            CodecErrorCode::InvalidValue
        );
    }
    fn archived_diagnostic(
        archive: &migra_contracts::diagnostic_archive::DiagnosticArchive,
    ) -> Diagnostics {
        use migra_contracts::diagnostics::{CodecDiagnosticSubject, DiagnosticCatalog};
        let catalog = DiagnosticCatalog::builtin().unwrap();
        let issued = catalog
            .codec_error(
                CodecErrorCode::DuplicateKey.into(),
                CodecDiagnosticSubject::UserRequest,
                migra_contracts::Phase::BeforeDispatch,
                catalog.input_facts(
                    migra_contracts::OpaqueId("original-invocation".into()),
                    migra_contracts::Program::Migra,
                    vec!["apply".into()],
                ),
            )
            .unwrap();
        archive.import(&issued.diagnostics).unwrap()
    }
    fn dispatch(diagnostics: Diagnostics) -> DispatchReport {
        let admission = admission();
        let attempt = AttemptRef {
            run_id: id("run"),
            activation_id: id("activation"),
            effect_id: id("effect"),
            attempt_id: id("attempt"),
            session_generation: id("session"),
        };
        DispatchReport {
            attempt: attempt.clone(),
            unit_digest: digest("fixture/unit"),
            stage: DispatchStage::Unknown,
            effect: EffectOutcome::Unknown { evidence: vec![] },
            changes: ChangeKnowledge::Unknown,
            output: OutputState::Unknown { evidence: vec![] },
            guard: GuardState::Unknown { evidence: vec![] },
            continuation: Continuation::ObserveOriginal,
            authority_revision: Some(rev("9")),
            effect_revision: Some(rev("3")),
            stamp: ObservationStamp {
                observed_at: admission.accepted_at,
                evidence: vec![],
            },
            diagnostics,
            recovery: RecoveryKey {
                target: admission.binding.target,
                request_id: id("request"),
                meaning_digest: digest("fixture/request-meaning"),
                plan: admission.binding.plan,
                attempt: Some(attempt),
                reservation: Some(ReservationRecovery {
                    request_id: id("reservation"),
                    meaning_digest: digest("fixture/reservation-meaning"),
                }),
            },
        }
    }
    #[test]
    fn unknown_dispatch_bytes_require_the_original_diagnostic_archive_and_reservation_domain() {
        let codec = codec();
        let archive = migra_contracts::diagnostic_archive::DiagnosticArchive::new(32, 1024 * 1024);
        let mut report = dispatch(archived_diagnostic(&archive));
        let export = |v: &Diagnostics| {
            archive
                .export(v)
                .map_err(|_| json::SemanticBridgeError::Unrepresentable)
        };
        let encoded = codec.freeze_dispatch(&report, &export).unwrap();
        let restored = codec
            .restore_dispatch(&encoded.bytes, &mut |v| archive.import(v))
            .unwrap();
        assert_eq!(
            codec.freeze_dispatch(&restored, &export).unwrap().bytes,
            encoded.bytes
        );
        assert_eq!(
            restored
                .recovery
                .reservation
                .as_ref()
                .unwrap()
                .meaning_digest
                .domain()
                .as_str(),
            "fixture/reservation-meaning"
        );
        assert!(codec.freeze_dispatch(&report, &|_| Ok(vec![])).is_err());
        assert!(
            codec
                .restore_dispatch(&encoded.bytes, &mut |_| Ok(vec![]))
                .is_err()
        );
        report.recovery.reservation.as_mut().unwrap().meaning_digest =
            digest("foreign-reservation");
        assert!(codec.freeze_dispatch(&report, &export).is_err());
    }
    #[test]
    fn committed_effect_with_unavailable_output_remains_a_recovery_observation() {
        let codec = codec();
        let archive = migra_contracts::diagnostic_archive::DiagnosticArchive::new(32, 1024 * 1024);
        let report = dispatch(archived_diagnostic(&archive));
        let observation = EffectObservation {
            attempt: report.attempt,
            effect: EffectOutcome::Committed {
                receipt: artifact("migra.data"),
            },
            changes: ChangeKnowledge::Complete,
            output: OutputState::Unavailable {
                diagnostics: report.diagnostics,
            },
            guard: GuardState::Lost { evidence: vec![] },
            authority_revision: Some(rev("9")),
            effect_revision: Some(rev("3")),
            coverage: Coverage {
                requested: vec![name("tables")],
                checked: vec![name("tables")],
                excluded: vec![],
                unsupported: vec![],
            },
            stamp: report.stamp,
            diagnostics: vec![],
        };
        let export = |v: &Diagnostics| {
            archive
                .export(v)
                .map_err(|_| json::SemanticBridgeError::Unrepresentable)
        };
        let encoded = codec.freeze_observation(&observation, &export).unwrap();
        let restored = codec
            .restore_observation(&encoded.bytes, &mut |v| archive.import(v))
            .unwrap();
        assert!(matches!(restored.effect, EffectOutcome::Committed { .. }));
        assert!(matches!(restored.output, OutputState::Unavailable { .. }));
        assert_eq!(
            codec.freeze_observation(&restored, &export).unwrap().bytes,
            encoded.bytes
        );
    }
    #[test]
    fn report_source_budget_rejection_happens_before_diagnostic_export() {
        let mut codec = codec();
        codec.limits.max_items.0 = "1".into();
        let archive = migra_contracts::diagnostic_archive::DiagnosticArchive::new(32, 1024 * 1024);
        let report = dispatch(archived_diagnostic(&archive));
        assert_eq!(
            codec
                .freeze_dispatch(&report, &|_| panic!(
                    "no report projection after budget exhaustion"
                ))
                .err()
                .unwrap()
                .code,
            CodecErrorCode::ResourceLimit
        );
    }
}
