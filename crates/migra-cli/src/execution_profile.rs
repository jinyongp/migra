//! Execution profiles shipped with the CLI and the routing of a registered
//! connection to its database provider.
//!
//! The lock pins `(adapter_id, profile_id)` pairs; this table says which of
//! them the CLI implements natively and with which capabilities. A profile
//! becomes usable only when the release also lists it as a reader profile and
//! `migra lock update` enrolls it. Runs keep the profile frozen in their plan,
//! so removing an entry here never changes how an existing run recovers.
use migra_app::adoption::{self, AdoptionCapabilities, AdoptionRefusal, AdoptionUse};
use migra_contracts::{
    documents::{ConnectionDeclaration, ConnectionEndpoint},
    domain as d, execution as x,
    external_history::{MAPPED_TABLE, SQLX, WRANGLER_D1},
};

/// Native database provider behind a built-in profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Provider {
    Sqlite,
    D1,
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct BuiltinProfile {
    pub adapter_id: &'static str,
    pub profile_id: &'static str,
    /// `connections.adapter` names that select this provider.
    pub connection_adapters: &'static [&'static str],
    pub provider: Provider,
    /// Declared capabilities. Changing them changes the frozen descriptor, so
    /// an existing profile keeps its list and new behavior gets a new profile.
    pub capabilities: &'static [&'static str],
    /// The external format whose pending files the profile runs under
    /// `adoption.external_file`, through the `sqlite.migration.file`
    /// operation.
    pub external_file: Option<&'static str>,
}

/// The payload schema of `sqlite.migration.file` revision 1.
pub(crate) const MIGRATION_FILE_SCHEMA: &str =
    include_str!("../../migra-contracts/schemas/sqlite-migration-file-v1.schema.json");

pub(crate) const BUILTIN: [BuiltinProfile; 4] = [
    BuiltinProfile {
        adapter_id: "migra.sqlite",
        profile_id: "sqlite-local-v1",
        connection_adapters: &["sqlite", "migra.sqlite"],
        provider: Provider::Sqlite,
        capabilities: &[],
        external_file: None,
    },
    BuiltinProfile {
        adapter_id: "migra.d1",
        profile_id: "d1-rest-v1",
        connection_adapters: &["d1", "migra.d1"],
        provider: Provider::D1,
        capabilities: &[],
        external_file: None,
    },
    // v1 behavior plus schema observation and adoption of an existing file.
    BuiltinProfile {
        adapter_id: "migra.sqlite",
        profile_id: "sqlite-local-v2",
        connection_adapters: &["sqlite", "migra.sqlite"],
        provider: Provider::Sqlite,
        capabilities: &[adoption::OBSERVE, adoption::WRITE],
        external_file: None,
    },
    // v1 behavior plus schema observation and adoption of an existing
    // database, and the pending files of an adopted Wrangler binding.
    BuiltinProfile {
        adapter_id: "migra.d1",
        profile_id: "d1-rest-v2",
        connection_adapters: &["d1", "migra.d1"],
        provider: Provider::D1,
        capabilities: &[adoption::OBSERVE, adoption::WRITE],
        external_file: Some(WRANGLER_D1),
    },
];

/// `connections.adapter` names served by the native PostgreSQL provider, whose
/// profile comes from the registered connection policy.
const POSTGRES: [&str; 2] = ["postgresql", "migra.postgres"];

/// The profile that such a policy names in a released CLI.
pub(crate) const POSTGRES_TCP_V1: &str = "postgres-tcp-v1";
pub(crate) const POSTGRES_SCHEMA: &str = "postgresql.schema.transactional";

/// What `migra lock update` pins for one native profile. The descriptor built
/// from it is frozen once a release lists the profile.
pub(crate) struct Enrollment {
    pub adapter_id: &'static str,
    pub profile_id: &'static str,
    pub capabilities: Vec<x::CapabilityDeclaration>,
    /// Operation types at revision 1, in descriptor order.
    pub operations: Vec<&'static str>,
}

pub(crate) fn enrollments() -> impl Iterator<Item = Enrollment> {
    BUILTIN
        .iter()
        .map(|entry| {
            let mut operations = vec![migra_sqlite_schema::OPERATION];
            if entry.external_file.is_some() {
                operations.push(migra_sqlite_schema::external_file::OPERATION);
            }
            Enrollment {
                adapter_id: entry.adapter_id,
                profile_id: entry.profile_id,
                capabilities: entry.declarations(),
                operations,
            }
        })
        .chain([Enrollment {
            adapter_id: migra_adapter_postgres::PLANNED_POSTGRES_PROFILE.adapter_id,
            profile_id: POSTGRES_TCP_V1,
            capabilities: vec![],
            operations: vec![POSTGRES_SCHEMA, migra_contracts::postgres::MIGRATION_FILES],
        }])
}

impl BuiltinProfile {
    pub(crate) fn declarations(&self) -> Vec<x::CapabilityDeclaration> {
        let declared = |name: &str, constraints| x::CapabilityDeclaration {
            name: x::RegistryKey(name.into()),
            declared: true,
            conformance: x::ConformanceDeclaration::NotRun,
            constraints,
        };
        let mut out: Vec<_> = self
            .capabilities
            .iter()
            .map(|name| declared(name, None))
            .collect();
        // The format is the source type at revision 1; the digest names the
        // payload rules its files run under.
        if let Some(source) = self.external_file {
            out.push(declared(
                adoption::EXTERNAL_FILE,
                Some(migra_contracts::SchemaRef {
                    id: source.into(),
                    revision: 1,
                    digest: migra_contracts::codec::sha256(MIGRATION_FILE_SCHEMA.as_bytes()),
                }),
            ));
        }
        out
    }

    pub(crate) fn adoption(&self) -> AdoptionCapabilities {
        AdoptionCapabilities::from_declarations(&self.declarations()).unwrap_or_default()
    }

    /// Source types of the live ledgers this CLI reads through the profile,
    /// each at format revision 1.
    pub(crate) fn history_sources(&self) -> &'static [&'static str] {
        if !self.capabilities.contains(&adoption::OBSERVE) {
            return &[];
        }
        match self.provider {
            Provider::Sqlite => &[MAPPED_TABLE, SQLX],
            Provider::D1 => &[MAPPED_TABLE, WRANGLER_D1],
        }
    }
}

/// The built-in entry for a pinned profile.
pub(crate) fn builtin(profile: &d::FixedRuntimeProfileRef) -> Option<&'static BuiltinProfile> {
    BUILTIN.iter().find(|entry| {
        entry.adapter_id == profile.adapter_id.0 && entry.profile_id == profile.profile_id.0
    })
}

/// Which provider handles a registered connection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Route {
    /// A native atomic provider. `None` means the adapter is native but the
    /// endpoint names no built-in profile; admission denies it.
    Atomic(Option<&'static BuiltinProfile>),
    Postgres,
    /// A locked stdio adapter.
    Stdio,
}

pub(crate) fn route(connection: &ConnectionDeclaration) -> Route {
    let adapter = connection.adapter.0.as_str();
    if POSTGRES.contains(&adapter) {
        return Route::Postgres;
    }
    let mut candidates = BUILTIN
        .iter()
        .filter(|entry| entry.connection_adapters.contains(&adapter))
        .peekable();
    if candidates.peek().is_none() {
        return Route::Stdio;
    }
    let profile_ref = match &connection.endpoint {
        ConnectionEndpoint::LocalDatabase { profile_ref, .. }
        | ConnectionEndpoint::Registered { profile_ref, .. } => Some(profile_ref.0.as_str()),
        ConnectionEndpoint::TcpDatabase { .. } => None,
    };
    Route::Atomic(candidates.find(|entry| Some(entry.profile_id) == profile_ref))
}

impl Route {
    pub(crate) fn is_atomic(self) -> bool {
        matches!(self, Self::Atomic(_))
    }
}

/// Refuse an adoption step the profile has not declared, before any provider
/// request is built.
pub(crate) fn require(
    capabilities: &AdoptionCapabilities,
    step: AdoptionUse,
) -> Result<(), AdoptionRefusal> {
    let granted = match step {
        AdoptionUse::Status | AdoptionUse::Plan => capabilities.observe,
        AdoptionUse::Apply | AdoptionUse::Recover | AdoptionUse::CompatibleWrite => {
            capabilities.write
        }
        AdoptionUse::ExternalFile => !capabilities.external_file.is_empty(),
    };
    if granted {
        Ok(())
    } else {
        Err(AdoptionRefusal::MissingCapability(step.capability()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn connection(adapter: &str, endpoint: Value) -> ConnectionDeclaration {
        serde_json::from_value(json!({
            "id":"db","adapter":adapter,"endpoint":endpoint,"credential":{"kind":"none"}
        }))
        .unwrap()
    }

    fn local(profile: &str) -> Value {
        json!({"kind":"local_database","path":"db.sqlite","profile_ref":profile})
    }

    #[test]
    fn routes_follow_adapter_and_endpoint_profile() {
        let sqlite = Route::Atomic(Some(&BUILTIN[0]));
        assert_eq!(
            route(&connection("sqlite", local("sqlite-local-v1"))),
            sqlite
        );
        assert_eq!(
            route(&connection("migra.sqlite", local("sqlite-local-v1"))),
            sqlite
        );
        assert_eq!(
            route(&connection("sqlite", local("sqlite-other"))),
            Route::Atomic(None)
        );
        let registered = json!({"kind":"registered","profile_ref":"d1-rest-v1",
            "payload":{"file":"d1.json","bindings":{}}});
        assert_eq!(
            route(&connection("d1", registered)),
            Route::Atomic(Some(&BUILTIN[1]))
        );
        let tcp = json!({"kind":"tcp_database","host":"localhost","port":5432,"database":"app",
            "user":"app","tls":{"kind":"verify_full","trust_ref":"ca"}});
        assert_eq!(route(&connection("postgresql", tcp)), Route::Postgres);
        assert_eq!(
            route(&connection("vendor.db", local("stdio-fixture"))),
            Route::Stdio
        );
    }

    #[test]
    fn builtin_profiles_declare_valid_capabilities() {
        for entry in &BUILTIN {
            AdoptionCapabilities::from_declarations(&entry.declarations()).unwrap();
            // Built-in declarations carry no constraints yet.
            assert!(!entry.capabilities.contains(&adoption::EXTERNAL_FILE));
        }
        let v1 = BUILTIN[0].adoption();
        assert_eq!(
            require(&v1, AdoptionUse::Plan).map_err(AdoptionRefusal::code),
            Err("adoption.observe")
        );
        assert_eq!(
            require(&v1, AdoptionUse::Apply).map_err(AdoptionRefusal::code),
            Err("adoption.write")
        );
    }

    #[test]
    fn builtin_profiles_name_the_ledgers_they_read() {
        let sources = BUILTIN
            .iter()
            .map(|entry| (entry.profile_id, entry.history_sources()))
            .collect::<Vec<_>>();
        assert_eq!(
            sources,
            [
                ("sqlite-local-v1", &[] as &[&str]),
                ("d1-rest-v1", &[]),
                ("sqlite-local-v2", &["mapped.table", "sqlx"]),
                ("d1-rest-v2", &["mapped.table", "wrangler.d1"]),
            ]
        );
    }
}
