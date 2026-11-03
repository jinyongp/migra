//! Positive caller wiring only. No schema validator, attestation backend or
//! semantic implementation is installed or executed by these checks.
use migra_app::PortError;
use migra_authoring::{SchemaValidationProvider, SchemaValidationRequest};
use migra_core::{
    ArtifactRef, DomainSemantics, DomainViolation, LockSnapshot, RecipeIr,
    SchemaValidationAttestation, SquashManifest, SquashSemantics, Validated, ValidationProof,
    ValidationProofClaims,
};

enum ChainError {
    Validator(PortError),
    Domain(DomainViolation),
}

struct Inputs {
    lock_request: SchemaValidationRequest,
    recipe_request: SchemaValidationRequest,
    squash_request: SchemaValidationRequest,
    lock: LockSnapshot,
    recipe: RecipeIr,
    squash: SquashManifest,
    originals: Vec<ArtifactRef>,
}

#[test]
fn a_trusted_validator_can_supply_the_actual_proof_type_needed_by_core_consumers() {
    #[expect(
        dead_code,
        reason = "compile a caller without inventing a schema-validator implementation"
    )]
    fn consumer<V: SchemaValidationProvider>(
        validator: &V,
        semantics: &dyn DomainSemantics,
        squash_semantics: &dyn SquashSemantics,
        input: Inputs,
    ) -> Result<Validated<SquashManifest>, ChainError> {
        let lock_result = validator
            .validate(input.lock_request)
            .map_err(ChainError::Validator)?;
        let lock_proof: ValidationProof = Box::new(lock_result.proof);
        let lock = semantics
            .validate_lock_projection(input.lock, vec![lock_proof])
            .map_err(ChainError::Domain)?;

        let recipe_result = validator
            .validate(input.recipe_request)
            .map_err(ChainError::Validator)?;
        let recipe_proof: ValidationProof = Box::new(recipe_result.proof);
        let _recipe = semantics
            .validate_recipe(input.recipe, &lock, vec![recipe_proof])
            .map_err(ChainError::Domain)?;

        let squash_result = validator
            .validate(input.squash_request)
            .map_err(ChainError::Validator)?;
        let squash_proof: ValidationProof = Box::new(squash_result.proof);
        squash_semantics
            .validate_squash(input.squash, input.originals, vec![squash_proof])
            .map_err(ChainError::Domain)
    }
    // A future caller retains each original error family across the chain.
    let _: fn(ChainError) = |error| match error {
        ChainError::Validator(error) => drop(error),
        ChainError::Domain(error) => drop(error),
    };
}

#[test]
fn claims_are_borrowed_and_backend_proofs_remain_owned_non_wire_capabilities() {
    fn consume(proof: ValidationProof) {
        let claims: ValidationProofClaims<'_> = proof.claims();
        let _: &migra_core::SchemaRef = claims.schema;
        let _: &ArtifactRef = claims.subject;
        let _: &migra_core::PinnedComponent = claims.validator;
        let _: &ArtifactRef = claims.report;
    }
    let _: fn(ValidationProof) = consume;
    fn shared<T: Send + Sync + ?Sized>() {}
    shared::<dyn SchemaValidationAttestation>();
}
