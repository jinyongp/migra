//! Secret storage has no Debug, Clone, serialization or public byte accessor.
//! Lease policy must revalidate the exact recipient before the private borrow.
use migra_core::ErrorCode;
use zeroize::{Zeroize, Zeroizing};

/// Ownership begins at entry, including rejected inputs. Callers must protect
/// any earlier source buffers separately. Drop wipes this allocation; this does
/// not claim to wipe unrelated copies, provider storage, swap or process dumps.
/// ```compile_fail
/// fn log_secret(secret: migra_host::protected::ProtectedBytes) {
///     println!("{secret:?}");
/// }
/// ```
/// ```compile_fail
/// fn leak(secret: migra_host::protected::ProtectedBytes) -> Vec<u8> {
///     secret.as_bytes().to_vec()
/// }
/// ```
pub struct ProtectedBytes(Zeroizing<Vec<u8>>);
impl ProtectedBytes {
    pub fn new(bytes: Vec<u8>, maximum: u64) -> Result<Self, ErrorCode> {
        let bytes = Zeroizing::new(bytes);
        if maximum == 0 || bytes.len() as u64 > maximum {
            return Err(ErrorCode::BudgetExceeded);
        }
        Ok(Self(bytes))
    }
    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.0
    }
    pub(crate) fn erase(&mut self) {
        self.0.zeroize();
    }
}
