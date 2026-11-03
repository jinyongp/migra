use super::*;

/// The shared scalar rules, independent of any wire format or database.
#[derive(Clone, Copy, Debug, Default)]
pub struct StandardScalars;

fn invalid(message: &str) -> DomainViolation {
    DomainViolation {
        code: DomainViolationCode::InvalidShape,
        diagnostics: vec![Diagnostic {
            code: Name("migra.input.invalid_value".into()),
            severity: Severity::Error,
            message: message.into(),
            path: Location::None,
            related: Vec::new(),
            redacted_details: BTreeMap::new(),
        }],
    }
}

fn opaque(raw: &str) -> bool {
    !raw.is_empty() && !raw.chars().any(char::is_control)
}

impl ScalarSemantics for StandardScalars {
    fn identity<Tag>(&self, raw: String) -> Result<Id<Tag>, DomainViolation> {
        if !opaque(&raw) {
            return Err(invalid(
                "An identity must be nonempty and contain no control characters.",
            ));
        }
        Ok(Id {
            value: raw,
            tag: PhantomData,
        })
    }

    fn name(&self, raw: String) -> Result<Name, DomainViolation> {
        if raw.is_empty() || raw.contains('\0') {
            return Err(invalid("A name must be nonempty and contain no NUL."));
        }
        Ok(Name(raw))
    }

    fn revision(&self, raw: String) -> Result<Revision, DomainViolation> {
        if !opaque(&raw) {
            return Err(invalid(
                "A revision must be nonempty and contain no control characters.",
            ));
        }
        Ok(Revision(raw))
    }

    fn timestamp(&self, raw: String) -> Result<Timestamp, DomainViolation> {
        if !utc_timestamp(&raw) {
            return Err(invalid(
                "A timestamp must be a valid UTC date and time ending in Z.",
            ));
        }
        Ok(Timestamp(raw))
    }

    fn pointer(&self, raw: String) -> Result<JsonPointer, DomainViolation> {
        if !raw.is_empty() && !raw.starts_with('/') {
            return Err(invalid("A JSON pointer must be empty or begin with /."));
        }
        let mut chars = raw.chars();
        while let Some(ch) = chars.next() {
            if ch == '~' && !matches!(chars.next(), Some('0' | '1')) {
                return Err(invalid("A JSON pointer escape must be ~0 or ~1."));
            }
        }
        Ok(JsonPointer(raw))
    }

    fn virtual_path(&self, raw: String) -> Result<VirtualPath, DomainViolation> {
        let bytes = raw.as_bytes();
        let drive = bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':';
        if drive
            || raw.contains(['\\', '\0'])
            || raw.split('/').any(|part| matches!(part, "" | "." | ".."))
        {
            return Err(invalid(
                "A source path must be relative with no empty, . or .. segment.",
            ));
        }
        Ok(VirtualPath(raw))
    }

    fn positive_int(&self, raw: u32) -> Result<PositiveInt, DomainViolation> {
        if raw == 0 {
            return Err(invalid("The value must be positive."));
        }
        Ok(PositiveInt(raw))
    }

    fn safe_int(&self, raw: i64) -> Result<SafeInt, DomainViolation> {
        if !(-9_007_199_254_740_991..=9_007_199_254_740_991).contains(&raw) {
            return Err(invalid("The integer exceeds the exact JSON integer range."));
        }
        Ok(SafeInt(raw))
    }

    fn step_path(&self, raw: Vec<Name>) -> Result<StepPath, DomainViolation> {
        if raw.is_empty() {
            return Err(invalid("A step path must contain at least one name."));
        }
        Ok(StepPath(raw))
    }

    fn digest(
        &self,
        domain: Name,
        algorithm: DigestAlgorithm,
        raw: [u8; 32],
    ) -> Result<Digest, DomainViolation> {
        Ok(Digest {
            domain,
            algorithm,
            bytes: raw,
        })
    }
}

// Fixed UTC syntax is intentional: offsets must not create alternate spellings
// for the same instant. Calendar validation prevents shape-only timestamps.
fn utc_timestamp(raw: &str) -> bool {
    let b = raw.as_bytes();
    if b.len() < 20
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
        || b.last() != Some(&b'Z')
    {
        return false;
    }
    let number = |range: std::ops::Range<usize>| -> Option<u32> {
        let bytes = &b[range];
        if !bytes.iter().all(u8::is_ascii_digit) {
            return None;
        }
        Some(bytes.iter().fold(0, |n, d| n * 10 + u32::from(d - b'0')))
    };
    let (Some(year), Some(month), Some(day), Some(hour), Some(minute), Some(second)) = (
        number(0..4),
        number(5..7),
        number(8..10),
        number(11..13),
        number(14..16),
        number(17..19),
    ) else {
        return false;
    };
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return false,
    };
    day >= 1
        && day <= days
        && hour <= 23
        && minute <= 59
        && second <= 59
        && (b.len() == 20
            || (b.len() >= 22
                && b[19] == b'.'
                && b[20..b.len() - 1].iter().all(u8::is_ascii_digit)))
}

impl<Tag> Id<Tag> {
    pub fn as_str(&self) -> &str {
        &self.value
    }
}
impl Name {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
impl Revision {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
impl Timestamp {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
impl JsonPointer {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
impl VirtualPath {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
impl PositiveInt {
    pub fn get(&self) -> u32 {
        self.0
    }
}
impl SafeInt {
    pub fn get(&self) -> i64 {
        self.0
    }
}
impl StepPath {
    pub fn segments(&self) -> &[Name] {
        &self.0
    }
}
impl Digest {
    pub fn domain(&self) -> &Name {
        &self.domain
    }
    pub fn algorithm(&self) -> DigestAlgorithm {
        self.algorithm
    }
    pub fn bytes(&self) -> &[u8; 32] {
        &self.bytes
    }
}
impl<T> Validated<T> {
    pub(crate) fn checked(value: T) -> Self {
        Self(value)
    }

    pub fn get(&self) -> &T {
        &self.0
    }
    pub fn into_inner(self) -> T {
        self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arbitrary_names_are_preserved_but_identities_reject_controls() {
        let s = StandardScalars;
        for value in ["preview/customer α", "지역 A", "a\nb"] {
            assert_eq!(s.name(value.into()).unwrap().as_str(), value);
        }
        for value in ["", "a\0b", "a\nb", "a\u{85}b"] {
            assert!(s.identity::<identity::Run>(value.into()).is_err());
            assert!(s.revision(value.into()).is_err());
        }
        assert!(s.name("a\0b".into()).is_err());
    }

    #[test]
    fn paths_cannot_escape_and_pointers_require_valid_escapes() {
        let s = StandardScalars;
        for value in ["", "/a", "C:a", "a\\b", "a/../b", "a/./b", "a//b", "a/"] {
            assert!(s.virtual_path(value.into()).is_err(), "{value}");
        }
        for value in ["changes/α.sql", "..hidden/x"] {
            assert!(s.virtual_path(value.into()).is_ok());
        }
        for value in ["", "/a~0b/~1", "/"] {
            assert!(s.pointer(value.into()).is_ok());
        }
        for value in ["a", "/~", "/~2", "/a~01~"] {
            assert!(s.pointer(value.into()).is_err());
        }
    }

    #[test]
    fn calendar_and_numeric_boundaries_are_checked() {
        let s = StandardScalars;
        for value in ["2024-02-29T23:59:59Z", "2000-02-29T00:00:00.001Z"] {
            assert!(s.timestamp(value.into()).is_ok());
        }
        for value in [
            "1900-02-29T00:00:00Z",
            "2025-04-31T00:00:00Z",
            "2024-01-01T24:00:00Z",
            "2024-01-01T00:00:00.Z",
            "2024-01-01T00:00:00+00:00",
        ] {
            assert!(s.timestamp(value.into()).is_err(), "{value}");
        }
        assert!(s.positive_int(0).is_err());
        assert!(s.positive_int(1).is_ok());
        assert!(s.safe_int(9_007_199_254_740_991).is_ok());
        assert!(s.safe_int(-9_007_199_254_740_992).is_err());
        assert!(s.safe_int(i64::MAX).is_err());
        assert!(s.step_path(vec![]).is_err());
    }
}
