use anyhow::{Result, ensure};

pub fn suggest(password: &str, unknown: usize) -> Result<(String, u64)> {
    ensure!(
        unknown <= password.len(),
        "Unknown suffix exceeds the password length"
    );
    let boundary = password.len() - unknown;
    ensure!(
        password.is_char_boundary(boundary),
        "Unknown suffix cuts a UTF-8 character; select a whole character boundary in bytes"
    );
    let (prefix, suffix) = password.split_at(boundary);
    let upper_hex = password
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b));
    let lower_hex = password
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    let mut mask = prefix.replace('?', "??");
    let mut count = 1_u64;
    for byte in suffix.bytes() {
        let (token, size) = if upper_hex {
            ("?H", 16)
        } else if lower_hex {
            ("?h", 16)
        } else if byte.is_ascii_digit() {
            ("?d", 10)
        } else if byte.is_ascii_lowercase() {
            ("?l", 26)
        } else if byte.is_ascii_uppercase() {
            ("?u", 26)
        } else if byte.is_ascii() {
            ("?s", 33)
        } else {
            ("?b", 256)
        };
        mask.push_str(token);
        count = count
            .checked_mul(size)
            .ok_or_else(|| anyhow::anyhow!("Suggested mask exceeds 64-bit candidate indexing"))?;
    }
    Ok((mask, count))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_suffix_is_byte_based_and_boundaries_are_checked() {
        assert_eq!(
            suggest("passwordą", 2).unwrap(),
            ("password?b?b".into(), 65536)
        );
        assert!(
            suggest("passwordą", 1)
                .unwrap_err()
                .to_string()
                .contains("UTF-8")
        );
        assert_eq!(suggest("ąžuolas1", 0).unwrap(), ("ąžuolas1".into(), 1));
    }

    #[test]
    fn literal_question_marks_and_count_overflow_are_explicit() {
        assert_eq!(suggest("password?", 0).unwrap(), ("password??".into(), 1));
        assert!(suggest("passwordąąąą", 8).is_err());
    }
}
