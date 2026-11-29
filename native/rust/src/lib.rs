//! Optional Rust helpers: string similarity for domain lookalike analysis and
//! the embedded signature scan (`signatures`) and typosquatting candidates
//! (`typosquat`).
//!
//! The exported functions are pure and allocation-bounded. They never resolve
//! DNS, open files, touch the network or execute input.
//!
//! The two similarity helpers operate on **ASCII bytes only** (DNS names are
//! ASCII, punycode included). Non-ASCII input is rejected explicitly instead
//! of being folded byte by byte: that would silently disagree with the
//! Unicode-aware Python reference. A rejected input is reported to the caller,
//! which can then use the fallback.

use core::slice;

pub mod signatures;
pub mod typosquat;

/// Maximum DNS name length accepted by the similarity helpers. The Python
/// fallback applies the same bound before comparing strings.
pub const MAX_DOMAIN_BYTES: usize = 253;
const ABI_VERSION: u32 = 1;

#[inline]
fn fold(byte: u8) -> u8 {
    if byte.is_ascii_uppercase() {
        byte + 32
    } else {
        byte
    }
}

/// Borrow a bounded, ASCII-only input.
///
/// Returns `None` for an oversized length, a null pointer with a non-empty
/// length, or any non-ASCII byte. An empty input is valid even with a null
/// pointer, since no byte is read.
#[inline]
fn ascii_at(pointer: *const u8, length: usize) -> Option<&'static [u8]> {
    if length > MAX_DOMAIN_BYTES {
        return None;
    }
    if length == 0 {
        return Some(&[]);
    }
    if pointer.is_null() {
        return None;
    }
    // SAFETY: the caller promises a readable buffer of `length` bytes. The
    // function only reads for the duration of the call and copies no pointers.
    let bytes = unsafe { slice::from_raw_parts(pointer, length) };
    if bytes.iter().any(|byte| !byte.is_ascii()) {
        return None;
    }
    Some(bytes)
}

/// Optimal-string-alignment Damerau-Levenshtein distance over ASCII bytes.
///
/// Returns the distance, or `max_distance + 1` when it is certainly larger
/// than the requested bound. Returns -1 for null pointers, inputs longer
/// than [`MAX_DOMAIN_BYTES`], or non-ASCII bytes; callers can then use the
/// Python fallback, which handles Unicode.
#[no_mangle]
pub extern "C" fn gi_domain_distance(
    left: *const u8,
    left_length: usize,
    right: *const u8,
    right_length: usize,
    max_distance: u32,
) -> i32 {
    let left = match ascii_at(left, left_length) {
        Some(value) => value,
        None => return -1,
    };
    let right = match ascii_at(right, right_length) {
        Some(value) => value,
        None => return -1,
    };
    // Distances cannot exceed MAX_DOMAIN_BYTES, so any larger bound behaves
    // exactly like MAX_DOMAIN_BYTES and the early exit can never fire.
    let max_distance = max_distance.min(MAX_DOMAIN_BYTES as u32) as usize;
    if left.len().abs_diff(right.len()) > max_distance {
        return (max_distance + 1) as i32;
    }
    if left == right {
        return 0;
    }
    if left.is_empty() {
        return right.len() as i32;
    }
    if right.is_empty() {
        return left.len() as i32;
    }

    let width = right.len() + 1;
    let mut previous_previous = vec![0u32; width];
    let mut previous = vec![0u32; width];
    let mut current = vec![0u32; width];
    for column in 0..width {
        previous[column] = column as u32;
    }

    for row in 1..=left.len() {
        current[0] = row as u32;
        let mut row_minimum = current[0];
        for column in 1..=right.len() {
            let substitution = if fold(left[row - 1]) == fold(right[column - 1]) {
                0
            } else {
                1
            };
            let mut value = (previous[column] + 1)
                .min(current[column - 1] + 1)
                .min(previous[column - 1] + substitution);
            if row > 1
                && column > 1
                && fold(left[row - 1]) == fold(right[column - 2])
                && fold(left[row - 2]) == fold(right[column - 1])
            {
                value = value.min(previous_previous[column - 2] + 1);
            }
            current[column] = value;
            row_minimum = row_minimum.min(value);
        }
        if row_minimum as usize > max_distance {
            return (max_distance + 1) as i32;
        }
        core::mem::swap(&mut previous_previous, &mut previous);
        core::mem::swap(&mut previous, &mut current);
    }
    previous[right.len()] as i32
}

/// Writes a bounded skeleton that folds common digit substitutions and removes
/// hyphens. This is a comparison aid, not a claim that two domains are related.
///
/// Returns the skeleton length, -1 for null pointers, oversized or non-ASCII
/// input, or -2 when the output buffer is too small. The capacity is checked
/// before writing, so a -2 leaves the output buffer untouched.
#[no_mangle]
pub extern "C" fn gi_domain_skeleton(
    input: *const u8,
    input_length: usize,
    output: *mut u8,
    output_capacity: usize,
) -> i32 {
    let input = match ascii_at(input, input_length) {
        Some(value) => value,
        None => return -1,
    };
    if output.is_null() || output_capacity == 0 {
        return -1;
    }
    // Hyphens are the only characters removed; folding is one-to-one, so the
    // required size is known up front and no partial output can be written.
    let needed = input.iter().filter(|&&byte| byte != b'-').count();
    if needed > output_capacity {
        return -2;
    }
    let mut written = 0usize;
    for &raw in input {
        if raw == b'-' {
            continue;
        }
        let folded = match fold(raw) {
            b'0' => b'o',
            b'1' => b'l',
            b'3' => b'e',
            b'4' => b'a',
            b'5' => b's',
            b'7' => b't',
            b'9' => b'g',
            other => other,
        };
        // SAFETY: `output` is non-null and `written < needed <= output_capacity`.
        unsafe {
            *output.add(written) = folded;
        }
        written += 1;
    }
    written as i32
}

#[no_mangle]
pub extern "C" fn gi_rust_abi_version() -> u32 {
    ABI_VERSION
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distance_handles_typos_and_transpositions() {
        assert_eq!(gi_domain_distance(b"paypal".as_ptr(), 6, b"paypa1".as_ptr(), 6, 2), 1);
        assert_eq!(gi_domain_distance(b"google".as_ptr(), 6, b"googel".as_ptr(), 6, 2), 1);
        assert_eq!(gi_domain_distance(b"example".as_ptr(), 7, b"example".as_ptr(), 7, 0), 0);
        assert_eq!(gi_domain_distance(b"a".as_ptr(), 1, b"abcdef".as_ptr(), 6, 2), 3);
    }

    #[test]
    fn skeleton_folds_digits_and_hyphens() {
        let mut output = [0u8; 32];
        let length = gi_domain_skeleton(b"pay-pa1.com".as_ptr(), 11, output.as_mut_ptr(), output.len());
        assert_eq!(&output[..length as usize], b"paypal.com");
    }

    #[test]
    fn distance_matches_python_boundary_cases() {
        // Same vectors as native.python_domain_distance / python_domain_skeleton.
        let cases: &[(&[u8], &[u8], u32, i32)] = &[
            (b"", b"", 0, 0),
            (b"", b"abc", 3, 3),
            (b"", b"abcd", 3, 4),
            (b"ABC", b"abc", 0, 0),
            (b"abcdef", b"abcdef", 0, 0),
            (b"abcdef", b"abqdef", 0, 1),
            (b"abcd", b"abdc", 1, 1),
            (b"abcdef", b"badcfe", 6, 3),
        ];
        for &(left, right, bound, expected) in cases {
            assert_eq!(
                gi_domain_distance(left.as_ptr(), left.len(), right.as_ptr(), right.len(), bound),
                expected,
                "{left:?} vs {right:?}",
            );
        }
    }

    #[test]
    fn similarity_rejects_malformed_inputs() {
        let probe = b"example.com";
        let oversized = vec![b'a'; MAX_DOMAIN_BYTES + 1];
        let non_ascii = b"caf\xc3\xa9";
        assert_eq!(
            gi_domain_distance(oversized.as_ptr(), oversized.len(), probe.as_ptr(), probe.len(), 2),
            -1,
        );
        assert_eq!(
            gi_domain_distance(probe.as_ptr(), probe.len(), non_ascii.as_ptr(), non_ascii.len(), 2),
            -1,
        );
        assert_eq!(
            gi_domain_distance(core::ptr::null(), 1, probe.as_ptr(), probe.len(), 2),
            -1,
        );
        let mut output = [0u8; 32];
        assert_eq!(gi_domain_skeleton(non_ascii.as_ptr(), non_ascii.len(), output.as_mut_ptr(), output.len()), -1);
        assert_eq!(gi_domain_skeleton(probe.as_ptr(), probe.len(), core::ptr::null_mut(), output.len()), -1);
        assert_eq!(gi_domain_skeleton(probe.as_ptr(), probe.len(), output.as_mut_ptr(), 0), -1);
    }

    #[test]
    fn skeleton_checks_capacity_before_writing() {
        let mut output = [0xA5u8; 32];
        // "pay-pa1.com" needs 10 bytes; a smaller buffer must stay untouched.
        assert_eq!(gi_domain_skeleton(b"pay-pa1.com".as_ptr(), 11, output.as_mut_ptr(), 9), -2);
        assert!(output.iter().all(|&byte| byte == 0xA5));
    }
}
