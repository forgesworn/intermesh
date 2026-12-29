use crate::error::Error;

/// Prepends `prefix` to `text`.
#[must_use]
pub fn format_prefixed(prefix: &str, text: &str) -> String {
    let mut out = String::with_capacity(prefix.len() + text.len());
    out.push_str(prefix);
    out.push_str(text);
    out
}

/// Splits `text` into UTF-8 chunks bounded by `max_bytes` and `max_chunks`.
///
/// If `text.len() <= max_bytes`, returns `[text]` unmodified without a chunk counter prefix.
/// Otherwise each chunk is prefixed with `[i/n] ` and guaranteed not to exceed `max_bytes`.
pub fn chunk_text(text: &str, max_bytes: usize, max_chunks: usize) -> Result<Vec<String>, Error> {
    if text.is_empty() {
        return Err(Error::TextEmpty);
    }
    if max_chunks == 0 {
        return Err(Error::ChunkLimitExceeded { count: 1, max: 0 });
    }
    if max_bytes == 0 {
        return Err(Error::ChunkMaxTooSmall { max_bytes });
    }
    if text.len() <= max_bytes {
        return Ok(vec![text.to_string()]);
    }
    if max_chunks == 1 {
        return Err(Error::ChunkLimitExceeded { count: 2, max: 1 });
    }

    let max_n_digits = decimal_digits(max_chunks);
    for n_digits in 1..=max_n_digits {
        let slices = split_with_assumed_digits(text, max_bytes, max_chunks, n_digits)?;
        let actual_digits = decimal_digits(slices.len());
        if actual_digits <= n_digits {
            let total = slices.len();
            let mut out = Vec::with_capacity(total);
            for (idx, slice) in slices.into_iter().enumerate() {
                out.push(format!("[{}/{}] {slice}", idx + 1, total));
            }
            return Ok(out);
        }
    }

    Err(Error::ChunkLimitExceeded {
        count: max_chunks + 1,
        max: max_chunks,
    })
}

fn split_with_assumed_digits(
    text: &str,
    max_bytes: usize,
    max_chunks: usize,
    n_digits: usize,
) -> Result<Vec<&str>, Error> {
    let mut slices = Vec::new();
    let mut rest = text;

    while !rest.is_empty() {
        let index = slices.len() + 1;
        if index > max_chunks {
            return Err(Error::ChunkLimitExceeded {
                count: index,
                max: max_chunks,
            });
        }
        // Prefix format: "[i/n] " -> '[' + digits(i) + '/' + n_digits + "] "
        let overhead = 1 + decimal_digits(index) + 1 + n_digits + 2;
        if overhead >= max_bytes {
            return Err(Error::ChunkMaxTooSmall { max_bytes });
        }
        let avail = max_bytes - overhead;

        let end = choose_split_point(rest, avail).ok_or(Error::ChunkMaxTooSmall { max_bytes })?;
        slices.push(&rest[..end]);
        rest = &rest[end..];
    }

    Ok(slices)
}

fn choose_split_point(rest: &str, avail: usize) -> Option<usize> {
    if rest.len() <= avail {
        return Some(rest.len());
    }

    let mut end = avail;
    while end > 0 && !rest.is_char_boundary(end) {
        end -= 1;
    }
    if end == 0 {
        return None;
    }

    // Prefer splitting after whitespace in the second half of the slice when available.
    let half = end / 2;
    if let Some(pos) = rest[..end].rfind(|c: char| c.is_ascii_whitespace()) {
        let after = pos + 1;
        if after > half && after <= end && rest.is_char_boundary(after) {
            return Some(after);
        }
    }

    Some(end)
}

fn decimal_digits(mut n: usize) -> usize {
    if n == 0 {
        return 1;
    }
    let mut digits = 0;
    while n > 0 {
        digits += 1;
        n /= 10;
    }
    digits
}
