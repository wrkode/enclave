//! Resolving an HTTP `Range` header against the size of the content.

#[derive(Debug, PartialEq, Eq)]
pub enum Range {
    /// No usable range was asked for, so the whole content is sent.
    Full,
    /// Inclusive byte positions.
    Partial {
        start: u64,
        end: u64,
    },
    Unsatisfiable,
}

/// Handles a single `bytes=` range. Anything else, including several ranges, is ignored,
/// which HTTP allows and which keeps responses to one body part.
pub fn resolve(header: Option<&str>, size: u64) -> Range {
    let Some(spec) = header.and_then(|h| h.trim().strip_prefix("bytes=")) else {
        return Range::Full;
    };
    if spec.contains(',') {
        return Range::Full;
    }
    let Some((first, last)) = spec.split_once('-') else {
        return Range::Full;
    };
    let (first, last) = (first.trim(), last.trim());

    if first.is_empty() {
        // `-N` asks for the last N bytes.
        return match last.parse::<u64>() {
            Ok(0) => Range::Unsatisfiable,
            Ok(_) if size == 0 => Range::Unsatisfiable,
            Ok(suffix) => Range::Partial {
                start: size.saturating_sub(suffix),
                end: size - 1,
            },
            Err(_) => Range::Full,
        };
    }
    let Ok(start) = first.parse::<u64>() else {
        return Range::Full;
    };
    let end = if last.is_empty() {
        None
    } else {
        match last.parse::<u64>() {
            Ok(end) if end >= start => Some(end),
            _ => return Range::Full,
        }
    };
    if start >= size {
        return Range::Unsatisfiable;
    }
    Range::Partial {
        start,
        end: end.map_or(size - 1, |end| end.min(size - 1)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn partial(start: u64, end: u64) -> Range {
        Range::Partial { start, end }
    }

    #[test]
    fn closed_open_and_suffix_ranges_resolve() {
        assert_eq!(resolve(Some("bytes=0-9"), 100), partial(0, 9));
        assert_eq!(resolve(Some("bytes=10-"), 100), partial(10, 99));
        assert_eq!(resolve(Some("bytes=-10"), 100), partial(90, 99));
        assert_eq!(resolve(Some("bytes=99-99"), 100), partial(99, 99));
    }

    #[test]
    fn ranges_are_clamped_to_the_content() {
        assert_eq!(resolve(Some("bytes=90-1000"), 100), partial(90, 99));
        assert_eq!(resolve(Some("bytes=-1000"), 100), partial(0, 99));
    }

    #[test]
    fn ranges_beyond_the_content_are_unsatisfiable() {
        assert_eq!(resolve(Some("bytes=100-"), 100), Range::Unsatisfiable);
        assert_eq!(resolve(Some("bytes=100-200"), 100), Range::Unsatisfiable);
        assert_eq!(resolve(Some("bytes=-0"), 100), Range::Unsatisfiable);
        assert_eq!(resolve(Some("bytes=0-"), 0), Range::Unsatisfiable);
        assert_eq!(resolve(Some("bytes=-5"), 0), Range::Unsatisfiable);
    }

    #[test]
    fn unusable_headers_fall_back_to_the_whole_content() {
        for header in [
            "bytes=0-1,5-6",
            "bytes=9-0",
            "bytes=a-b",
            "bytes=",
            "bytes=5",
            "items=0-1",
            "bytes=18446744073709551616-",
        ] {
            assert_eq!(resolve(Some(header), 100), Range::Full, "{header}");
        }
        assert_eq!(resolve(None, 100), Range::Full);
    }
}
