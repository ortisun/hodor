//! JSON pointers (RFC 6901): how a failure names the member it is about,
//! and how a placeholder of a summary names the member it shows.

/// A place in a JSON document, by the member names and indexes that lead
/// to it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Pointer(Vec<String>);

impl Pointer {
    /// The whole document.
    pub(crate) const fn root() -> Self {
        Self(Vec::new())
    }

    /// Whether it is the whole document.
    pub(crate) fn is_root(&self) -> bool {
        self.0.is_empty()
    }

    /// The place one step further, at the member or index `segment`.
    #[must_use]
    pub(crate) fn child(&self, segment: &str) -> Self {
        let mut segments = self.0.clone();
        segments.push(segment.to_owned());
        Self(segments)
    }

    /// The pointer as RFC 6901 writes it: empty for the whole document,
    /// otherwise each segment after a `/`, `~` written `~0` and `/` `~1`.
    pub(crate) fn as_text(&self) -> String {
        let mut text = String::new();
        for segment in &self.0 {
            text.push('/');
            text.push_str(&segment.replace('~', "~0").replace('/', "~1"));
        }
        text
    }

    /// The segments of a pointer written as text, unescaped, or `None`
    /// when it is not a JSON pointer.
    pub(crate) fn segments(text: &str) -> Option<Vec<String>> {
        if text.is_empty() {
            return Some(Vec::new());
        }
        let rest = text.strip_prefix('/')?;
        rest.split('/').map(unescape_token).collect()
    }
}

/// A segment of a JSON pointer, unescaped: `~0` is `~` and `~1` is `/`;
/// any other `~` makes it no segment at all.
pub(crate) fn unescape_token(token: &str) -> Option<String> {
    let mut read = String::with_capacity(token.len());
    let mut characters = token.chars();
    while let Some(character) = characters.next() {
        if character == '~' {
            match characters.next() {
                Some('0') => read.push('~'),
                Some('1') => read.push('/'),
                _ => return None,
            }
        } else {
            read.push(character);
        }
    }
    Some(read)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pointer_escapes_and_reads_back_its_segments() {
        let pointer = Pointer::root().child("a/b").child("c~d").child("0");
        assert_eq!(pointer.as_text(), "/a~1b/c~0d/0");
        assert_eq!(
            Pointer::segments("/a~1b/c~0d/0"),
            Some(vec!["a/b".to_owned(), "c~d".to_owned(), "0".to_owned()])
        );
        assert_eq!(Pointer::root().as_text(), "");
        assert_eq!(Pointer::segments(""), Some(Vec::new()));
        assert_eq!(Pointer::segments("a"), None);
        assert_eq!(Pointer::segments("/a~2"), None);
        assert_eq!(Pointer::segments("/"), Some(vec![String::new()]));
    }
}
