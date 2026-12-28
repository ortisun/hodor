//! The template language: a subject of one line of text, and a body in a
//! small part of CommonMark, both with placeholders written `{{name}}`.
//!
//! A template is read once, into blocks and inlines, before any value is
//! put in: a value then takes its placeholder's place as text and is never
//! read as Markdown or HTML. Everything outside the small part is refused,
//! naming its line. See `docs/architecture/contexts/notification.md`, "The
//! template language", and Decision 0132.

use hodor_kernel::DomainError;

/// The longest subject, in characters, before values are put in.
pub const LONGEST_SUBJECT: usize = 200;
/// The longest body, in characters, before values are put in.
pub const LONGEST_BODY: usize = 10_000;
/// The most links a body holds.
pub const MOST_LINKS: usize = 5;

/// The variable that holds a message's link, the only destination a link
/// may have.
pub(crate) const LINK: &str = "link";
/// The variable that holds a code to sign in with.
pub(crate) const CODE: &str = "code";

/// A piece of a line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Inline {
    /// Text, as written, its escapes read.
    Text(String),
    /// A placeholder: the name of a variable.
    Placeholder(String),
    /// `*words*`.
    Emphasis(Vec<Inline>),
    /// `**words**`.
    Strong(Vec<Inline>),
    /// `[words]({{link}})`: the words of a link to the message's link.
    Link(Vec<Inline>),
    /// The end of a line inside a paragraph, a heading's excepted.
    LineBreak,
}

/// A block of the body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Block {
    /// Lines of text.
    Paragraph(Vec<Inline>),
    /// A paragraph that holds only a link.
    Button(Vec<Inline>),
    /// `# Words` (1) or `## Words` (2).
    Heading(u8, Vec<Inline>),
    /// Lines that start with `- `.
    Bullets(Vec<Vec<Inline>>),
    /// Lines that start with a number and a dot, from the first number.
    Numbered(u32, Vec<Vec<Inline>>),
}

/// A subject and a body read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedTemplate {
    /// The subject: text and placeholders only.
    pub subject: Vec<Inline>,
    /// The body's blocks.
    pub body: Vec<Block>,
}

impl ParsedTemplate {
    /// Every variable the subject and the body name, in order: each
    /// placeholder, and `link` for each link.
    #[must_use]
    pub fn placeholders(&self) -> Vec<&str> {
        let mut found = Vec::new();
        collect(&self.subject, &mut found);
        for block in &self.body {
            match block {
                Block::Paragraph(inlines) | Block::Button(inlines) | Block::Heading(_, inlines) => {
                    collect(inlines, &mut found);
                }
                Block::Bullets(items) | Block::Numbered(_, items) => {
                    for item in items {
                        collect(item, &mut found);
                    }
                }
            }
        }
        found
    }
}

fn collect<'a>(inlines: &'a [Inline], found: &mut Vec<&'a str>) {
    for inline in inlines {
        match inline {
            Inline::Placeholder(name) => found.push(name),
            Inline::Link(inner) => {
                found.push(LINK);
                collect(inner, found);
            }
            Inline::Emphasis(inner) | Inline::Strong(inner) => collect(inner, found),
            Inline::Text(_) | Inline::LineBreak => {}
        }
    }
}

fn invalid(message: String) -> DomainError {
    DomainError::invalid("notification.template_invalid", message)
}

fn on_line(line: usize, what: &str) -> DomainError {
    invalid(format!("line {line} of the body: {what}"))
}

fn in_subject(what: &str) -> DomainError {
    invalid(format!("the subject: {what}"))
}

/// Text that mail clients turn into a link.
fn link_making(text: &str) -> Option<&'static str> {
    let lower = text.to_lowercase();
    ["://", "www.", "mailto:"]
        .into_iter()
        .find(|mark| lower.contains(mark))
}

/// Reads a subject and a body. Nothing is said yet of which variables they
/// name: see [`check_variables`](crate::domain::template::Template::check).
///
/// # Errors
///
/// Returns `notification.template_invalid`, naming the line and what was
/// found, for anything outside the template language; and
/// `notification.template_variable_required` for `link` anywhere but the
/// destination of a link, or `link` or `code` in the subject.
pub(crate) fn parse(subject: &str, body: &str) -> Result<ParsedTemplate, DomainError> {
    let subject = parse_subject(subject)?;
    let body = parse_body(body)?;
    Ok(ParsedTemplate { subject, body })
}

fn parse_subject(subject: &str) -> Result<Vec<Inline>, DomainError> {
    let length = subject.chars().count();
    if subject.trim().is_empty() {
        return Err(in_subject("it is empty"));
    }
    if length > LONGEST_SUBJECT {
        return Err(in_subject(&format!(
            "it is {length} characters long, more than {LONGEST_SUBJECT}"
        )));
    }
    if subject.contains(['\n', '\r']) {
        return Err(in_subject("it is one line, without a line break"));
    }
    if subject.chars().any(char::is_control) {
        return Err(in_subject("a control character"));
    }
    if let Some(mark) = link_making(subject) {
        return Err(in_subject(&format!(
            "text holding {mark:?}, which mail clients turn into a link"
        )));
    }
    let mut inlines: Vec<Inline> = Vec::new();
    let mut rest = subject;
    while let Some(open) = rest.find("{{") {
        push_text(&mut inlines, &rest[..open]);
        let after = &rest[open + 2..];
        let close = after
            .find("}}")
            .ok_or_else(|| in_subject("{{ without its }}"))?;
        let name = placeholder_name(&after[..close])
            .ok_or_else(|| in_subject("a placeholder names a variable, such as {{tenant_name}}"))?;
        if name == LINK || name == CODE {
            return Err(variable_required(format!(
                "{{{{{name}}}}} is not allowed in the subject, which mail clients show in \
                 notifications and lists"
            )));
        }
        inlines.push(Inline::Placeholder(name));
        rest = &after[close + 2..];
    }
    push_text(&mut inlines, rest);
    Ok(inlines)
}

pub(crate) fn variable_required(message: String) -> DomainError {
    DomainError::invalid("notification.template_variable_required", message)
}

/// The name inside `{{ }}`, spaces allowed around it: lowercase letters,
/// digits and underscores, starting with a letter.
fn placeholder_name(inside: &str) -> Option<String> {
    let name = inside.trim_matches(' ');
    let mut characters = name.chars();
    let first = characters.next()?;
    (first.is_ascii_lowercase()
        && characters.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_'))
    .then(|| name.to_owned())
}

fn push_text(inlines: &mut Vec<Inline>, text: &str) {
    if text.is_empty() {
        return;
    }
    if let Some(Inline::Text(last)) = inlines.last_mut() {
        last.push_str(text);
    } else {
        inlines.push(Inline::Text(text.to_owned()));
    }
}

/// A line of the body, with its number from 1.
#[derive(Clone, Copy)]
struct Line<'a> {
    number: usize,
    text: &'a str,
}

/// A block being gathered from lines.
enum Open<'a> {
    Nothing,
    Paragraph(Vec<Line<'a>>),
    List {
        numbered: Option<u32>,
        items: Vec<Vec<Line<'a>>>,
    },
}

fn parse_body(body: &str) -> Result<Vec<Block>, DomainError> {
    let length = body.chars().count();
    if body.trim().is_empty() {
        return Err(invalid("the body is empty".to_owned()));
    }
    if length > LONGEST_BODY {
        return Err(invalid(format!(
            "the body is {length} characters long, more than {LONGEST_BODY}"
        )));
    }
    let normalized = body.replace("\r\n", "\n");
    let lines: Vec<Line<'_>> = normalized
        .split('\n')
        .enumerate()
        .map(|(index, text)| Line {
            number: index + 1,
            text,
        })
        .collect();
    for line in &lines {
        if line.text.chars().any(char::is_control) {
            return Err(on_line(
                line.number,
                "a control character other than a line break, such as a tab",
            ));
        }
        if let Some(mark) = link_making(line.text) {
            return Err(on_line(
                line.number,
                &format!("text holding {mark:?}, which mail clients turn into a link"),
            ));
        }
    }

    let mut blocks = Vec::new();
    let mut open = Open::Nothing;
    for line in lines {
        let indent = line.text.len() - line.text.trim_start_matches(' ').len();
        let content = line.text.trim_start_matches(' ');
        if content.is_empty() {
            close(&mut open, &mut blocks)?;
            continue;
        }
        if indent >= 4 {
            match &mut open {
                Open::Nothing => {
                    return Err(on_line(line.number, "code, written as an indented line"));
                }
                Open::Paragraph(lines) => {
                    lines.push(Line {
                        number: line.number,
                        text: content,
                    });
                    continue;
                }
                Open::List { items, .. } => {
                    if list_marker(content).is_some() {
                        return Err(on_line(line.number, "a list inside a list"));
                    }
                    if let Some(item) = items.last_mut() {
                        item.push(Line {
                            number: line.number,
                            text: content,
                        });
                    }
                    continue;
                }
            }
        }
        refuse_block(line.number, content, &open)?;
        if let Some((level, words)) = heading(line.number, content)? {
            close(&mut open, &mut blocks)?;
            let inlines = parse_inlines(&[Line {
                number: line.number,
                text: words,
            }])?;
            blocks.push(Block::Heading(level, inlines));
            continue;
        }
        if let Some((number, words)) = list_marker(content) {
            if indent >= 2 && matches!(open, Open::List { .. }) {
                return Err(on_line(line.number, "a list inside a list"));
            }
            let words = words.trim();
            if words.is_empty() {
                return Err(on_line(line.number, "an item of a list without words"));
            }
            let item = vec![Line {
                number: line.number,
                text: words,
            }];
            match &mut open {
                Open::List { numbered, items } if numbered.is_some() == number.is_some() => {
                    items.push(item);
                }
                _ => {
                    close(&mut open, &mut blocks)?;
                    open = Open::List {
                        numbered: number,
                        items: vec![item],
                    };
                }
            }
            continue;
        }
        let line = Line {
            number: line.number,
            text: content,
        };
        match &mut open {
            Open::Paragraph(lines) => lines.push(line),
            Open::List { items, .. } => {
                if let Some(item) = items.last_mut() {
                    item.push(line);
                }
            }
            Open::Nothing => open = Open::Paragraph(vec![line]),
        }
    }
    close(&mut open, &mut blocks)?;

    let links = blocks.iter().map(links_of_block).sum::<usize>();
    if links > MOST_LINKS {
        return Err(invalid(format!(
            "the body holds {links} links, more than {MOST_LINKS}"
        )));
    }
    Ok(blocks)
}

fn close<'a>(open: &mut Open<'a>, blocks: &mut Vec<Block>) -> Result<(), DomainError> {
    match std::mem::replace(open, Open::Nothing) {
        Open::Nothing => {}
        Open::Paragraph(lines) => {
            let inlines = parse_inlines(&lines)?;
            blocks.push(if only_a_link(&inlines) {
                Block::Button(inlines)
            } else {
                Block::Paragraph(inlines)
            });
        }
        Open::List { numbered, items } => {
            let items = items
                .iter()
                .map(|lines| parse_inlines(lines))
                .collect::<Result<Vec<_>, _>>()?;
            blocks.push(match numbered {
                Some(first) => Block::Numbered(first, items),
                None => Block::Bullets(items),
            });
        }
    }
    Ok(())
}

/// Whether a paragraph holds one link and nothing else but spaces.
fn only_a_link(inlines: &[Inline]) -> bool {
    let mut links = 0;
    for inline in inlines {
        match inline {
            Inline::Link(_) => links += 1,
            Inline::Text(text) if text.trim().is_empty() => {}
            _ => return false,
        }
    }
    links == 1
}

fn links_of_block(block: &Block) -> usize {
    match block {
        Block::Paragraph(inlines) | Block::Button(inlines) | Block::Heading(_, inlines) => {
            links_of(inlines)
        }
        Block::Bullets(items) | Block::Numbered(_, items) => {
            items.iter().map(|item| links_of(item)).sum()
        }
    }
}

fn links_of(inlines: &[Inline]) -> usize {
    inlines
        .iter()
        .map(|inline| match inline {
            Inline::Link(_) => 1,
            Inline::Emphasis(inner) | Inline::Strong(inner) => links_of(inner),
            _ => 0,
        })
        .sum()
}

/// Refuses the blocks the language does not have, as they start a line.
fn refuse_block(number: usize, content: &str, open: &Open<'_>) -> Result<(), DomainError> {
    let refused = |what: &str| Err(on_line(number, what));
    if content.starts_with("```") || content.starts_with("~~~") {
        return refused("code, written between fences");
    }
    if content.starts_with('>') {
        return refused("a block quote");
    }
    if thematic_break(content) {
        return refused("a thematic break, or a heading written with a line under it");
    }
    if matches!(open, Open::Paragraph(_)) && content.trim_end().chars().all(|c| c == '=') {
        return refused("a heading written with a line under it");
    }
    if content.starts_with('|') || delimiter_row(content) {
        return refused("a table");
    }
    if content.starts_with('[')
        && let Some(close) = content.find("]:")
        && !content[..close].contains(']')
    {
        return refused("a link reference definition");
    }
    if let Some(marker) = content.chars().next()
        && (marker == '*' || marker == '+')
        && content[1..].starts_with(' ')
    {
        return refused("a list item written with * or +; write - instead");
    }
    let digits = content.bytes().take_while(u8::is_ascii_digit).count();
    if (1..=9).contains(&digits) && content[digits..].starts_with(") ") {
        return refused("a numbered item written with ); write 1. instead");
    }
    Ok(())
}

/// Three or more of the same `-`, `*` or `_`, with spaces between them.
fn thematic_break(content: &str) -> bool {
    let marks: Vec<char> = content.chars().filter(|c| *c != ' ').collect();
    marks.len() >= 3
        && ['-', '*', '_']
            .into_iter()
            .any(|mark| marks.iter().all(|c| *c == mark))
}

/// The second row of a table: pipes, hyphens, colons and spaces.
fn delimiter_row(content: &str) -> bool {
    content.contains('|')
        && content.contains('-')
        && content.chars().all(|c| matches!(c, '|' | '-' | ':' | ' '))
}

/// A heading of the first or second level: its level and its words.
fn heading(number: usize, content: &str) -> Result<Option<(u8, &str)>, DomainError> {
    let hashes = content.bytes().take_while(|b| *b == b'#').count();
    if hashes == 0 {
        return Ok(None);
    }
    let after = &content[hashes..];
    if !(after.is_empty() || after.starts_with(' ')) || hashes > 6 {
        return Ok(None);
    }
    if hashes > 2 {
        return Err(on_line(number, "a heading of the third level or more"));
    }
    let mut words = after.trim();
    // A closing sequence of hashes, after a space, is not part of the words.
    let without = words.trim_end_matches('#');
    if without.len() < words.len() && (without.is_empty() || without.ends_with(' ')) {
        words = without.trim_end();
    }
    if words.is_empty() {
        return Err(on_line(number, "a heading without words"));
    }
    Ok(Some((u8::try_from(hashes).unwrap_or(2), words)))
}

/// The marker of an item: `- ` for a bullet, digits and `. ` for a number.
fn list_marker(content: &str) -> Option<(Option<u32>, &str)> {
    if let Some(words) = content.strip_prefix("- ") {
        return Some((None, words));
    }
    if content == "-" {
        return Some((None, ""));
    }
    let digits = content.bytes().take_while(u8::is_ascii_digit).count();
    if !(1..=9).contains(&digits) {
        return None;
    }
    let after = &content[digits..];
    let words = after
        .strip_prefix(". ")
        .or_else(|| (after == ".").then_some(""))?;
    let number = content[..digits].parse().ok()?;
    Some((Some(number), words))
}

/// Reads the inlines of a block's lines, joined by line breaks.
fn parse_inlines(lines: &[Line<'_>]) -> Result<Vec<Inline>, DomainError> {
    let mut inlines = Vec::new();
    for (index, line) in lines.iter().enumerate() {
        if index > 0 {
            inlines.push(Inline::LineBreak);
        }
        let chars: Vec<char> = line.text.trim_end().chars().collect();
        let mut reader = Reader {
            chars: &chars,
            line: line.number,
        };
        inlines.extend(reader.inlines(0, chars.len(), false)?);
    }
    Ok(merge_text(inlines))
}

fn merge_text(inlines: Vec<Inline>) -> Vec<Inline> {
    let mut merged: Vec<Inline> = Vec::with_capacity(inlines.len());
    for inline in inlines {
        match inline {
            Inline::Text(text) => push_text(&mut merged, &text),
            other => merged.push(other),
        }
    }
    merged
}

/// Reads one line's inlines. Emphasis and links do not run past the end of
/// a line.
struct Reader<'a> {
    chars: &'a [char],
    line: usize,
}

impl Reader<'_> {
    fn refused(&self, what: &str) -> DomainError {
        on_line(self.line, what)
    }

    fn at(&self, index: usize) -> Option<char> {
        self.chars.get(index).copied()
    }

    fn starts(&self, index: usize, written: &str) -> bool {
        written
            .chars()
            .enumerate()
            .all(|(offset, c)| self.at(index + offset) == Some(c))
    }

    fn find(&self, from: usize, end: usize, written: &str) -> Option<usize> {
        (from..end).find(|index| self.starts(*index, written) && index + written.len() <= end)
    }

    /// The inlines between `start` and `end`.
    fn inlines(
        &mut self,
        start: usize,
        end: usize,
        in_link: bool,
    ) -> Result<Vec<Inline>, DomainError> {
        let mut inlines = Vec::new();
        let mut text = String::new();
        let mut index = start;
        let flush = |text: &mut String, inlines: &mut Vec<Inline>| {
            if !text.is_empty() {
                push_text(inlines, text);
                text.clear();
            }
        };
        while index < end {
            let c = self.chars[index];
            match c {
                '\\' => {
                    match self.at(index + 1).filter(|_| index + 1 < end) {
                        Some(next) if next.is_ascii_punctuation() => {
                            text.push(next);
                            index += 2;
                        }
                        _ => {
                            text.push('\\');
                            index += 1;
                        }
                    }
                    continue;
                }
                '`' => return Err(self.refused("code, written between backquotes")),
                '<' if self
                    .at(index + 1)
                    .is_some_and(|next| next.is_ascii_alphabetic() || "/!?".contains(next)) =>
                {
                    return Err(self.refused("HTML, or an address between angle brackets"));
                }
                '&' if self.character_reference(index, end) => {
                    return Err(self.refused("an HTML character reference"));
                }
                '!' if self.at(index + 1) == Some('[') => {
                    return Err(self.refused("an image"));
                }
                '{' if self.starts(index, "{{") => {
                    let close = self
                        .find(index + 2, end, "}}")
                        .ok_or_else(|| self.refused("{{ without its }}"))?;
                    let inside: String = self.chars[index + 2..close].iter().collect();
                    let name = placeholder_name(&inside).ok_or_else(|| {
                        self.refused("a placeholder names a variable, such as {{tenant_name}}")
                    })?;
                    if name == LINK {
                        return Err(variable_required(format!(
                            "line {} of the body: {{{{link}}}} is allowed only as the destination \
                             of a link, such as [Confirm]({{{{link}}}})",
                            self.line
                        )));
                    }
                    flush(&mut text, &mut inlines);
                    inlines.push(Inline::Placeholder(name));
                    index = close + 2;
                    continue;
                }
                '[' => {
                    if let Some((words_end, after)) = self.link_at(index, end)? {
                        if in_link {
                            return Err(self.refused("a link inside a link"));
                        }
                        let words = self.inlines(index + 1, words_end, true)?;
                        if words.iter().all(|inline| match inline {
                            Inline::Text(text) => text.trim().is_empty(),
                            _ => false,
                        }) {
                            return Err(self.refused("a link without words"));
                        }
                        flush(&mut text, &mut inlines);
                        inlines.push(Inline::Link(words));
                        index = after;
                        continue;
                    }
                }
                '*' => {
                    if let Some((inner_start, inner_end, after, strong)) =
                        self.emphasis_at(index, end)
                    {
                        let inner = self.inlines(inner_start, inner_end, in_link)?;
                        flush(&mut text, &mut inlines);
                        inlines.push(if strong {
                            Inline::Strong(inner)
                        } else {
                            Inline::Emphasis(inner)
                        });
                        index = after;
                        continue;
                    }
                    // A run of asterisks that opens nothing is text.
                    let run = (index..end).take_while(|i| self.chars[*i] == '*').count();
                    text.extend(std::iter::repeat_n('*', run));
                    index += run;
                    continue;
                }
                _ => {}
            }
            text.push(c);
            index += 1;
        }
        flush(&mut text, &mut inlines);
        Ok(inlines)
    }

    /// `&name;`, `&#123;` or `&#x7b;`.
    fn character_reference(&self, index: usize, end: usize) -> bool {
        let Some(semicolon) = (index + 1..end).find(|i| self.chars[*i] == ';') else {
            return false;
        };
        let inside: String = self.chars[index + 1..semicolon].iter().collect();
        let name = inside.strip_prefix('#').unwrap_or(&inside);
        let name = if inside.starts_with('#') {
            name.strip_prefix(['x', 'X']).unwrap_or(name)
        } else {
            name
        };
        !name.is_empty() && name.len() <= 32 && name.chars().all(|c| c.is_ascii_alphanumeric())
    }

    /// A link at `index`: `[words](destination)`. Answers where its words
    /// end and where the link ends; refuses a destination that is not
    /// `{{link}}`. `None` when the bracket opens no link, and is text.
    fn link_at(&self, index: usize, end: usize) -> Result<Option<(usize, usize)>, DomainError> {
        let mut depth = 0usize;
        let mut close = None;
        let mut at = index + 1;
        while at < end {
            match self.chars[at] {
                '\\' => at += 1,
                '[' => depth += 1,
                ']' if depth == 0 => {
                    close = Some(at);
                    break;
                }
                ']' => depth -= 1,
                _ => {}
            }
            at += 1;
        }
        let Some(close) = close else {
            return Ok(None);
        };
        if self.at(close + 1) != Some('(') {
            if self.at(close + 1) == Some('[') {
                return Err(self
                    .refused("a link to a reference; a link's destination is written ({{link}})"));
            }
            return Ok(None);
        }
        let destination_end = (close + 2..end)
            .find(|i| self.chars[*i] == ')')
            .ok_or_else(|| self.refused("a link whose destination is not closed by )"))?;
        let destination: String = self.chars[close + 2..destination_end].iter().collect();
        let destination = destination.trim();
        let is_link = destination
            .strip_prefix("{{")
            .and_then(|rest| rest.strip_suffix("}}"))
            .and_then(placeholder_name)
            .is_some_and(|name| name == LINK);
        if !is_link {
            return Err(self.refused(&format!(
                "a link whose destination is not {{{{link}}}}: ({destination})"
            )));
        }
        Ok(Some((close, destination_end + 1)))
    }

    /// Emphasis at `index`: where its words start and end, where it ends,
    /// and whether it is strong. An opening mark is followed by a letter
    /// and a closing one follows a letter, so `2 * 3 * 4` is text.
    fn emphasis_at(&self, index: usize, end: usize) -> Option<(usize, usize, usize, bool)> {
        let strong = self.starts(index, "**");
        let width = if strong { 2 } else { 1 };
        let inner_start = index + width;
        if self
            .at(inner_start)
            .is_none_or(|c| c.is_whitespace() || (!strong && c == '*'))
        {
            return None;
        }
        let mut at = inner_start + 1;
        while at + width <= end {
            let closes = if strong {
                self.starts(at, "**")
            } else {
                self.chars[at] == '*' && self.at(at + 1) != Some('*') && self.chars[at - 1] != '*'
            };
            if closes && !self.chars[at - 1].is_whitespace() {
                return Some((inner_start, at, at + width, strong));
            }
            if strong && self.starts(at, "**") {
                at += 2;
            } else {
                at += 1;
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn body(written: &str) -> Vec<Block> {
        parse("Subject", written)
            .unwrap_or_else(|error| panic!("{written:?}: {}", error.message()))
            .body
    }

    fn refused(written: &str) -> String {
        let error = parse("Subject", written).expect_err(written);
        assert_eq!(error.code(), "notification.template_invalid", "{written:?}");
        error.message().to_owned()
    }

    fn text(written: &str) -> Inline {
        Inline::Text(written.to_owned())
    }

    fn placeholder(name: &str) -> Inline {
        Inline::Placeholder(name.to_owned())
    }

    #[test]
    fn paragraphs_headings_emphasis_and_lists_are_read() {
        assert_eq!(
            body(
                "# Welcome to {{ tenant_name }}\n\nHello *you*,\nthis is **important**.\n\n\
                 ## Steps\n\n- one\n- two\n\n3. three\n4. four\n"
            ),
            vec![
                Block::Heading(1, vec![text("Welcome to "), placeholder("tenant_name")]),
                Block::Paragraph(vec![
                    text("Hello "),
                    Inline::Emphasis(vec![text("you")]),
                    text(","),
                    Inline::LineBreak,
                    text("this is "),
                    Inline::Strong(vec![text("important")]),
                    text("."),
                ]),
                Block::Heading(2, vec![text("Steps")]),
                Block::Bullets(vec![vec![text("one")], vec![text("two")]]),
                Block::Numbered(3, vec![vec![text("three")], vec![text("four")]]),
            ]
        );
    }

    #[test]
    fn a_paragraph_holding_only_a_link_is_a_button() {
        assert_eq!(
            body("[Confirm **now**]({{link}})\n\nOr [here]( {{ link }} ) instead."),
            vec![
                Block::Button(vec![Inline::Link(vec![
                    text("Confirm "),
                    Inline::Strong(vec![text("now")]),
                ])]),
                Block::Paragraph(vec![
                    text("Or "),
                    Inline::Link(vec![text("here")]),
                    text(" instead."),
                ]),
            ]
        );
    }

    #[test]
    fn marks_that_open_nothing_are_text() {
        assert_eq!(
            body("2 * 3 * 4, a [bracket] and \\*escaped\\* and {single} and a < b"),
            vec![Block::Paragraph(vec![text(
                "2 * 3 * 4, a [bracket] and *escaped* and {single} and a < b"
            )])]
        );
        assert_eq!(
            body("**not closed"),
            vec![Block::Paragraph(vec![text("**not closed")])]
        );
    }

    #[test]
    fn a_list_item_goes_on_over_the_next_line() {
        assert_eq!(
            body("- one\n  more\n- two"),
            vec![Block::Bullets(vec![
                vec![text("one"), Inline::LineBreak, text("more")],
                vec![text("two")],
            ])]
        );
    }

    #[test]
    fn everything_else_is_refused_naming_its_line() {
        for (written, found) in [
            ("Hello\n<b>bold</b>", "line 2 of the body: HTML"),
            ("<!-- a comment -->", "HTML"),
            ("Write to <person@example.com>", "angle brackets"),
            ("![logo](https)", "an image"),
            ("[Pay](https)", "a link whose destination is not {{link}}"),
            (
                "[Pay]({{link}} \"title\")",
                "a link whose destination is not {{link}}",
            ),
            ("[Pay][ref]", "a link to a reference"),
            ("[ref]: somewhere", "a link reference definition"),
            ("Run `rm`", "code, written between backquotes"),
            ("```\ncode\n```", "code, written between fences"),
            ("    indented", "code, written as an indented line"),
            ("> quoted", "a block quote"),
            ("| a | b |", "a table"),
            ("a | b\n--|--", "a table"),
            ("before\n\n---", "a thematic break"),
            ("Title\n===", "a heading written with a line under it"),
            ("### Deep", "a heading of the third level or more"),
            ("- one\n  - nested", "a list inside a list"),
            ("* star", "written with * or +"),
            ("1) one", "written with )"),
            ("tab\there", "a control character"),
            ("see https colon example", "the body holds"),
            ("example://x", "text holding \"://\""),
            ("go to WWW.example.com", "text holding \"www.\""),
            ("Mailto:someone", "text holding \"mailto:\""),
            ("&amp; &#38; &#x26;", "an HTML character reference"),
            ("{{ not closed", "{{ without its }}"),
            ("{{Name}}", "a placeholder names a variable"),
            ("[[a]({{link}})]({{link}})", "a link inside a link"),
            ("[ ]({{link}})", "a link without words"),
            ("#", "a heading without words"),
            ("-", "an item of a list without words"),
            ("   \n  ", "the body is empty"),
        ] {
            let message = if written == "see https colon example" {
                // A body of more than five links.
                refused(&"[a]({{link}}) ".repeat(6))
            } else {
                refused(written)
            };
            assert!(message.contains(found), "{written:?}: {message}");
        }
        assert!(refused(&"a".repeat(LONGEST_BODY + 1)).contains("more than 10000"));
        assert!(body(&"a".repeat(LONGEST_BODY)).len() == 1);
    }

    #[test]
    fn link_belongs_only_in_a_destination_and_neither_link_nor_code_in_the_subject() {
        let error = parse("Subject", "Open {{link}}").expect_err("refused");
        assert_eq!(error.code(), "notification.template_variable_required");
        for subject in ["Your {{ code }}", "Open {{link}}"] {
            let error = parse(subject, "Body").expect_err(subject);
            assert_eq!(error.code(), "notification.template_variable_required");
        }
    }

    #[test]
    fn a_subject_is_one_line_of_text_and_placeholders() {
        let parsed = parse("**Hi** {{ tenant_name }} {x}", "Body").expect("read");
        assert_eq!(
            parsed.subject,
            vec![text("**Hi** "), placeholder("tenant_name"), text(" {x}")]
        );
        for subject in [
            "",
            " ",
            "two\nlines",
            "a\tb",
            "visit www.example.com",
            "{{ open",
        ] {
            let error = parse(subject, "Body").expect_err(subject);
            assert_eq!(error.code(), "notification.template_invalid", "{subject:?}");
        }
        assert!(parse(&"s".repeat(LONGEST_SUBJECT), "Body").is_ok());
        assert!(parse(&"s".repeat(LONGEST_SUBJECT + 1), "Body").is_err());
    }

    #[test]
    fn line_endings_of_either_kind_are_read_alike() {
        assert_eq!(body("one\r\ntwo\r\n\r\nthree"), body("one\ntwo\n\nthree"));
        let message = refused("one\rtwo");
        assert!(message.contains("control character"), "{message}");
    }

    #[test]
    fn placeholders_are_listed_in_order() {
        let parsed = parse(
            "{{tenant_name}}",
            "*{{ code }}* [x {{expires_at}}]({{link}})",
        )
        .expect("read");
        assert_eq!(
            parsed.placeholders(),
            vec!["tenant_name", "code", "link", "expires_at"]
        );
    }
}
