//! Minimal, dependency-free XML reader for metadata embedded in disk and
//! archive formats (Parallels `DiskDescriptor.xml`; later xar tables of
//! contents and WIM XML data).
//!
//! Input is untrusted: nothing here panics, recursion is replaced by an
//! explicit stack, and both the input size and the element depth are
//! limited ([`Limits`]).
//!
//! # Layers
//!
//! 1. [`decode`] turns raw bytes into a `String`. It understands a UTF-8
//!    BOM, UTF-16 with a BOM in either byte order, BOM-less UTF-16 that
//!    starts with `<?` or `<`, and — through the `encoding` pseudo
//!    attribute of the XML declaration — `UTF-8`, `US-ASCII` and
//!    `ISO-8859-1`. Anything else is [`Error::Unsupported`].
//! 2. [`Reader`] is a pull parser over the decoded text. [`Reader::next`]
//!    yields [`Event`]s: `Start` (name and decoded attributes), `End`,
//!    `Text` (entities and character references resolved), `CData`,
//!    `Comment`, `ProcessingInstruction` (the XML declaration is reported
//!    as one with target `xml`), `DocType` and finally `Eof`. An empty
//!    element `<a/>` yields `Start` followed by `End`. Well-formedness is
//!    enforced as far as a consumer depends on it: matching end tags, a
//!    single root, no stray text outside it, unique attribute names, no
//!    unterminated construct.
//! 3. [`parse`] builds a small owned tree ([`Element`]) on top of the
//!    reader for documents that are easier to walk than to stream:
//!    [`Element::child`], [`Element::children_named`], [`Element::find`],
//!    [`Element::attr`], [`Element::text`].
//!
//! ```ignore
//! let root = crate::xml::parse(bytes, crate::xml::Limits::default())?;
//! let size = root.find(&["Disk_Parameters", "Disk_size"]).map(|e| e.text());
//! ```
//!
//! # Deliberate omissions
//!
//! No DTD processing: a `<!DOCTYPE …>` is skipped as one event, entities
//! it declares are not defined, and a reference to anything but the five
//! predefined entities or a character reference is an error. That also
//! rules out entity-expansion attacks. Namespaces are not resolved; a
//! prefixed name is returned verbatim (`ns:name`). Attribute values are
//! not whitespace-normalised.

use crate::{Error, Result};
use std::borrow::Cow;

/// Resource limits applied while decoding and parsing.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Limits {
    /// Largest accepted input, in bytes (before decoding).
    pub max_input: usize,
    /// Deepest accepted element nesting; the root is depth 1.
    pub max_depth: usize,
    /// Most attributes accepted on a single element.
    pub max_attributes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_input: 64 << 20,
            max_depth: 256,
            max_attributes: 4096,
        }
    }
}

fn bad(what: &str) -> Error {
    Error::InvalidImage(format!("XML: {what}"))
}

/// Decode a document to UTF-8 text, honouring a BOM or the declared
/// encoding. The BOM is removed.
pub(crate) fn decode(bytes: &[u8], limits: Limits) -> Result<String> {
    if bytes.len() > limits.max_input {
        return Err(bad("document exceeds the size limit"));
    }
    let utf16 = |body: &[u8], big: bool| -> Result<String> {
        if !body.len().is_multiple_of(2) {
            return Err(bad("odd-length UTF-16 input"));
        }
        let units = body.chunks_exact(2).map(|c| {
            let pair = [c[0], c[1]];
            if big {
                u16::from_be_bytes(pair)
            } else {
                u16::from_le_bytes(pair)
            }
        });
        char::decode_utf16(units)
            .collect::<std::result::Result<String, _>>()
            .map_err(|_| bad("invalid UTF-16"))
    };
    match bytes {
        [0xEF, 0xBB, 0xBF, rest @ ..] => utf8(rest),
        [0xFE, 0xFF, rest @ ..] => utf16(rest, true),
        [0xFF, 0xFE, rest @ ..] => utf16(rest, false),
        [0, b'<', ..] => utf16(bytes, true),
        [b'<', 0, ..] => utf16(bytes, false),
        _ => match declared_encoding(bytes) {
            None => utf8(bytes),
            Some(name)
                if name.eq_ignore_ascii_case("utf-8") || name.eq_ignore_ascii_case("utf8") =>
            {
                utf8(bytes)
            }
            Some(name)
                if name.eq_ignore_ascii_case("us-ascii") || name.eq_ignore_ascii_case("ascii") =>
            {
                if bytes.is_ascii() {
                    utf8(bytes)
                } else {
                    Err(bad("non-ASCII byte in a US-ASCII document"))
                }
            }
            Some(name)
                if name.eq_ignore_ascii_case("iso-8859-1")
                    || name.eq_ignore_ascii_case("latin1") =>
            {
                Ok(bytes.iter().map(|&b| char::from(b)).collect())
            }
            Some(name) => Err(Error::Unsupported(format!(
                "XML: encoding {:?} is not supported",
                String::from_utf8_lossy(name.as_bytes())
            ))),
        },
    }
}

fn utf8(bytes: &[u8]) -> Result<String> {
    std::str::from_utf8(bytes)
        .map(str::to_owned)
        .map_err(|_| bad("invalid UTF-8"))
}

/// The `encoding` pseudo attribute of a leading XML declaration in a
/// byte-oriented (ASCII-compatible) document.
fn declared_encoding(bytes: &[u8]) -> Option<&str> {
    let rest = bytes.strip_prefix(b"<?xml")?;
    let end = rest.windows(2).position(|w| w == b"?>")?;
    let decl = std::str::from_utf8(rest.get(..end)?).ok()?;
    let after = decl.split_once("encoding")?.1.trim_start();
    let after = after.strip_prefix('=')?.trim_start();
    let quote = after.chars().next().filter(|c| matches!(c, '"' | '\''))?;
    after.get(1..)?.split(quote).next()
}

/// One attribute of a start tag, with its value decoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Attribute<'a> {
    pub name: &'a str,
    pub value: Cow<'a, str>,
}

/// One item of the document, in document order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Event<'a> {
    /// `<name attr="value">`; also emitted (followed by `End`) for `<name/>`.
    Start {
        name: &'a str,
        attributes: Vec<Attribute<'a>>,
    },
    /// `</name>`.
    End { name: &'a str },
    /// Character data inside the root element, references resolved.
    Text(Cow<'a, str>),
    /// The verbatim content of a `<![CDATA[…]]>` section.
    CData(&'a str),
    /// The content of a `<!--…-->` comment.
    Comment(&'a str),
    /// `<?target data?>`, including the XML declaration.
    ProcessingInstruction { target: &'a str, data: &'a str },
    /// The content of `<!DOCTYPE …>`, unparsed.
    DocType(&'a str),
    /// End of input after the root element closed.
    Eof,
}

/// Pull parser over decoded text (see [`decode`]).
pub(crate) struct Reader<'a> {
    src: &'a str,
    pos: usize,
    stack: Vec<&'a str>,
    pending_end: Option<&'a str>,
    seen_root: bool,
    limits: Limits,
}

fn is_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\r' | '\n')
}

fn name_len(s: &str) -> usize {
    s.find(|c: char| is_space(c) || matches!(c, '/' | '>' | '<' | '=' | '"' | '\'' | '?' | '&'))
        .unwrap_or(s.len())
}

/// Resolve entity and character references in `raw`.
pub(crate) fn unescape(raw: &str) -> Result<Cow<'_, str>> {
    let Some(first) = raw.find('&') else {
        return Ok(Cow::Borrowed(raw));
    };
    let mut out = String::with_capacity(raw.len());
    let (head, mut rest) = raw.split_at(first);
    out.push_str(head);
    while let Some(after) = rest.strip_prefix('&') {
        let (entity, tail) = after
            .split_once(';')
            .ok_or_else(|| bad("unterminated entity reference"))?;
        let c = match entity {
            "lt" => '<',
            "gt" => '>',
            "amp" => '&',
            "apos" => '\'',
            "quot" => '"',
            _ => {
                let code = if let Some(hex) = entity.strip_prefix("#x") {
                    u32::from_str_radix(hex, 16).ok()
                } else if let Some(dec) = entity.strip_prefix('#') {
                    dec.parse::<u32>().ok()
                } else {
                    None
                };
                code.filter(|&c| c != 0)
                    .and_then(char::from_u32)
                    .ok_or_else(|| bad("unknown entity or invalid character reference"))?
            }
        };
        out.push(c);
        let next = tail.find('&').unwrap_or(tail.len());
        let (plain, more) = tail.split_at(next);
        out.push_str(plain);
        rest = more;
    }
    Ok(Cow::Owned(out))
}

impl<'a> Reader<'a> {
    /// Parse `src`, which must already be decoded text.
    pub(crate) fn new(src: &'a str, limits: Limits) -> Result<Self> {
        if src.len() > limits.max_input {
            return Err(bad("document exceeds the size limit"));
        }
        Ok(Self {
            src: src.strip_prefix('\u{feff}').unwrap_or(src),
            pos: 0,
            stack: Vec::new(),
            pending_end: None,
            seen_root: false,
            limits,
        })
    }

    /// Current element nesting depth (0 outside the root).
    pub(crate) fn depth(&self) -> usize {
        self.stack.len()
    }

    fn rest(&self) -> &'a str {
        self.src.get(self.pos..).unwrap_or("")
    }

    /// Consume through `terminator`, returning what precedes it.
    fn until(&mut self, skip: usize, terminator: &str, what: &str) -> Result<&'a str> {
        let body = self.rest().get(skip..).unwrap_or("");
        let end = body
            .find(terminator)
            .ok_or_else(|| bad(&format!("unterminated {what}")))?;
        self.pos += skip + end + terminator.len();
        Ok(body.get(..end).unwrap_or(""))
    }

    /// The next event. After `Eof` every further call returns `Eof`.
    #[allow(clippy::should_implement_trait)]
    pub(crate) fn next(&mut self) -> Result<Event<'a>> {
        if let Some(name) = self.pending_end.take() {
            return Ok(Event::End { name });
        }
        loop {
            let rest = self.rest();
            if rest.is_empty() {
                if !self.stack.is_empty() {
                    return Err(bad("unexpected end of input inside an element"));
                }
                if !self.seen_root {
                    return Err(bad("no root element"));
                }
                return Ok(Event::Eof);
            }
            if !rest.starts_with('<') {
                let len = rest.find('<').unwrap_or(rest.len());
                let raw = rest.get(..len).unwrap_or("");
                self.pos += len;
                if self.stack.is_empty() {
                    if raw.chars().all(is_space) {
                        continue;
                    }
                    return Err(bad("text outside the root element"));
                }
                return Ok(Event::Text(unescape(raw)?));
            }
            if rest.starts_with("<!--") {
                return Ok(Event::Comment(self.until(4, "-->", "comment")?));
            }
            if rest.starts_with("<![CDATA[") {
                if self.stack.is_empty() {
                    return Err(bad("CDATA outside the root element"));
                }
                return Ok(Event::CData(self.until(9, "]]>", "CDATA section")?));
            }
            if rest.starts_with("<?") {
                let body = self.until(2, "?>", "processing instruction")?;
                let split = body.find(is_space).unwrap_or(body.len());
                let (target, data) = body.split_at(split);
                if target.is_empty() {
                    return Err(bad("processing instruction without a target"));
                }
                return Ok(Event::ProcessingInstruction {
                    target,
                    data: data.trim_matches(is_space),
                });
            }
            if rest.starts_with("<!DOCTYPE") {
                return self.doctype();
            }
            if let Some(body) = rest.strip_prefix("</") {
                let len = name_len(body);
                let name = body.get(..len).unwrap_or("");
                let tail = body.get(len..).unwrap_or("").trim_start_matches(is_space);
                if !tail.starts_with('>') {
                    return Err(bad("malformed end tag"));
                }
                if self.stack.pop() != Some(name) {
                    return Err(bad("mismatched end tag"));
                }
                self.pos = self.src.len() - tail.len() + 1;
                return Ok(Event::End { name });
            }
            return self.start_tag();
        }
    }

    fn doctype(&mut self) -> Result<Event<'a>> {
        let body = self.rest().get(9..).unwrap_or("");
        let mut brackets = 0usize;
        let mut quote = None;
        for (i, c) in body.char_indices() {
            match (quote, c) {
                (Some(q), _) if c == q => quote = None,
                (Some(_), _) => {}
                (None, '"' | '\'') => quote = Some(c),
                (None, '[') => brackets += 1,
                (None, ']') => brackets = brackets.saturating_sub(1),
                (None, '>') if brackets == 0 => {
                    self.pos += 9 + i + 1;
                    return Ok(Event::DocType(
                        body.get(..i).unwrap_or("").trim_matches(is_space),
                    ));
                }
                _ => {}
            }
        }
        Err(bad("unterminated DOCTYPE"))
    }

    fn start_tag(&mut self) -> Result<Event<'a>> {
        let body = self.rest().get(1..).unwrap_or("");
        let len = name_len(body);
        let name = body.get(..len).unwrap_or("");
        if name.is_empty() {
            return Err(bad("malformed start tag"));
        }
        if self.stack.is_empty() && self.seen_root {
            return Err(bad("more than one root element"));
        }
        if self.stack.len() >= self.limits.max_depth {
            return Err(bad("element nesting exceeds the depth limit"));
        }
        let mut cur = body.get(len..).unwrap_or("");
        let mut attributes: Vec<Attribute<'a>> = Vec::new();
        let empty = loop {
            let trimmed = cur.trim_start_matches(is_space);
            let had_space = trimmed.len() != cur.len();
            cur = trimmed;
            if let Some(after) = cur.strip_prefix("/>") {
                cur = after;
                break true;
            }
            if let Some(after) = cur.strip_prefix('>') {
                cur = after;
                break false;
            }
            if !had_space {
                return Err(bad("malformed start tag"));
            }
            let len = name_len(cur);
            let key = cur.get(..len).unwrap_or("");
            if key.is_empty() {
                return Err(bad("malformed attribute"));
            }
            let after = cur
                .get(len..)
                .unwrap_or("")
                .trim_start_matches(is_space)
                .strip_prefix('=')
                .ok_or_else(|| bad("attribute without a value"))?
                .trim_start_matches(is_space);
            let quote = after
                .chars()
                .next()
                .filter(|c| matches!(c, '"' | '\''))
                .ok_or_else(|| bad("unquoted attribute value"))?;
            let after = after.get(1..).unwrap_or("");
            let (raw, tail) = after
                .split_once(quote)
                .ok_or_else(|| bad("unterminated attribute value"))?;
            if attributes.iter().any(|a| a.name == key) {
                return Err(bad("duplicate attribute"));
            }
            if attributes.len() >= self.limits.max_attributes {
                return Err(bad("too many attributes"));
            }
            attributes.push(Attribute {
                name: key,
                value: unescape(raw)?,
            });
            cur = tail;
        };
        self.pos = self.src.len() - cur.len();
        self.seen_root = true;
        if empty {
            self.pending_end = Some(name);
        } else {
            self.stack.push(name);
        }
        Ok(Event::Start { name, attributes })
    }
}

/// A child of an [`Element`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Node {
    Element(Element),
    /// Character data; text and CDATA sections are not distinguished.
    Text(String),
}

/// An element of the owned tree built by [`parse`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Element {
    pub name: String,
    pub attributes: Vec<(String, String)>,
    pub children: Vec<Node>,
}

impl Element {
    /// The value of attribute `name`.
    pub(crate) fn attr(&self, name: &str) -> Option<&str> {
        self.attributes
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    /// Child elements, in document order.
    pub(crate) fn elements(&self) -> impl Iterator<Item = &Element> {
        self.children.iter().filter_map(|n| match n {
            Node::Element(e) => Some(e),
            Node::Text(_) => None,
        })
    }

    /// Child elements called `name`.
    pub(crate) fn children_named<'s>(
        &'s self,
        name: &'s str,
    ) -> impl Iterator<Item = &'s Element> + 's {
        self.elements().filter(move |e| e.name == name)
    }

    /// The first child element called `name`.
    pub(crate) fn child(&self, name: &str) -> Option<&Element> {
        self.elements().find(|e| e.name == name)
    }

    /// Descend through the first child of each name in `path`.
    pub(crate) fn find(&self, path: &[&str]) -> Option<&Element> {
        path.iter().try_fold(self, |e, name| e.child(name))
    }

    /// The concatenated character data directly inside this element.
    pub(crate) fn text(&self) -> String {
        self.children
            .iter()
            .filter_map(|n| match n {
                Node::Text(t) => Some(t.as_str()),
                Node::Element(_) => None,
            })
            .collect()
    }
}

/// Decode and parse a whole document into its root [`Element`].
/// Comments, processing instructions and the DOCTYPE are dropped.
pub(crate) fn parse(bytes: &[u8], limits: Limits) -> Result<Element> {
    let text = decode(bytes, limits)?;
    let mut reader = Reader::new(&text, limits)?;
    // Open elements; the bottom entry collects the root.
    let mut open = vec![Element::default()];
    loop {
        match reader.next()? {
            Event::Start { name, attributes } => open.push(Element {
                name: name.to_owned(),
                attributes: attributes
                    .into_iter()
                    .map(|a| (a.name.to_owned(), a.value.into_owned()))
                    .collect(),
                children: Vec::new(),
            }),
            Event::End { .. } => {
                let done = open.pop().ok_or_else(|| bad("unbalanced document"))?;
                open.last_mut()
                    .ok_or_else(|| bad("unbalanced document"))?
                    .children
                    .push(Node::Element(done));
            }
            Event::Text(t) => push_text(&mut open, &t),
            Event::CData(t) => push_text(&mut open, t),
            Event::Comment(_) | Event::ProcessingInstruction { .. } | Event::DocType(_) => {}
            Event::Eof => break,
        }
    }
    let holder = open.pop().ok_or_else(|| bad("unbalanced document"))?;
    if !open.is_empty() {
        return Err(bad("unbalanced document"));
    }
    holder
        .children
        .into_iter()
        .find_map(|n| match n {
            Node::Element(e) => Some(e),
            Node::Text(_) => None,
        })
        .ok_or_else(|| bad("no root element"))
}

fn push_text(open: &mut [Element], text: &str) {
    if let Some(top) = open.last_mut() {
        if let Some(Node::Text(prev)) = top.children.last_mut() {
            prev.push_str(text);
        } else {
            top.children.push(Node::Text(text.to_owned()));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn events(src: &str) -> Result<Vec<Event<'_>>> {
        let mut r = Reader::new(src, Limits::default())?;
        let mut out = Vec::new();
        loop {
            let e = r.next()?;
            if e == Event::Eof {
                return Ok(out);
            }
            out.push(e);
        }
    }

    #[test]
    fn every_event_kind() {
        let src = "<?xml version=\"1.0\"?>\n<!DOCTYPE r [<!ENTITY x \"]>\">]>\n<!-- c -- x -->\
                   <r a='1' b = \"x&amp;&#65;&#x42;&quot;\"><e/>t&lt;&gt;&apos;<![CDATA[<&]]]>\
                   <?pi  some data ?><ns:n\n></ns:n ></r>\n<!--t-->";
        let ev = events(src).unwrap();
        assert_eq!(
            ev,
            vec![
                Event::ProcessingInstruction {
                    target: "xml",
                    data: "version=\"1.0\""
                },
                Event::DocType("r [<!ENTITY x \"]>\">]"),
                Event::Comment(" c -- x "),
                Event::Start {
                    name: "r",
                    attributes: vec![
                        Attribute {
                            name: "a",
                            value: "1".into()
                        },
                        Attribute {
                            name: "b",
                            value: "x&AB\"".into()
                        },
                    ],
                },
                Event::Start {
                    name: "e",
                    attributes: vec![]
                },
                Event::End { name: "e" },
                Event::Text("t<>'".into()),
                Event::CData("<&]"),
                Event::ProcessingInstruction {
                    target: "pi",
                    data: "some data"
                },
                Event::Start {
                    name: "ns:n",
                    attributes: vec![]
                },
                Event::End { name: "ns:n" },
                Event::End { name: "r" },
                Event::Comment("t"),
            ]
        );
    }

    #[test]
    fn encodings() {
        let doc = "<?xml version='1.0' encoding='UTF-16'?><a k=\"é\">日本 𝄞</a>";
        let check = |bytes: &[u8]| {
            let root = parse(bytes, Limits::default()).unwrap();
            assert_eq!(root.name, "a");
            assert_eq!(root.attr("k"), Some("é"));
            assert_eq!(root.text(), "日本 𝄞");
        };
        let le: Vec<u8> = doc.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let be: Vec<u8> = doc.encode_utf16().flat_map(u16::to_be_bytes).collect();
        check(&le);
        check(&be);
        check(&[&[0xFF, 0xFE][..], &le].concat());
        check(&[&[0xFE, 0xFF][..], &be].concat());
        let utf8 = doc.replace("UTF-16", "utf-8");
        check(utf8.as_bytes());
        check(&[&[0xEF, 0xBB, 0xBF][..], utf8.as_bytes()].concat());
        let latin = b"<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><a>caf\xe9</a>";
        assert_eq!(parse(latin, Limits::default()).unwrap().text(), "café");
        assert!(matches!(
            parse(
                b"<?xml version='1.0' encoding='EBCDIC'?><a/>",
                Limits::default()
            ),
            Err(Error::Unsupported(_))
        ));
        assert!(parse(b"<a>\xff</a>", Limits::default()).is_err());
        assert!(parse(&[0xFF, 0xFE, b'<'], Limits::default()).is_err());
        assert!(parse(&[0xFF, 0xFE, 0x00, 0xD8], Limits::default()).is_err());
    }

    #[test]
    fn tree() {
        let root = parse(
            b"<r><a i='1'>x<!--c-->y<![CDATA[<z>]]></a><b/><a i='2'><c>deep</c></a></r>",
            Limits::default(),
        )
        .unwrap();
        assert_eq!(root.children_named("a").count(), 2);
        assert_eq!(root.child("a").unwrap().text(), "xy<z>");
        assert_eq!(root.child("b").unwrap().children.len(), 0);
        let second = root.children_named("a").nth(1).unwrap();
        assert_eq!(second.attr("i"), Some("2"));
        assert_eq!(second.find(&["c"]).unwrap().text(), "deep");
        assert!(root.find(&["a", "c"]).is_none());
        assert!(root.find(&["nope"]).is_none());
    }

    #[test]
    fn malformed_is_an_error() {
        for src in [
            "",
            "   ",
            "text",
            "<a>",
            "<a></b>",
            "</a>",
            "<a/><b/>",
            "<a/>x",
            "<a b></a>",
            "<a b=c></a>",
            "<a b='1' b='2'/>",
            "<a b='1'c='2'/>",
            "<a b='1/>",
            "<a>&nope;</a>",
            "<a>&#0;</a>",
            "<a>&#xD800;</a>",
            "<a>&#x110000;</a>",
            "<a>&amp</a>",
            "<a><!-- x </a>",
            "<a><![CDATA[ x </a>",
            "<a><? x </a>",
            "<?  ?><a/>",
            "<!DOCTYPE a [ <a/>",
            "<![CDATA[x]]><a/>",
            "<a",
            "<",
            "< a/>",
            "<a></a",
        ] {
            assert!(events(src).is_err(), "{src:?} must be rejected");
        }
    }

    #[test]
    fn limits() {
        let deep = "<a>".repeat(300) + &"</a>".repeat(300);
        assert!(events(&deep).is_err());
        let ok = "<a>".repeat(256) + &"</a>".repeat(256);
        assert_eq!(events(&ok).unwrap().len(), 512);
        let small = Limits {
            max_input: 8,
            max_depth: 1,
            max_attributes: 1,
        };
        assert!(parse(b"<abcdefgh/>", small).is_err());
        assert!(parse(b"<a><b/></a>", small).is_err());
        let two = Limits {
            max_input: 64,
            ..small
        };
        assert!(parse(b"<a b='' c=''/>", two).is_err());
        assert!(parse(b"<a b=''/>", two).is_ok());
    }

    #[test]
    fn never_panics_on_mutations() {
        let base =
            "<?xml version='1.0'?><!DOCTYPE r><r a=\"1\">x&amp;<b c='d'/><![CDATA[q]]><!--c--></r>";
        let bytes = base.as_bytes();
        for cut in 0..bytes.len() {
            let _ = parse(&bytes[..cut], Limits::default());
        }
        for i in 0..bytes.len() {
            for v in [
                b'<', b'>', b'&', b'"', b'\'', b'/', 0, 0xFF, b'[', b']', b'?', b'!',
            ] {
                let mut m = bytes.to_vec();
                m[i] = v;
                let _ = parse(&m, Limits::default());
            }
        }
    }
}
