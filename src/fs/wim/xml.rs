//! Minimal extraction from the WIM XML data: a UTF-16LE document of the
//! shape `<WIM><TOTALBYTES/><IMAGE INDEX="1"><NAME/>...</IMAGE>...</WIM>`.
//! Only element nesting, text and the `INDEX` attribute are interpreted.

/// What the XML data says about one image.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ImageInfo {
    /// 1-based image index.
    pub index: u32,
    /// `<NAME>`, empty when absent.
    pub name: String,
    /// `<DESCRIPTION>`, empty when absent.
    pub description: String,
    /// `<TOTALBYTES>`: sum of the file sizes of the image.
    pub total_bytes: u64,
    /// `<FILECOUNT>`.
    pub file_count: u64,
    /// `<DIRCOUNT>`.
    pub dir_count: u64,
}

#[derive(Default)]
pub(super) struct Parsed {
    pub images: Vec<ImageInfo>,
    /// The document has an `<ESD><ENCRYPTED>` element.
    pub encrypted: bool,
}

/// Decode UTF-16LE, dropping a byte order mark.
pub(super) fn decode(raw: &[u8]) -> String {
    let units = raw
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]));
    let s: String = char::decode_utf16(units)
        .map(|r| r.unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect();
    match s.strip_prefix('\u{feff}') {
        Some(rest) => rest.to_owned(),
        None => s,
    }
}

fn unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        rest = &rest[amp..];
        let Some(semi) = rest.find(';').filter(|&i| i <= 12) else {
            out.push('&');
            rest = &rest[1..];
            continue;
        };
        let entity = &rest[1..semi];
        let ch = match entity {
            "lt" => Some('<'),
            "gt" => Some('>'),
            "amp" => Some('&'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            _ => entity
                .strip_prefix('#')
                .and_then(|n| match n.strip_prefix(['x', 'X']) {
                    Some(hex) => u32::from_str_radix(hex, 16).ok(),
                    None => n.parse().ok(),
                })
                .and_then(char::from_u32),
        };
        match ch {
            Some(c) => {
                out.push(c);
                rest = &rest[semi + 1..];
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// Value of attribute `name` in the text of a start tag.
fn attribute<'a>(tag: &'a str, name: &str) -> Option<&'a str> {
    let mut rest = tag;
    while let Some(at) = rest.find(name) {
        let before_ok = rest[..at]
            .chars()
            .next_back()
            .is_some_and(char::is_whitespace);
        let after = rest[at + name.len()..].trim_start();
        if before_ok && let Some(v) = after.strip_prefix('=') {
            let v = v.trim_start();
            let quote = v.chars().next().filter(|&q| q == '"' || q == '\'')?;
            let v = &v[1..];
            return v.find(quote).map(|end| &v[..end]);
        }
        rest = &rest[at + name.len()..];
    }
    None
}

pub(super) fn parse(doc: &str) -> Parsed {
    let mut out = Parsed::default();
    // Names of the open elements; nesting beyond what the document shape
    // needs is only counted.
    let mut stack: Vec<&str> = Vec::new();
    let mut deeper = 0usize;
    let mut rest = doc;
    while let Some(lt) = rest.find('<') {
        let text = &rest[..lt];
        rest = &rest[lt + 1..];
        if deeper == 0
            && let ["WIM", "IMAGE", field] = stack.as_slice()
            && let Some(img) = out.images.last_mut()
        {
            let number = || text.trim().parse::<u64>().unwrap_or(0);
            match *field {
                "NAME" => img.name = unescape(text),
                "DESCRIPTION" => img.description = unescape(text),
                "TOTALBYTES" => img.total_bytes = number(),
                "FILECOUNT" => img.file_count = number(),
                "DIRCOUNT" => img.dir_count = number(),
                _ => {}
            }
        }
        if let Some(r) = rest.strip_prefix("!--") {
            rest = r.find("-->").map_or("", |end| &r[end + 3..]);
            continue;
        }
        let Some(gt) = rest.find('>') else { break };
        let tag = &rest[..gt];
        rest = &rest[gt + 1..];
        if tag.starts_with(['?', '!']) {
            continue;
        }
        if tag.starts_with('/') {
            if deeper > 0 {
                deeper -= 1;
            } else {
                stack.pop();
            }
            continue;
        }
        let self_closing = tag.ends_with('/');
        let name = tag
            .split(|c: char| c.is_whitespace() || c == '/')
            .next()
            .unwrap_or("");
        if deeper == 0 {
            match (stack.as_slice(), name) {
                (["WIM"], "IMAGE") => out.images.push(ImageInfo {
                    index: attribute(tag, "INDEX")
                        .and_then(|v| v.trim().parse().ok())
                        .unwrap_or(0),
                    ..ImageInfo::default()
                }),
                (["WIM", "ESD"], "ENCRYPTED") => out.encrypted = true,
                _ => {}
            }
        }
        if self_closing {
            continue;
        }
        if deeper == 0 && stack.len() < 3 {
            stack.push(name);
        } else {
            deeper += 1;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_images_and_encryption() {
        let doc = "<WIM><TOTALBYTES>9</TOTALBYTES><IMAGE INDEX=\"1\"><DIRCOUNT>2</DIRCOUNT>\
                   <FILECOUNT>3</FILECOUNT><TOTALBYTES>77</TOTALBYTES><WINDOWS><X><NAME>no</NAME>\
                   </X></WINDOWS><NAME>a &amp; b &#x41;</NAME></IMAGE><IMAGE INDEX='2'>\
                   <NAME>two</NAME><DESCRIPTION/></IMAGE><ESD><ENCRYPTED/></ESD></WIM>";
        let utf16: Vec<u8> = "\u{feff}"
            .encode_utf16()
            .chain(doc.encode_utf16())
            .flat_map(u16::to_le_bytes)
            .collect();
        let p = parse(&decode(&utf16));
        assert!(p.encrypted);
        assert_eq!(p.images.len(), 2);
        assert_eq!(p.images[0].index, 1);
        assert_eq!(p.images[0].name, "a & b A");
        assert_eq!(
            (
                p.images[0].total_bytes,
                p.images[0].file_count,
                p.images[0].dir_count
            ),
            (77, 3, 2)
        );
        assert_eq!(p.images[1].index, 2);
        assert_eq!(p.images[1].name, "two");
        assert!(!parse("<WIM><IMAGE INDEX=\"1\"><ESD><ENCRYPTED/></ESD></IMAGE></WIM>").encrypted);
    }
}
