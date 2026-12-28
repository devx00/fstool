//! Minimal protobuf wire-format reader: enough to walk the messages of an
//! OTA manifest and of the patch headers embedded in delta operations.
//! Unknown fields are skipped by the callers; groups are rejected.

use crate::{Error, Result};

fn invalid(reason: &str) -> Error {
    Error::InvalidImage(format!("protobuf: {reason}"))
}

/// One decoded field value.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Value<'a> {
    Varint(u64),
    Fixed64(u64),
    Bytes(&'a [u8]),
    Fixed32(u32),
}

impl<'a> Value<'a> {
    /// An integer field (varint or fixed width).
    pub(crate) fn uint(self) -> Result<u64> {
        match self {
            Value::Varint(v) | Value::Fixed64(v) => Ok(v),
            Value::Fixed32(v) => Ok(u64::from(v)),
            Value::Bytes(_) => Err(invalid("expected an integer field")),
        }
    }

    pub(crate) fn uint32(self) -> Result<u32> {
        // protobuf truncates wider varints on the wire.
        Ok(self.uint()? as u32)
    }

    pub(crate) fn boolean(self) -> Result<bool> {
        Ok(self.uint()? != 0)
    }

    /// A length-delimited field: bytes, string or sub-message.
    pub(crate) fn bytes(self) -> Result<&'a [u8]> {
        match self {
            Value::Bytes(b) => Ok(b),
            _ => Err(invalid("expected a length-delimited field")),
        }
    }

    pub(crate) fn string(self) -> Result<String> {
        Ok(String::from_utf8_lossy(self.bytes()?).into_owned())
    }
}

/// Iterates the fields of one message.
pub(crate) struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub(crate) fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn varint(&mut self) -> Result<u64> {
        let mut value = 0u64;
        for shift in (0..70).step_by(7) {
            let b = *self
                .buf
                .get(self.pos)
                .ok_or_else(|| invalid("truncated varint"))?;
            self.pos += 1;
            if shift < 64 {
                value |= u64::from(b & 0x7f) << shift;
            }
            if b & 0x80 == 0 {
                return Ok(value);
            }
        }
        Err(invalid("varint too long"))
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(len)
            .filter(|&e| e <= self.buf.len())
            .ok_or_else(|| invalid("truncated field"))?;
        let out = &self.buf[self.pos..end];
        self.pos = end;
        Ok(out)
    }

    /// The next `(field number, value)`, or `None` at the end.
    pub(crate) fn next(&mut self) -> Result<Option<(u32, Value<'a>)>> {
        if self.pos >= self.buf.len() {
            return Ok(None);
        }
        let key = self.varint()?;
        let field = u32::try_from(key >> 3).map_err(|_| invalid("field number too large"))?;
        if field == 0 {
            return Err(invalid("field number zero"));
        }
        let value = match key & 7 {
            0 => Value::Varint(self.varint()?),
            1 => {
                let b = self.take(8)?;
                let mut w = [0; 8];
                w.copy_from_slice(b);
                Value::Fixed64(u64::from_le_bytes(w))
            }
            2 => {
                let len = usize::try_from(self.varint()?)
                    .map_err(|_| invalid("field length too large"))?;
                Value::Bytes(self.take(len)?)
            }
            5 => {
                let b = self.take(4)?;
                let mut w = [0; 4];
                w.copy_from_slice(b);
                Value::Fixed32(u32::from_le_bytes(w))
            }
            _ => return Err(invalid("unsupported wire type")),
        };
        Ok(Some((field, value)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_every_wire_type() {
        // field 1 varint 300, field 2 fixed64, field 3 bytes "hi",
        // field 4 fixed32, field 5 varint max.
        let mut msg = vec![0x08, 0xac, 0x02];
        msg.push(0x11);
        msg.extend_from_slice(&0x0102_0304_0506_0708u64.to_le_bytes());
        msg.extend_from_slice(&[0x1a, 2, b'h', b'i']);
        msg.push(0x25);
        msg.extend_from_slice(&0xdead_beefu32.to_le_bytes());
        msg.push(0x28);
        msg.extend_from_slice(&[0xff; 9]);
        msg.push(0x01);
        let mut r = Reader::new(&msg);
        let mut seen = Vec::new();
        while let Some((f, v)) = r.next().unwrap() {
            seen.push((f, v));
        }
        assert_eq!(seen.len(), 5);
        assert_eq!(seen[0].1.uint().unwrap(), 300);
        assert_eq!(seen[1].1.uint().unwrap(), 0x0102_0304_0506_0708);
        assert_eq!(seen[2].1.string().unwrap(), "hi");
        assert_eq!(seen[3].1.uint32().unwrap(), 0xdead_beef);
        assert_eq!(seen[4].1.uint().unwrap(), u64::MAX);
        assert!(seen[2].1.uint().is_err());
        assert!(seen[0].1.bytes().is_err());
    }

    #[test]
    fn rejects_malformed_input() {
        for bad in [
            &[0x08][..],      // truncated varint
            &[0x0a, 5, 1, 2], // length past the end
            &[0x09, 1, 2, 3], // short fixed64
            &[0x0d, 1],       // short fixed32
            &[0x0b],          // group start
            &[0x00, 0x00],    // field number 0
            &[
                0x08, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01,
            ],
        ] {
            let mut r = Reader::new(bad);
            let mut err = false;
            for _ in 0..4 {
                match r.next() {
                    Err(_) => {
                        err = true;
                        break;
                    }
                    Ok(None) => break,
                    Ok(Some(_)) => {}
                }
            }
            assert!(err, "{bad:?}");
        }
    }
}
