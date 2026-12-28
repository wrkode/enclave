//! Just enough of DER to read keys and certificates: strict, definite lengths, one-byte tags.

pub const SEQUENCE: u8 = 0x30;
pub const OID: u8 = 0x06;
pub const BIT_STRING: u8 = 0x03;
pub const OCTET_STRING: u8 = 0x04;
pub const BOOLEAN: u8 = 0x01;
pub const UTF8_STRING: u8 = 0x0c;

/// One element: its tag, its contents, and the whole encoding including the header.
#[derive(Clone, Copy, Debug)]
pub struct Tlv<'a> {
    pub tag: u8,
    pub value: &'a [u8],
    pub raw: &'a [u8],
}

/// Reads the elements of a sequence one after another.
#[derive(Clone, Copy, Debug)]
pub struct Reader<'a> {
    rest: &'a [u8],
}

pub type Result<T> = std::result::Result<T, String>;

impl<'a> Reader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Reader { rest: data }
    }

    pub fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }

    pub fn read(&mut self) -> Result<Tlv<'a>> {
        let data = self.rest;
        let (&tag, after_tag) = data.split_first().ok_or("unexpected end of data")?;
        if tag & 0x1f == 0x1f {
            return Err("multi-byte tags are not used here".to_string());
        }
        let (&first, mut after_len) = after_tag.split_first().ok_or("missing length")?;
        let len = if first < 0x80 {
            first as usize
        } else {
            let count = (first & 0x7f) as usize;
            if count == 0 || count > 4 {
                return Err("indefinite or oversized length".to_string());
            }
            if after_len.len() < count {
                return Err("truncated length".to_string());
            }
            let (bytes, rest) = after_len.split_at(count);
            after_len = rest;
            if bytes[0] == 0 {
                return Err("length not minimally encoded".to_string());
            }
            let len = bytes.iter().fold(0usize, |n, b| (n << 8) | *b as usize);
            if len < 0x80 {
                return Err("length not minimally encoded".to_string());
            }
            len
        };
        if after_len.len() < len {
            return Err("element longer than its container".to_string());
        }
        let header = data.len() - after_len.len();
        let (value, rest) = after_len.split_at(len);
        self.rest = rest;
        Ok(Tlv {
            tag,
            value,
            raw: &data[..header + len],
        })
    }

    pub fn expect(&mut self, tag: u8) -> Result<Tlv<'a>> {
        let tlv = self.read()?;
        if tlv.tag != tag {
            return Err(format!("expected tag {tag:#04x}, found {:#04x}", tlv.tag));
        }
        Ok(tlv)
    }

    /// The next element when it has `tag`, leaving the reader where it was otherwise.
    pub fn optional(&mut self, tag: u8) -> Result<Option<Tlv<'a>>> {
        match self.rest.first() {
            Some(&found) if found == tag => self.read().map(Some),
            _ => Ok(None),
        }
    }
}

/// Reads `data` as exactly one element with `tag`.
pub fn single(data: &[u8], tag: u8) -> Result<Tlv<'_>> {
    let mut reader = Reader::new(data);
    let tlv = reader.expect(tag)?;
    if !reader.is_empty() {
        return Err("trailing data".to_string());
    }
    Ok(tlv)
}

/// Encodes an element, for rebuilding a structure with a part left out.
pub fn encode(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = value.len();
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes: Vec<u8> = len
            .to_be_bytes()
            .into_iter()
            .skip_while(|b| *b == 0)
            .collect();
        out.push(0x80 | bytes.len() as u8);
        out.extend(bytes);
    }
    out.extend_from_slice(value);
    out
}

/// The contents of a bit string whose length is a whole number of bytes.
pub fn bit_string_bytes<'a>(tlv: &Tlv<'a>) -> Result<&'a [u8]> {
    match tlv.value.split_first() {
        Some((0, bytes)) => Ok(bytes),
        _ => Err("bit string with unused bits".to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_and_long_lengths_round_trip() {
        for len in [0usize, 1, 127, 128, 255, 256, 70_000] {
            let value = vec![7u8; len];
            let encoded = encode(OCTET_STRING, &value);
            let tlv = single(&encoded, OCTET_STRING).unwrap();
            assert_eq!(tlv.value, &value[..]);
            assert_eq!(tlv.raw, &encoded[..]);
        }
    }

    #[test]
    fn malformed_encodings_are_refused() {
        for bad in [
            &[0x30, 0x80, 0x00, 0x00][..],      // indefinite length
            &[0x04, 0x81, 0x05, 1, 2, 3, 4, 5], // long form for a short length
            &[0x04, 0x82, 0x00, 0x90],          // leading zero in the length
            &[0x04, 0x05, 1, 2],                // longer than the data
            &[0x1f, 0x01, 0x00],                // multi-byte tag
            &[0x04, 0x01, 0x00, 0x00],          // trailing data
        ] {
            assert!(single(bad, bad[0]).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn optional_elements_are_skipped_only_when_absent() {
        let mut data = encode(BOOLEAN, &[0xff]);
        data.extend(encode(OCTET_STRING, b"x"));
        let mut reader = Reader::new(&data);
        assert!(reader.optional(OID).unwrap().is_none());
        assert!(reader.optional(BOOLEAN).unwrap().is_some());
        assert_eq!(reader.expect(OCTET_STRING).unwrap().value, b"x");
        assert!(reader.is_empty());
    }
}
