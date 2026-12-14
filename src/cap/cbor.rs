//! Strict deterministic CBOR (RFC 8949 §4.2.1) — a deliberately tiny subset.
//!
//! Supported items: unsigned integers, byte strings, text strings, arrays,
//! and maps with **text keys only**. Everything else (negative integers, tags,
//! floats, simple values, indefinite lengths) is rejected.
//!
//! The decoder is strict enough that `encode(decode(x)) == x` for every `x` it
//! accepts: integers/lengths must use the shortest form, map keys must be
//! strictly ascending in bytewise order of their encodings (which also rules
//! out duplicates), there may be no trailing bytes, and the input is capped at
//! [`MAX_TOKEN_BYTES`] with nesting capped at [`MAX_DEPTH`].

use thiserror::Error;

/// Hard cap on an encoded token / list (64 KiB).
pub const MAX_TOKEN_BYTES: usize = 64 * 1024;
/// Hard cap on container nesting.
pub const MAX_DEPTH: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CborError {
    #[error("cbor: input exceeds 65536 bytes")]
    TooLarge,
    #[error("cbor: nesting deeper than 16")]
    TooDeep,
    #[error("cbor: truncated input")]
    Truncated,
    #[error("cbor: trailing bytes after the item")]
    TrailingBytes,
    #[error("cbor: non-shortest integer or length encoding")]
    NonShortest,
    #[error("cbor: indefinite-length items are not allowed")]
    Indefinite,
    #[error("cbor: unsupported item (major type {0})")]
    Unsupported(u8),
    #[error("cbor: invalid UTF-8 in text string")]
    InvalidUtf8,
    #[error("cbor: map keys not strictly sorted")]
    UnsortedKeys,
    #[error("cbor: duplicate map key")]
    DuplicateKey,
}

/// A decoded CBOR item (restricted subset).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Uint(u64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Value>),
    /// Text-keyed map. Order is irrelevant on the encode side (keys are sorted
    /// canonically); decoded maps are in canonical order.
    Map(Vec<(String, Value)>),
}

// ---------------------------------------------------------------- encode

/// Encode to canonical bytes. Sorts map keys; rejects duplicate keys and
/// outputs over [`MAX_TOKEN_BYTES`].
pub fn encode(v: &Value) -> Result<Vec<u8>, CborError> {
    let mut out = Vec::new();
    enc(v, &mut out, 0)?;
    if out.len() > MAX_TOKEN_BYTES {
        return Err(CborError::TooLarge);
    }
    Ok(out)
}

fn head(out: &mut Vec<u8>, major: u8, n: u64) {
    let m = major << 5;
    if n < 24 {
        out.push(m | n as u8);
    } else if n <= 0xff {
        out.push(m | 24);
        out.push(n as u8);
    } else if n <= 0xffff {
        out.push(m | 25);
        out.extend_from_slice(&(n as u16).to_be_bytes());
    } else if n <= 0xffff_ffff {
        out.push(m | 26);
        out.extend_from_slice(&(n as u32).to_be_bytes());
    } else {
        out.push(m | 27);
        out.extend_from_slice(&n.to_be_bytes());
    }
}

fn enc(v: &Value, out: &mut Vec<u8>, depth: usize) -> Result<(), CborError> {
    if depth > MAX_DEPTH {
        return Err(CborError::TooDeep);
    }
    match v {
        Value::Uint(n) => head(out, 0, *n),
        Value::Bytes(b) => {
            head(out, 2, b.len() as u64);
            out.extend_from_slice(b);
        }
        Value::Text(s) => {
            head(out, 3, s.len() as u64);
            out.extend_from_slice(s.as_bytes());
        }
        Value::Array(items) => {
            head(out, 4, items.len() as u64);
            for i in items {
                enc(i, out, depth + 1)?;
            }
        }
        Value::Map(entries) => {
            let mut encoded: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(entries.len());
            for (k, val) in entries {
                let mut kb = Vec::new();
                head(&mut kb, 3, k.len() as u64);
                kb.extend_from_slice(k.as_bytes());
                let mut vb = Vec::new();
                enc(val, &mut vb, depth + 1)?;
                encoded.push((kb, vb));
            }
            encoded.sort_by(|a, b| a.0.cmp(&b.0));
            if encoded.windows(2).any(|w| w[0].0 == w[1].0) {
                return Err(CborError::DuplicateKey);
            }
            head(out, 5, encoded.len() as u64);
            for (kb, vb) in encoded {
                out.extend_from_slice(&kb);
                out.extend_from_slice(&vb);
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------- decode

/// Strictly decode exactly one item spanning the whole input.
pub fn decode(bytes: &[u8]) -> Result<Value, CborError> {
    if bytes.len() > MAX_TOKEN_BYTES {
        return Err(CborError::TooLarge);
    }
    let mut d = Dec { b: bytes, pos: 0 };
    let v = d.item(0)?;
    if d.pos != bytes.len() {
        return Err(CborError::TrailingBytes);
    }
    Ok(v)
}

struct Dec<'a> {
    b: &'a [u8],
    pos: usize,
}

impl<'a> Dec<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], CborError> {
        let end = self.pos.checked_add(n).ok_or(CborError::Truncated)?;
        let s = self.b.get(self.pos..end).ok_or(CborError::Truncated)?;
        self.pos = end;
        Ok(s)
    }

    fn head(&mut self) -> Result<(u8, u64), CborError> {
        let ib = self.take(1)?[0];
        let (major, ai) = (ib >> 5, ib & 31);
        let n = match ai {
            0..=23 => u64::from(ai),
            24 => {
                let v = u64::from(self.take(1)?[0]);
                if v < 24 {
                    return Err(CborError::NonShortest);
                }
                v
            }
            25 => {
                let v = u64::from(u16::from_be_bytes(self.take(2)?.try_into().unwrap()));
                if v <= 0xff {
                    return Err(CborError::NonShortest);
                }
                v
            }
            26 => {
                let v = u64::from(u32::from_be_bytes(self.take(4)?.try_into().unwrap()));
                if v <= 0xffff {
                    return Err(CborError::NonShortest);
                }
                v
            }
            27 => {
                let v = u64::from_be_bytes(self.take(8)?.try_into().unwrap());
                if v <= 0xffff_ffff {
                    return Err(CborError::NonShortest);
                }
                v
            }
            31 => return Err(CborError::Indefinite),
            _ => return Err(CborError::Unsupported(major)),
        };
        Ok((major, n))
    }

    fn len(&self, n: u64) -> Result<usize, CborError> {
        // Every element/byte needs at least one input byte, so a declared
        // length beyond the remaining input is truncation (and never allocates).
        let n = usize::try_from(n).map_err(|_| CborError::Truncated)?;
        if n > self.b.len() - self.pos {
            return Err(CborError::Truncated);
        }
        Ok(n)
    }

    fn item(&mut self, depth: usize) -> Result<Value, CborError> {
        if depth > MAX_DEPTH {
            return Err(CborError::TooDeep);
        }
        let (major, n) = self.head()?;
        match major {
            0 => Ok(Value::Uint(n)),
            2 => {
                let l = self.len(n)?;
                Ok(Value::Bytes(self.take(l)?.to_vec()))
            }
            3 => {
                let l = self.len(n)?;
                let s = std::str::from_utf8(self.take(l)?).map_err(|_| CborError::InvalidUtf8)?;
                Ok(Value::Text(s.to_owned()))
            }
            4 => {
                let l = self.len(n)?;
                let mut items = Vec::with_capacity(l.min(64));
                for _ in 0..l {
                    items.push(self.item(depth + 1)?);
                }
                Ok(Value::Array(items))
            }
            5 => {
                let l = self.len(n)?;
                let mut entries: Vec<(String, Value)> = Vec::with_capacity(l.min(64));
                let mut prev: Option<&'a [u8]> = None;
                for _ in 0..l {
                    let start = self.pos;
                    let key = match self.item(depth + 1)? {
                        Value::Text(s) => s,
                        _ => return Err(CborError::Unsupported(5)),
                    };
                    let input: &'a [u8] = self.b;
                    let kbytes = &input[start..self.pos];
                    if let Some(p) = prev {
                        match p.cmp(kbytes) {
                            std::cmp::Ordering::Less => {}
                            std::cmp::Ordering::Equal => return Err(CborError::DuplicateKey),
                            std::cmp::Ordering::Greater => return Err(CborError::UnsortedKeys),
                        }
                    }
                    prev = Some(kbytes);
                    let val = self.item(depth + 1)?;
                    entries.push((key, val));
                }
                Ok(Value::Map(entries))
            }
            m => Err(CborError::Unsupported(m)),
        }
    }
}

// ------------------------------------------------------- typed accessors

impl Value {
    pub fn into_uint(self) -> Result<u64, String> {
        match self {
            Value::Uint(n) => Ok(n),
            _ => Err("expected unsigned integer".into()),
        }
    }
    pub fn into_text(self) -> Result<String, String> {
        match self {
            Value::Text(s) => Ok(s),
            _ => Err("expected text string".into()),
        }
    }
    pub fn into_bytes(self) -> Result<Vec<u8>, String> {
        match self {
            Value::Bytes(b) => Ok(b),
            _ => Err("expected byte string".into()),
        }
    }
    pub fn into_array(self) -> Result<Vec<Value>, String> {
        match self {
            Value::Array(a) => Ok(a),
            _ => Err("expected array".into()),
        }
    }
    /// Fixed-size byte string.
    pub fn into_bytes_n<const N: usize>(self) -> Result<[u8; N], String> {
        let b = self.into_bytes()?;
        <[u8; N]>::try_from(b.as_slice()).map_err(|_| format!("expected {N}-byte string"))
    }
}

/// Field reader for a decoded map: required/optional lookup plus a final
/// unknown-key check, so schemas stay closed.
pub struct Fields(Vec<(String, Value)>);

impl Fields {
    pub fn new(v: Value) -> Result<Self, String> {
        match v {
            Value::Map(m) => Ok(Self(m)),
            _ => Err("expected map".into()),
        }
    }
    pub fn opt(&mut self, key: &str) -> Option<Value> {
        let i = self.0.iter().position(|(k, _)| k == key)?;
        Some(self.0.remove(i).1)
    }
    pub fn req(&mut self, key: &str) -> Result<Value, String> {
        self.opt(key)
            .ok_or_else(|| format!("missing field `{key}`"))
    }
    pub fn finish(self) -> Result<(), String> {
        match self.0.first() {
            None => Ok(()),
            Some((k, _)) => Err(format!("unknown field `{k}`")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Value {
        Value::Map(vec![
            ("zz".into(), Value::Uint(70_000)),
            (
                "a".into(),
                Value::Array(vec![Value::Text("x".into()), Value::Bytes(vec![1, 2])]),
            ),
            ("bb".into(), Value::Uint(300)),
        ])
    }

    #[test]
    fn roundtrip_is_canonical() {
        let bytes = encode(&sample()).unwrap();
        let v = decode(&bytes).unwrap();
        assert_eq!(encode(&v).unwrap(), bytes);
    }

    #[test]
    fn rejects_non_shortest_ints() {
        assert_eq!(decode(&[0x18, 0x05]), Err(CborError::NonShortest));
        assert_eq!(decode(&[0x19, 0x00, 0xff]), Err(CborError::NonShortest));
        assert_eq!(
            decode(&[0x1a, 0x00, 0x00, 0xff, 0xff]),
            Err(CborError::NonShortest)
        );
        assert_eq!(decode(&[0x18, 0x18]), Ok(Value::Uint(24)));
    }

    #[test]
    fn rejects_indefinite_and_unsupported() {
        assert_eq!(decode(&[0x9f, 0xff]), Err(CborError::Indefinite));
        assert_eq!(decode(&[0x5f, 0xff]), Err(CborError::Indefinite));
        assert!(matches!(decode(&[0x20]), Err(CborError::Unsupported(1))));
        assert!(matches!(decode(&[0xf4]), Err(CborError::Unsupported(7))));
        assert!(matches!(
            decode(&[0xc1, 0x01]),
            Err(CborError::Unsupported(6))
        ));
    }

    #[test]
    fn rejects_unsorted_and_duplicate_keys() {
        // {"b":1,"a":2}
        assert_eq!(
            decode(&[0xa2, 0x61, b'b', 1, 0x61, b'a', 2]),
            Err(CborError::UnsortedKeys)
        );
        // {"a":1,"a":2}
        assert_eq!(
            decode(&[0xa2, 0x61, b'a', 1, 0x61, b'a', 2]),
            Err(CborError::DuplicateKey)
        );
        // length-first ordering: "b" (1) before "aa" (2)
        assert!(decode(&[0xa2, 0x61, b'b', 1, 0x62, b'a', b'a', 2]).is_ok());
        assert_eq!(
            decode(&[0xa2, 0x62, b'a', b'a', 1, 0x61, b'b', 2]),
            Err(CborError::UnsortedKeys)
        );
    }

    #[test]
    fn rejects_trailing_truncated_and_oversize() {
        assert_eq!(decode(&[0x01, 0x00]), Err(CborError::TrailingBytes));
        assert_eq!(decode(&[0x42, 0x01]), Err(CborError::Truncated));
        assert_eq!(
            decode(&vec![0u8; MAX_TOKEN_BYTES + 1]),
            Err(CborError::TooLarge)
        );
        // absurd declared length must not allocate
        assert_eq!(
            decode(&[0x9b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]),
            Err(CborError::Truncated)
        );
    }

    #[test]
    fn rejects_deep_nesting() {
        let mut b = vec![0x81; MAX_DEPTH + 2];
        b.push(0x00);
        assert_eq!(decode(&b), Err(CborError::TooDeep));
    }

    #[test]
    fn rejects_bad_utf8() {
        assert_eq!(decode(&[0x61, 0xff]), Err(CborError::InvalidUtf8));
    }

    #[test]
    fn encode_rejects_duplicates_and_oversize() {
        let dup = Value::Map(vec![
            ("a".into(), Value::Uint(1)),
            ("a".into(), Value::Uint(2)),
        ]);
        assert_eq!(encode(&dup), Err(CborError::DuplicateKey));
        assert_eq!(
            encode(&Value::Bytes(vec![0; MAX_TOKEN_BYTES])),
            Err(CborError::TooLarge)
        );
    }
}
