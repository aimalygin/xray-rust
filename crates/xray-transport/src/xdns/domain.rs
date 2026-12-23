//! A domain the client tunnels under, as Xray-core's `NewDomain` reads it,
//! and the names it writes and reads under it.
use super::XdnsError;

pub(crate) const TYPE_A: u16 = 1;
pub(crate) const TYPE_CNAME: u16 = 5;
pub(crate) const TYPE_TXT: u16 = 16;
pub(crate) const TYPE_AAAA: u16 = 28;

/// The two low bits of the client id's first byte name the query's type.
pub(crate) fn type_bits(qtype: u16) -> u8 {
    match qtype {
        TYPE_A => 0,
        TYPE_CNAME => 1,
        TYPE_TXT => 2,
        _ => 3,
    }
}

/// Xray-core v26.12.22's default lower-case base32 alphabet for xdns.
const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

pub(crate) fn parse_alphabet(raw: &str) -> Result<[u8; 32], XdnsError> {
    if raw.is_empty() {
        return Ok(*ALPHABET);
    }
    let lower = raw.to_ascii_lowercase();
    if lower.len() != 32 {
        return Err(XdnsError::Domain("len(alphabet) != 32"));
    }
    if !lower
        .bytes()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        || lower
            .bytes()
            .enumerate()
            .any(|(i, c)| lower.as_bytes()[..i].contains(&c))
    {
        return Err(XdnsError::Domain("invalid alphabet"));
    }
    let mut alphabet = [0u8; 32];
    alphabet.copy_from_slice(lower.as_bytes());
    Ok(alphabet)
}

/// Go's `idna.Punycode.ToASCII`: raw punycode processing with label
/// validation but no UTS #46 mapping. Empty labels are left in place; the
/// caller trims and checks them. A label that is ASCII is kept as written;
/// a non-ASCII label is encoded with the `xn--` prefix, and an `xn--` label
/// must decode to non-ASCII text.
fn idna_to_ascii(name: &str) -> Result<String, String> {
    let mut parts: Vec<String> = name.split('.').map(str::to_owned).collect();
    for part in &mut parts {
        if part.is_empty() {
            continue;
        }
        if let Some(encoded) = part.strip_prefix("xn--") {
            let decoded = punycode_decode(encoded)
                .ok_or_else(|| format!("idna: invalid label {encoded:?}"))?;
            if decoded.is_ascii() {
                return Err(format!("idna: invalid label {encoded:?}"));
            }
            *part = decoded;
        }
        if !part.is_ascii() {
            let label = part.clone();
            *part =
                punycode_encode(&label).map_err(|_| format!("idna: invalid label {label:?}"))?;
        }
    }
    Ok(parts.join("."))
}

/// Go's `idna` punycode encoder over a label, with the `xn--` prefix.
fn punycode_encode(label: &str) -> Result<String, ()> {
    const BASE: i64 = 36;
    const TMIN: i64 = 1;
    const TMAX: i64 = 26;
    const INITIAL_BIAS: i64 = 72;
    const INITIAL_N: i64 = 128;
    let mut output = String::new();
    for c in label.chars() {
        if c == '\u{FFFD}' {
            return Err(());
        }
        if c.is_ascii() {
            output.push(c);
        }
    }
    let input: Vec<i64> = label.chars().map(|c| c as i64).collect();
    let b = output.len() as i64;
    if b > 0 {
        output.push('-');
    }
    let total = input.len() as i64;
    let mut h = b;
    let mut n = INITIAL_N;
    let mut delta: i64 = 0;
    let mut bias = INITIAL_BIAS;
    while h < total {
        let m = input.iter().copied().filter(|&c| c >= n).min().ok_or(())?;
        delta = delta
            .checked_add((m - n).checked_mul(h + 1).ok_or(())?)
            .ok_or(())?;
        n = m;
        for &c in &input {
            if c < n {
                delta = delta.checked_add(1).ok_or(())?;
            } else if c == n {
                let mut q = delta;
                let mut k = BASE;
                loop {
                    let t = if k <= bias {
                        TMIN
                    } else if k >= bias + TMAX {
                        TMAX
                    } else {
                        k - bias
                    };
                    if q < t {
                        break;
                    }
                    output.push(encode_digit(t + (q - t) % (BASE - t)));
                    q = (q - t) / (BASE - t);
                    k += BASE;
                }
                output.push(encode_digit(q));
                bias = adapt(delta, h + 1, h == b);
                delta = 0;
                h += 1;
            }
        }
        delta = delta.checked_add(1).ok_or(())?;
        n = n.checked_add(1).ok_or(())?;
    }
    Ok(format!("xn--{output}"))
}

fn encode_digit(digit: i64) -> char {
    if digit < 26 {
        (b'a' + digit as u8) as char
    } else {
        (b'0' + (digit - 26) as u8) as char
    }
}

fn adapt(mut delta: i64, num_points: i64, first: bool) -> i64 {
    delta /= if first { 700 } else { 2 };
    delta += delta / num_points;
    let mut k = 0;
    while delta > ((36 - 1) * 26) / 2 {
        delta /= 36 - 1;
        k += 36;
    }
    k + (36 - 1 + 1) * delta / (delta + 38)
}

/// Go's `idna` punycode decoder.
fn punycode_decode(encoded: &str) -> Option<String> {
    const BASE: i32 = 36;
    const TMIN: i32 = 1;
    const TMAX: i32 = 26;
    if encoded.is_empty() {
        return Some(String::new());
    }
    let start = encoded.rfind('-').map_or(0, |i| i + 1);
    if start == 1 {
        return None;
    }
    if start == encoded.len() {
        return Some(encoded[..encoded.len() - 1].to_owned());
    }
    let mut output: Vec<char> = if start == 0 {
        Vec::new()
    } else {
        encoded[..start - 1].chars().collect()
    };
    let madd = |a: i32, b: i32, c: i32| -> Option<i32> {
        let product = i64::from(b) * i64::from(c);
        (product <= i64::from(i32::MAX) - i64::from(a)).then(|| a + product as i32)
    };
    let adapt = |mut delta: i32, points: i32, first: bool| {
        delta /= if first { 700 } else { 2 };
        delta += delta / points;
        let mut k = 0;
        while delta > ((BASE - TMIN) * TMAX) / 2 {
            delta /= BASE - TMIN;
            k += BASE;
        }
        k + (BASE - TMIN + 1) * delta / (delta + 38)
    };
    let bytes = encoded.as_bytes();
    let mut pos = start;
    let (mut i, mut n, mut bias) = (0i32, 128i32, 72i32);
    while pos < bytes.len() {
        let old = i;
        let mut w = 1;
        let mut k = BASE;
        loop {
            let byte = *bytes.get(pos)?;
            let digit = match byte {
                b'0'..=b'9' => i32::from(byte - b'0') + 26,
                b'A'..=b'Z' => i32::from(byte - b'A'),
                b'a'..=b'z' => i32::from(byte - b'a'),
                _ => return None,
            };
            pos += 1;
            i = madd(i, digit, w)?;
            let t = if k <= bias {
                TMIN
            } else if k >= bias + TMAX {
                TMAX
            } else {
                k - bias
            };
            if digit < t {
                break;
            }
            w = madd(0, w, BASE - t)?;
            k += BASE;
        }
        if output.len() >= 256 {
            return None;
        }
        let x = output.len() as i32 + 1;
        bias = adapt(i - old, x, old == 0);
        n = n.wrapping_add(i / x);
        i %= x;
        let c = char::from_u32(u32::try_from(n).ok()?)?;
        output.insert(i as usize, c);
        i += 1;
    }
    Some(output.into_iter().collect())
}

/// `base32.NoPadding`'s `DecodedLen`.
fn decoded_len(n: usize) -> usize {
    n * 5 / 8
}

/// `base32.NoPadding`'s `EncodedLen`.
fn encoded_len(n: usize) -> usize {
    (n * 8).div_ceil(5)
}

/// One domain's name and what fits under it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Domain {
    /// The name as Go's `dnsmessage.Name` holds it: the configured bytes
    /// and a trailing dot.
    name: Vec<u8>,
    label_limit: usize,
    types: Vec<u16>,
    edns0: u16,
    alphabet: [u8; 32],
    /// The bytes one query's name carries.
    capacity: usize,
}

impl Domain {
    /// `NewDomain` without its IDNA check, which the configuration makes.
    /// It also refuses what Go accepts and then fails to pack, panicking at
    /// the first query: an empty label or one longer than 63 bytes.
    pub(crate) fn new(
        name: &str,
        len_limit: i32,
        label_limit: i32,
        types: &[u16],
        edns0: u16,
        alphabet: &str,
    ) -> Result<Self, XdnsError> {
        if name.contains("..") {
            return Err(XdnsError::Domain("the domain has an empty label"));
        }
        let len_limit = usize::try_from(len_limit)
            .ok()
            .filter(|limit| *limit <= 255)
            .ok_or(XdnsError::Domain("lenLimit must be 0 to 255"))?;
        let label_limit = usize::try_from(label_limit)
            .ok()
            .filter(|limit| *limit <= 63)
            .ok_or(XdnsError::Domain("labelLimit must be 0 to 63"))?;
        if types.is_empty() {
            return Err(XdnsError::Domain("a domain needs a record type"));
        }
        if types
            .iter()
            .any(|t| ![TYPE_A, TYPE_CNAME, TYPE_TXT, TYPE_AAAA].contains(t))
        {
            return Err(XdnsError::Domain(
                "record types must be A (1), CNAME (5), TXT (16) or AAAA (28)",
            ));
        }
        if edns0 != 0 && !(512..=4096).contains(&edns0) {
            return Err(XdnsError::Domain("edns0 must be 0 or 512 to 4096"));
        }
        let alphabet = parse_alphabet(alphabet)?;
        let ascii = idna_to_ascii(name).map_err(|_| XdnsError::Domain("invalid domain"))?;
        let ascii = ascii.trim_matches('.');
        if ascii.is_empty() {
            return Err(XdnsError::Domain("empty domain"));
        }
        if ascii
            .split('.')
            .any(|label| label.is_empty() || label.len() > 63)
            || ascii.len() + 1 > 255
        {
            return Err(XdnsError::Domain("invalid domain"));
        }
        let mut wire = ascii.as_bytes().to_vec();
        wire.push(b'.');
        if len_limit < wire.len() + 1 {
            return Err(XdnsError::Domain("lenLimit is shorter than the domain"));
        }
        let room = len_limit - wire.len() - 1;
        let labels = room / (label_limit + 1);
        let left = room % (label_limit + 1);
        let mut total = labels * label_limit;
        if left > 1 {
            total += left - 1;
        }
        let capacity = decoded_len(total);
        if capacity < 17 {
            return Err(XdnsError::Domain(
                "lenLimit and labelLimit leave a query under 17 bytes",
            ));
        }
        Ok(Self {
            name: wire,
            label_limit,
            types: types.to_vec(),
            edns0,
            alphabet,
            capacity,
        })
    }

    pub(crate) fn capacity(&self) -> usize {
        self.capacity
    }

    pub(crate) fn types(&self) -> &[u16] {
        &self.types
    }

    pub(crate) fn edns0(&self) -> u16 {
        self.edns0
    }

    pub(crate) fn has_type(&self, qtype: u16) -> bool {
        self.types.contains(&qtype)
    }

    /// `IsDomain`: whether `name` is longer than the domain and ends in it,
    /// whatever the ASCII case, label boundary or not.
    pub(crate) fn is_domain(&self, name: &[u8]) -> bool {
        name.len() > self.name.len()
            && name[name.len() - self.name.len()..].eq_ignore_ascii_case(&self.name)
    }

    /// `Encode`: `data` in lower-case base32, in labels of `labelLimit`
    /// characters, under the domain. The caller keeps `data` within the
    /// capacity.
    pub(crate) fn encode(&self, data: &[u8]) -> Vec<u8> {
        let encoded = base32_encode(data, &self.alphabet);
        let mut name = Vec::with_capacity(
            encoded.len() + encoded.len() / self.label_limit + 1 + self.name.len(),
        );
        for label in encoded.chunks(self.label_limit) {
            name.extend_from_slice(label);
            name.push(b'.');
        }
        name.extend_from_slice(&self.name);
        name
    }

    /// `Decode`: what a name under the domain carries, or nothing.
    pub(crate) fn decode(&self, name: &[u8]) -> Vec<u8> {
        if !self.is_domain(name) {
            return Vec::new();
        }
        let encoded: Vec<u8> = name[..name.len() - self.name.len()]
            .iter()
            .filter(|&&byte| byte != b'.')
            .map(u8::to_ascii_lowercase)
            .collect();
        base32_decode(&encoded, &self.alphabet).unwrap_or_default()
    }
}

fn base32_encode(data: &[u8], alphabet: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(encoded_len(data.len()));
    for chunk in data.chunks(5) {
        let mut block = [0u8; 5];
        block[..chunk.len()].copy_from_slice(chunk);
        let bits = u64::from_be_bytes([0, 0, 0, block[0], block[1], block[2], block[3], block[4]]);
        let chars = encoded_len(chunk.len());
        for i in 0..chars {
            out.push(alphabet[(bits >> (35 - 5 * i) & 31) as usize]);
        }
    }
    out
}

/// Go's `base32.StdEncoding.WithPadding(base32.NoPadding).Decode`, quirks
/// and all: carriage returns and line feeds are skipped; a final group of
/// one, three or six characters yields nothing rather than an error; and
/// since `byte(NoPadding)` is 0xFF, a 0xFF byte near the end is read as
/// padding.
fn base32_decode(input: &[u8], alphabet: &[u8; 32]) -> Option<Vec<u8>> {
    const PAD: u8 = 0xFF;
    let src: Vec<u8> = input
        .iter()
        .copied()
        .filter(|&byte| byte != b'\r' && byte != b'\n')
        .collect();
    let mut src = &src[..];
    let mut out = Vec::with_capacity(decoded_len(src.len()));
    let mut end = false;
    while !src.is_empty() && !end {
        let mut block = [0u8; 8];
        let mut length = 8;
        let mut j = 0;
        while j < 8 {
            let Some((&byte, rest)) = src.split_first() else {
                length = j;
                end = true;
                break;
            };
            src = rest;
            if byte == PAD && j >= 2 && src.len() < 8 {
                if src.len() + j < 7 {
                    return None;
                }
                for k in 0..7 - j {
                    if src.len() > k && src[k] != PAD {
                        return None;
                    }
                }
                length = j;
                end = true;
                if matches!(length, 1 | 3 | 6) {
                    return None;
                }
                break;
            }
            block[j] = alphabet.iter().position(|&c| c == byte)? as u8;
            j += 1;
        }
        let bits = block
            .iter()
            .fold(0u64, |acc, &value| acc << 5 | u64::from(value));
        let bytes = match length {
            8 => 5,
            7 => 4,
            5 => 3,
            4 => 2,
            2 => 1,
            _ => 0,
        };
        for i in 0..bytes {
            out.push((bits >> (32 - 8 * i)) as u8);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests;
