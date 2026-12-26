// Copyright 2026 Rattle Foundation contributors
// SPDX-License-Identifier: Apache-2.0
//! SHA3-256, SHA3-512, SHAKE128 and SHAKE256 (FIPS 202), for `mlkem768`.
//!
//! All four are one sponge over the permutation Keccak-f\[1600\] (sections 3 to 6). They differ in the rate (how
//! many bytes of the state take input or give output between two permutations) and in the bits appended to the
//! message before the padding: `01` for SHA-3 (section 6.1), `1111` for SHAKE (section 6.2). With the first bit of
//! the padding `pad10*1` (section 5.1) that is the byte `0x06` for SHA-3 and `0x1F` for SHAKE.
//!
//! SHAKE takes the message in pieces and gives its output in pieces: `new`, `update` any number of times,
//! `finalize`, then `squeeze` any number of times. `finalize` consumes the value, so nothing can be added after
//! output has started. [`shake128`] and [`shake256`] do it in one call.
//!
//! No branch and no index depends on the data: they depend on lengths and positions only. Nothing checks that by
//! machine, and the state is not wiped from memory. Tested, not proved.

/// The rate in bytes of SHA3-256 and SHAKE256.
const RATE_256: usize = 136;
/// The rate in bytes of SHA3-512.
const RATE_512: usize = 72;
/// The rate in bytes of SHAKE128.
const RATE_128: usize = 168;

/// The bits `01` of SHA-3 and the first bit of the padding.
const SHA3_SUFFIX: u8 = 0x06;
/// The bits `1111` of SHAKE and the first bit of the padding.
const SHAKE_SUFFIX: u8 = 0x1f;

/// The round constants of the step iota (FIPS 202 section 3.2.5), for the 24 rounds.
const ROUND_CONSTANTS: [u64; 24] = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
    0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
    0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
];

/// The offsets of the step rho (table 2), for the lane (x, y) at index `x + 5 * y`.
const ROTATIONS: [u32; 25] = [
    0, 1, 62, 28, 27,
    36, 44, 6, 55, 20,
    3, 10, 43, 25, 39,
    41, 45, 15, 21, 8,
    18, 2, 61, 56, 14,
];

/// Keccak-f\[1600\]: 24 rounds of theta, rho, pi, chi and iota. The lane (x, y) is `a[x + 5 * y]`.
fn permute(a: &mut [u64; 25]) {
    for round in 0..24 {
        // theta
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
        }
        for x in 0..5 {
            let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            for y in 0..5 {
                a[x + 5 * y] ^= d;
            }
        }
        // rho and pi: the lane (x, y), rotated, goes to (y, 2x + 3y).
        let mut b = [0u64; 25];
        for x in 0..5 {
            for y in 0..5 {
                b[y + 5 * ((2 * x + 3 * y) % 5)] = a[x + 5 * y].rotate_left(ROTATIONS[x + 5 * y]);
            }
        }
        // chi
        for y in 0..5 {
            for x in 0..5 {
                a[x + 5 * y] = b[x + 5 * y] ^ (!b[(x + 1) % 5 + 5 * y] & b[(x + 2) % 5 + 5 * y]);
            }
        }
        // iota
        a[0] ^= ROUND_CONSTANTS[round];
    }
}

/// The sponge construction (section 4): absorbing, then squeezing.
struct Sponge {
    state: [u64; 25],
    rate: usize,
    /// The bytes of the current block that are used, `0..rate` while absorbing and `0..=rate` while squeezing.
    used: usize,
}

impl Sponge {
    fn new(rate: usize) -> Sponge {
        Sponge { state: [0; 25], rate, used: 0 }
    }

    /// XORs a byte into the state: byte `i` of the state is byte `i % 8` of the lane `i / 8`, little-endian
    /// (appendix B.1).
    fn xor_byte(&mut self, i: usize, byte: u8) {
        self.state[i / 8] ^= u64::from(byte) << (8 * (i % 8));
    }

    fn absorb(&mut self, data: &[u8]) {
        for i in 0..data.len() {
            self.xor_byte(self.used, data[i]);
            self.used += 1;
            if self.used == self.rate {
                permute(&mut self.state);
                self.used = 0;
            }
        }
    }

    /// Appends the suffix and the padding. After this only `squeeze` may be called.
    fn pad(&mut self, suffix: u8) {
        self.xor_byte(self.used, suffix);
        self.xor_byte(self.rate - 1, 0x80);
        permute(&mut self.state);
        self.used = 0;
    }

    fn squeeze(&mut self, out: &mut [u8]) {
        for i in 0..out.len() {
            if self.used == self.rate {
                permute(&mut self.state);
                self.used = 0;
            }
            out[i] = (self.state[self.used / 8] >> (8 * (self.used % 8))) as u8;
            self.used += 1;
        }
    }
}

/// SHA3-256 (section 6.1).
pub fn sha3_256(data: &[u8]) -> [u8; 32] {
    let mut sponge = Sponge::new(RATE_256);
    sponge.absorb(data);
    sponge.pad(SHA3_SUFFIX);
    let mut out = [0u8; 32];
    sponge.squeeze(&mut out);
    out
}

/// SHA3-512 of the parts one after the other.
pub(crate) fn sha3_512_parts(parts: &[&[u8]]) -> [u8; 64] {
    let mut sponge = Sponge::new(RATE_512);
    for i in 0..parts.len() {
        sponge.absorb(parts[i]);
    }
    sponge.pad(SHA3_SUFFIX);
    let mut out = [0u8; 64];
    sponge.squeeze(&mut out);
    out
}

/// SHA3-512 (section 6.1).
pub fn sha3_512(data: &[u8]) -> [u8; 64] {
    sha3_512_parts(&[data])
}

/// SHAKE128 (section 6.2), taking its message in pieces.
pub struct Shake128 {
    sponge: Sponge,
}

impl Shake128 {
    pub fn new() -> Shake128 {
        Shake128 { sponge: Sponge::new(RATE_128) }
    }

    /// Adds `data` to the message.
    pub fn update(&mut self, data: &[u8]) {
        self.sponge.absorb(data);
    }

    /// Ends the message.
    pub fn finalize(mut self) -> ShakeOutput {
        self.sponge.pad(SHAKE_SUFFIX);
        ShakeOutput { sponge: self.sponge }
    }
}

/// SHAKE256 (section 6.2), taking its message in pieces.
pub struct Shake256 {
    sponge: Sponge,
}

impl Shake256 {
    pub fn new() -> Shake256 {
        Shake256 { sponge: Sponge::new(RATE_256) }
    }

    /// Adds `data` to the message.
    pub fn update(&mut self, data: &[u8]) {
        self.sponge.absorb(data);
    }

    /// Ends the message.
    pub fn finalize(mut self) -> ShakeOutput {
        self.sponge.pad(SHAKE_SUFFIX);
        ShakeOutput { sponge: self.sponge }
    }
}

/// The output of SHAKE128 or SHAKE256, of any length.
pub struct ShakeOutput {
    sponge: Sponge,
}

impl ShakeOutput {
    /// The next `out.len()` bytes of the output.
    pub fn squeeze(&mut self, out: &mut [u8]) {
        self.sponge.squeeze(out);
    }
}

/// Fills `out` with SHAKE128 of `data`.
pub fn shake128(data: &[u8], out: &mut [u8]) {
    let mut shake = Shake128::new();
    shake.update(data);
    shake.finalize().squeeze(out);
}

/// Fills `out` with SHAKE256 of `data`.
pub fn shake256(data: &[u8], out: &mut [u8]) {
    let mut shake = Shake256::new();
    shake.update(data);
    shake.finalize().squeeze(out);
}


#[cfg(test)]
mod tests {
    use super::*;

    /// The vectors of `testdata/fips202/sha3.txt` (NIST CAVP and, for the long outputs, `hashlib`).
    const VECTORS: &str = include_str!("../testdata/fips202/sha3.txt");

    fn unhex(s: &str) -> Vec<u8> {
        if s == "-" {
            return Vec::new();
        }
        (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
    }

    /// The function, the message and the output of each vector.
    fn vectors() -> Vec<(&'static str, Vec<u8>, Vec<u8>)> {
        let mut all = Vec::new();
        for line in VECTORS.lines().filter(|line| !line.starts_with('#')) {
            let mut fields = line.split_whitespace();
            let name = fields.next().unwrap();
            all.push((name, unhex(fields.next().unwrap()), unhex(fields.next().unwrap())));
        }
        assert_eq!(all.len(), 48);
        all
    }

    /// The output of SHAKE with the message given in pieces of `give` bytes and the output taken in pieces of
    /// `take` bytes.
    fn in_pieces(name: &str, message: &[u8], length: usize, give: usize, take: usize) -> Vec<u8> {
        let mut output = if name == "shake128" {
            let mut shake = Shake128::new();
            message.chunks(give).for_each(|piece| shake.update(piece));
            shake.finalize()
        } else {
            let mut shake = Shake256::new();
            message.chunks(give).for_each(|piece| shake.update(piece));
            shake.finalize()
        };
        let mut out = vec![0; length];
        out.chunks_mut(take).for_each(|piece| output.squeeze(piece));
        out
    }

    #[test]
    fn sha3_256_and_sha3_512_give_the_nist_digests() {
        let mut count = 0;
        for (name, message, digest) in vectors() {
            match name {
                "sha3_256" => assert_eq!(sha3_256(&message)[..], digest[..], "{} bytes", message.len()),
                "sha3_512" => assert_eq!(sha3_512(&message)[..], digest[..], "{} bytes", message.len()),
                _ => continue,
            }
            count += 1;
        }
        assert_eq!(count, 18);
    }

    #[test]
    fn shake128_and_shake256_give_the_nist_output_in_one_call_and_in_pieces() {
        let mut count = 0;
        for (name, message, output) in vectors() {
            let mut out = vec![0; output.len()];
            match name {
                "shake128" => shake128(&message, &mut out),
                "shake256" => shake256(&message, &mut out),
                _ => continue,
            }
            assert_eq!(out, output, "{name} of {} bytes", message.len());
            for (give, take) in [(1, 1), (3, 3), (71, 135), (136, 136), (137, 167), (168, 168), (169, 169)] {
                assert_eq!(in_pieces(name, &message, output.len(), give, take), output, "{name} {give} {take}");
            }
            count += 1;
        }
        assert_eq!(count, 30);
    }

    #[test]
    fn sha3_512_takes_parts_as_one_message() {
        let message: Vec<u8> = (0..300).map(|i| i as u8).collect();
        for cut in [0, 1, 71, 72, 73, 299, 300] {
            assert_eq!(sha3_512_parts(&[&message[..cut], &message[cut..]]), sha3_512(&message));
        }
    }
}
