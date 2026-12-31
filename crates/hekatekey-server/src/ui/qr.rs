//! Pure-Rust, zero-unsafe ISO/IEC 18004 QR Code SVG path generator.
//!
//! Encodes UTF-8 byte payloads (such as `otpauth://totp/...` URIs) at Error
//! Correction Level M across QR Versions 1..=16 (up to 450 bytes), emitting a
//! single compact SVG `<path>` string with a 4-module quiet zone so templates
//! can render inline SVG without raw HTML injection or client-side scripts.

use serde::Serialize;

/// Quiet zone width (in modules) around every side of the QR symbol.
const QUIET_ZONE: usize = 4;

/// Maximum UTF-8 payload length accepted by the encoder (Version 16, Level M
/// holds up to 450 byte-mode characters).
pub const MAX_QR_INPUT_BYTES: usize = 450;

/// Rendered QR symbol geometry safe for direct template attribute interpolation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct QrSvg {
    /// Square `viewBox` width and height in QR modules (including quiet zone).
    pub size: usize,
    /// SVG `<path d="...">` data containing only `M`, `h`, `v`, `z`, `-`,
    /// digits, and spaces.
    pub path: String,
}

/// Version metadata for Error Correction Level M (ISO/IEC 18004 Table 9 &
/// Annex E).
struct VersionSpec {
    version: usize,
    total_codewords: usize,
    ec_per_block: usize,
    group1_blocks: usize,
    group1_data: usize,
    group2_blocks: usize,
    group2_data: usize,
    alignments: &'static [usize],
}

impl VersionSpec {
    const fn data_codewords(&self) -> usize {
        self.group1_blocks * self.group1_data + self.group2_blocks * self.group2_data
    }

    const fn matrix_size(&self) -> usize {
        4 * self.version + 17
    }

    /// Maximum UTF-8 byte payload in byte mode for this version at Level M.
    const fn byte_capacity(&self) -> usize {
        let count_bits = if self.version < 10 { 8 } else { 16 };
        let header_bits = 4 + count_bits;
        (self.data_codewords() * 8 - header_bits) / 8
    }
}

const VERSIONS_M: [VersionSpec; 16] = [
    VersionSpec {
        version: 1,
        total_codewords: 26,
        ec_per_block: 10,
        group1_blocks: 1,
        group1_data: 16,
        group2_blocks: 0,
        group2_data: 0,
        alignments: &[],
    },
    VersionSpec {
        version: 2,
        total_codewords: 44,
        ec_per_block: 16,
        group1_blocks: 1,
        group1_data: 28,
        group2_blocks: 0,
        group2_data: 0,
        alignments: &[6, 18],
    },
    VersionSpec {
        version: 3,
        total_codewords: 70,
        ec_per_block: 26,
        group1_blocks: 1,
        group1_data: 44,
        group2_blocks: 0,
        group2_data: 0,
        alignments: &[6, 22],
    },
    VersionSpec {
        version: 4,
        total_codewords: 100,
        ec_per_block: 18,
        group1_blocks: 2,
        group1_data: 32,
        group2_blocks: 0,
        group2_data: 0,
        alignments: &[6, 26],
    },
    VersionSpec {
        version: 5,
        total_codewords: 134,
        ec_per_block: 24,
        group1_blocks: 2,
        group1_data: 43,
        group2_blocks: 0,
        group2_data: 0,
        alignments: &[6, 30],
    },
    VersionSpec {
        version: 6,
        total_codewords: 172,
        ec_per_block: 16,
        group1_blocks: 4,
        group1_data: 27,
        group2_blocks: 0,
        group2_data: 0,
        alignments: &[6, 34],
    },
    VersionSpec {
        version: 7,
        total_codewords: 196,
        ec_per_block: 18,
        group1_blocks: 4,
        group1_data: 31,
        group2_blocks: 0,
        group2_data: 0,
        alignments: &[6, 22, 38],
    },
    VersionSpec {
        version: 8,
        total_codewords: 242,
        ec_per_block: 22,
        group1_blocks: 2,
        group1_data: 38,
        group2_blocks: 2,
        group2_data: 39,
        alignments: &[6, 24, 42],
    },
    VersionSpec {
        version: 9,
        total_codewords: 292,
        ec_per_block: 22,
        group1_blocks: 3,
        group1_data: 36,
        group2_blocks: 2,
        group2_data: 37,
        alignments: &[6, 26, 46],
    },
    VersionSpec {
        version: 10,
        total_codewords: 346,
        ec_per_block: 26,
        group1_blocks: 4,
        group1_data: 43,
        group2_blocks: 1,
        group2_data: 44,
        alignments: &[6, 28, 50],
    },
    VersionSpec {
        version: 11,
        total_codewords: 404,
        ec_per_block: 30,
        group1_blocks: 1,
        group1_data: 50,
        group2_blocks: 4,
        group2_data: 51,
        alignments: &[6, 30, 54],
    },
    VersionSpec {
        version: 12,
        total_codewords: 466,
        ec_per_block: 22,
        group1_blocks: 6,
        group1_data: 36,
        group2_blocks: 2,
        group2_data: 37,
        alignments: &[6, 32, 58],
    },
    VersionSpec {
        version: 13,
        total_codewords: 532,
        ec_per_block: 22,
        group1_blocks: 8,
        group1_data: 37,
        group2_blocks: 1,
        group2_data: 38,
        alignments: &[6, 34, 62],
    },
    VersionSpec {
        version: 14,
        total_codewords: 581,
        ec_per_block: 24,
        group1_blocks: 4,
        group1_data: 40,
        group2_blocks: 5,
        group2_data: 41,
        alignments: &[6, 26, 46, 66],
    },
    VersionSpec {
        version: 15,
        total_codewords: 655,
        ec_per_block: 24,
        group1_blocks: 5,
        group1_data: 41,
        group2_blocks: 5,
        group2_data: 42,
        alignments: &[6, 26, 48, 70],
    },
    VersionSpec {
        version: 16,
        total_codewords: 733,
        ec_per_block: 28,
        group1_blocks: 7,
        group1_data: 45,
        group2_blocks: 3,
        group2_data: 46,
        alignments: &[6, 26, 50, 74],
    },
];

/// Encode `input` as an ISO/IEC 18004 QR Code (Error Correction Level M) and
/// return its SVG `<path>` geometry, or `None` when `input` is empty or exceeds
/// [`MAX_QR_INPUT_BYTES`].
pub fn encode_svg(input: &str) -> Option<QrSvg> {
    let bytes = input.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_QR_INPUT_BYTES {
        return None;
    }
    let spec = VERSIONS_M
        .iter()
        .find(|v| bytes.len() <= v.byte_capacity())?;
    let matrix = build_matrix(spec, bytes);
    Some(matrix_to_svg(&matrix))
}

fn build_matrix(spec: &VersionSpec, payload: &[u8]) -> Matrix {
    let data = encode_data_codewords(spec, payload);
    let stream = interleave_with_ec(spec, &data);
    let mut base = Matrix::new(spec.matrix_size());
    place_function_patterns(spec, &mut base);
    place_data_bits(&mut base, &stream);

    let mut best_mask = 0u8;
    let mut best_penalty = u32::MAX;
    let mut best_matrix = base.clone();

    for mask in 0u8..8 {
        let mut candidate = base.clone();
        apply_mask(&mut candidate, mask);
        write_format_info(&mut candidate, mask);
        if spec.version >= 7 {
            write_version_info(&mut candidate, spec.version);
        }
        let penalty = penalty_score(&candidate);
        if penalty < best_penalty {
            best_penalty = penalty;
            best_mask = mask;
            best_matrix = candidate;
        }
    }
    let _ = best_mask;
    best_matrix
}

#[derive(Clone)]
struct Matrix {
    size: usize,
    dark: Vec<bool>,
    function: Vec<bool>,
}

impl Matrix {
    fn new(size: usize) -> Self {
        let len = size * size;
        Self {
            size,
            dark: vec![false; len],
            function: vec![false; len],
        }
    }

    fn idx(&self, row: usize, col: usize) -> usize {
        row * self.size + col
    }

    fn get(&self, row: usize, col: usize) -> bool {
        self.dark[self.idx(row, col)]
    }

    fn is_function(&self, row: usize, col: usize) -> bool {
        self.function[self.idx(row, col)]
    }

    fn set_function(&mut self, row: usize, col: usize, is_dark: bool) {
        let i = self.idx(row, col);
        self.dark[i] = is_dark;
        self.function[i] = true;
    }

    fn set_data(&mut self, row: usize, col: usize, is_dark: bool) {
        let i = self.idx(row, col);
        self.dark[i] = is_dark;
    }
}

fn encode_data_codewords(spec: &VersionSpec, payload: &[u8]) -> Vec<u8> {
    let mut bits = Vec::with_capacity(spec.data_codewords() * 8);
    // Mode indicator: Byte mode (0100).
    push_bits(&mut bits, 0b0100, 4);
    // Character count indicator (8 bits for v1..=9, 16 bits for v10..=16).
    let count_bits = if spec.version < 10 { 8 } else { 16 };
    push_bits(&mut bits, payload.len() as u32, count_bits);
    for &byte in payload {
        push_bits(&mut bits, u32::from(byte), 8);
    }
    let capacity_bits = spec.data_codewords() * 8;
    let terminator = (capacity_bits - bits.len()).min(4);
    push_bits(&mut bits, 0, terminator);
    while !bits.len().is_multiple_of(8) {
        bits.push(false);
    }
    let mut codewords = Vec::with_capacity(spec.data_codewords());
    for chunk in bits.as_chunks::<8>().0 {
        let mut byte = 0u8;
        for &bit in chunk {
            byte = (byte << 1) | u8::from(bit);
        }
        codewords.push(byte);
    }
    let pad = [0xECu8, 0x11u8];
    let mut pad_idx = 0usize;
    while codewords.len() < spec.data_codewords() {
        codewords.push(pad[pad_idx & 1]);
        pad_idx += 1;
    }
    codewords
}

fn push_bits(out: &mut Vec<bool>, value: u32, count: usize) {
    for shift in (0..count).rev() {
        out.push(((value >> shift) & 1) != 0);
    }
}

fn interleave_with_ec(spec: &VersionSpec, data: &[u8]) -> Vec<u8> {
    let generator = rs_generator(spec.ec_per_block);
    let mut data_blocks: Vec<&[u8]> = Vec::with_capacity(spec.group1_blocks + spec.group2_blocks);
    let mut ec_blocks: Vec<Vec<u8>> = Vec::with_capacity(spec.group1_blocks + spec.group2_blocks);

    let mut offset = 0usize;
    for _ in 0..spec.group1_blocks {
        let block = &data[offset..offset + spec.group1_data];
        offset += spec.group1_data;
        ec_blocks.push(rs_remainder(block, &generator));
        data_blocks.push(block);
    }
    for _ in 0..spec.group2_blocks {
        let block = &data[offset..offset + spec.group2_data];
        offset += spec.group2_data;
        ec_blocks.push(rs_remainder(block, &generator));
        data_blocks.push(block);
    }

    let max_data_len = spec.group1_data.max(spec.group2_data);
    let mut out = Vec::with_capacity(spec.total_codewords);
    for col in 0..max_data_len {
        for block in &data_blocks {
            if let Some(&byte) = block.get(col) {
                out.push(byte);
            }
        }
    }
    for col in 0..spec.ec_per_block {
        for block in &ec_blocks {
            out.push(block[col]);
        }
    }
    out
}

/// Multiply two elements in GF(2^8) modulo `x^8 + x^4 + x^3 + x^2 + 1` (`0x11d`).
fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut acc = 0u8;
    for _ in 0..8 {
        if (b & 1) != 0 {
            acc ^= a;
        }
        let hi = (a & 0x80) != 0;
        a <<= 1;
        if hi {
            a ^= 0x1D;
        }
        b >>= 1;
    }
    acc
}

/// Compute Reed-Solomon generator polynomial of degree `ec_len` with leading
/// coefficient `1` omitted.
fn rs_generator(ec_len: usize) -> Vec<u8> {
    let mut coeffs = vec![0u8; ec_len];
    coeffs[ec_len - 1] = 1;
    let mut root = 1u8;
    for _ in 0..ec_len {
        for i in 0..ec_len {
            let next = if i + 1 < ec_len { coeffs[i + 1] } else { 0 };
            coeffs[i] = gf_mul(coeffs[i], root) ^ next;
        }
        root = gf_mul(root, 0x02);
    }
    coeffs
}

fn rs_remainder(data: &[u8], generator: &[u8]) -> Vec<u8> {
    let mut rem = vec![0u8; generator.len()];
    for &byte in data {
        let factor = byte ^ rem[0];
        rem.rotate_left(1);
        rem[generator.len() - 1] = 0;
        for (slot, &g) in rem.iter_mut().zip(generator.iter()) {
            *slot ^= gf_mul(g, factor);
        }
    }
    rem
}

fn place_function_patterns(spec: &VersionSpec, matrix: &mut Matrix) {
    let n = matrix.size;

    // 1. Finder patterns + white separators at top-left, top-right, bottom-left.
    place_finder(matrix, 0, 0);
    place_finder(matrix, 0, n - 7);
    place_finder(matrix, n - 7, 0);

    // 2. Timing patterns on row 6 and column 6.
    for i in 8..(n - 8) {
        let dark = i.is_multiple_of(2);
        matrix.set_function(6, i, dark);
        matrix.set_function(i, 6, dark);
    }

    // 3. Alignment patterns (skipping centers overlapping finder patterns).
    for &r in spec.alignments {
        for &c in spec.alignments {
            let overlaps_finder =
                (r <= 8 && c <= 8) || (r <= 8 && c >= n - 9) || (r >= n - 9 && c <= 8);
            if !overlaps_finder {
                place_alignment(matrix, r, c);
            }
        }
    }

    // 4. Reserve format information modules + dark module `(4*v + 9, 8)`.
    for i in 0..9 {
        if i != 6 {
            matrix.set_function(8, i, false);
            matrix.set_function(i, 8, false);
        }
    }
    for i in 0..8 {
        matrix.set_function(8, n - 1 - i, false);
        matrix.set_function(n - 1 - i, 8, false);
    }
    matrix.set_function(4 * spec.version + 9, 8, true);

    // 5. Reserve version information modules for versions >= 7.
    if spec.version >= 7 {
        for i in 0..6 {
            for j in 0..3 {
                matrix.set_function(i, n - 11 + j, false);
                matrix.set_function(n - 11 + j, i, false);
            }
        }
    }
}

fn place_finder(matrix: &mut Matrix, top: usize, left: usize) {
    let n = matrix.size as isize;
    for dr in -1isize..=7 {
        for dc in -1isize..=7 {
            let r = top as isize + dr;
            let c = left as isize + dc;
            if r < 0 || c < 0 || r >= n || c >= n {
                continue;
            }
            let dark = (0..=6).contains(&dr)
                && (0..=6).contains(&dc)
                && (dr == 0
                    || dr == 6
                    || dc == 0
                    || dc == 6
                    || ((2..=4).contains(&dr) && (2..=4).contains(&dc)));
            matrix.set_function(r as usize, c as usize, dark);
        }
    }
}

fn place_alignment(matrix: &mut Matrix, center_r: usize, center_c: usize) {
    for dr in -2isize..=2 {
        for dc in -2isize..=2 {
            let dist = dr.abs().max(dc.abs());
            let dark = dist != 1;
            matrix.set_function(
                (center_r as isize + dr) as usize,
                (center_c as isize + dc) as usize,
                dark,
            );
        }
    }
}

fn place_data_bits(matrix: &mut Matrix, codewords: &[u8]) {
    let n = matrix.size;
    let total_bits = codewords.len() * 8;
    let mut bit_index = 0usize;
    let mut right = n as isize - 1;
    let mut upward = true;

    while right > 0 {
        if right == 6 {
            right -= 1;
        }
        for step in 0..n {
            let row = if upward { n - 1 - step } else { step };
            for dx in 0..2 {
                let col = (right - dx) as usize;
                if matrix.is_function(row, col) {
                    continue;
                }
                let dark = if bit_index < total_bits {
                    let byte = codewords[bit_index / 8];
                    let shift = 7 - (bit_index % 8);
                    ((byte >> shift) & 1) != 0
                } else {
                    false
                };
                matrix.set_data(row, col, dark);
                bit_index += 1;
            }
        }
        right -= 2;
        upward = !upward;
    }
}

fn mask_bit(mask: u8, row: usize, col: usize) -> bool {
    match mask {
        0 => (row + col).is_multiple_of(2),
        1 => row.is_multiple_of(2),
        2 => col.is_multiple_of(3),
        3 => (row + col).is_multiple_of(3),
        4 => ((row / 2) + (col / 3)).is_multiple_of(2),
        5 => ((row * col) % 2) + ((row * col) % 3) == 0,
        6 => (((row * col) % 2) + ((row * col) % 3)).is_multiple_of(2),
        7 => (((row + col) % 2) + ((row * col) % 3)).is_multiple_of(2),
        _ => false,
    }
}

fn apply_mask(matrix: &mut Matrix, mask: u8) {
    let n = matrix.size;
    for r in 0..n {
        for c in 0..n {
            if !matrix.is_function(r, c) && mask_bit(mask, r, c) {
                let flipped = !matrix.get(r, c);
                matrix.set_data(r, c, flipped);
            }
        }
    }
}

/// Format information BCH(15, 5) for Error Correction Level M (`00`) + `mask`.
fn format_bits_level_m(mask: u8) -> u16 {
    // EC level M = 0b00 (ISO/IEC 18004 Table 12).
    let data = u16::from(mask & 0b111);
    let mut rem = data << 10;
    for shift in (0..5).rev() {
        if (rem & (1 << (shift + 10))) != 0 {
            rem ^= 0x537 << shift;
        }
    }
    ((data << 10) | rem) ^ 0x5412
}

fn write_format_info(matrix: &mut Matrix, mask: u8) {
    let n = matrix.size;
    let bits = format_bits_level_m(mask);
    let bit = |i: usize| ((bits >> i) & 1) != 0;

    // Copy 1: around top-left finder pattern.
    for i in 0..=5 {
        matrix.set_function(8, i, bit(14 - i));
    }
    matrix.set_function(8, 7, bit(8));
    matrix.set_function(8, 8, bit(7));
    matrix.set_function(7, 8, bit(6));
    for i in 0..=5 {
        matrix.set_function(5 - i, 8, bit(5 - i));
    }

    // Copy 2: bottom-left vertical & top-right horizontal.
    for i in 0..7 {
        matrix.set_function(n - 1 - i, 8, bit(14 - i));
    }
    for i in 0..8 {
        matrix.set_function(8, n - 8 + i, bit(7 - i));
    }
}

/// Version information BCH(18, 6) for QR Versions >= 7.
fn version_bits(version: usize) -> u32 {
    let data = version as u32;
    let mut rem = data << 12;
    for shift in (0..6).rev() {
        if (rem & (1 << (shift + 12))) != 0 {
            rem ^= 0x1F25 << shift;
        }
    }
    (data << 12) | rem
}

fn write_version_info(matrix: &mut Matrix, version: usize) {
    let n = matrix.size;
    let bits = version_bits(version);
    for i in 0..18 {
        let dark = ((bits >> i) & 1) != 0;
        let a = n - 11 + (i % 3);
        let b = i / 3;
        matrix.set_function(b, a, dark);
        matrix.set_function(a, b, dark);
    }
}

fn penalty_score(matrix: &Matrix) -> u32 {
    let n = matrix.size;
    let mut score = 0u32;

    // Rule 1: 5+ consecutive same-color modules in rows and columns.
    for r in 0..n {
        let mut run_color = matrix.get(r, 0);
        let mut run_len = 1u32;
        for c in 1..n {
            let cur = matrix.get(r, c);
            if cur == run_color {
                run_len += 1;
            } else {
                if run_len >= 5 {
                    score += run_len - 2;
                }
                run_color = cur;
                run_len = 1;
            }
        }
        if run_len >= 5 {
            score += run_len - 2;
        }
    }
    for c in 0..n {
        let mut run_color = matrix.get(0, c);
        let mut run_len = 1u32;
        for r in 1..n {
            let cur = matrix.get(r, c);
            if cur == run_color {
                run_len += 1;
            } else {
                if run_len >= 5 {
                    score += run_len - 2;
                }
                run_color = cur;
                run_len = 1;
            }
        }
        if run_len >= 5 {
            score += run_len - 2;
        }
    }

    // Rule 2: 2x2 blocks of the same color.
    for r in 0..(n - 1) {
        for c in 0..(n - 1) {
            let color = matrix.get(r, c);
            if color == matrix.get(r, c + 1)
                && color == matrix.get(r + 1, c)
                && color == matrix.get(r + 1, c + 1)
            {
                score += 3;
            }
        }
    }

    // Rule 3: finder-like 1:1:3:1:1 patterns preceded or followed by 4 light modules.
    let pat_a = [
        true, false, true, true, true, false, true, false, false, false, false,
    ];
    let pat_b = [
        false, false, false, false, true, false, true, true, true, false, true,
    ];
    for r in 0..n {
        for c in 0..=(n - 11) {
            let row_matches = (0..11).all(|k| matrix.get(r, c + k) == pat_a[k])
                || (0..11).all(|k| matrix.get(r, c + k) == pat_b[k]);
            if row_matches {
                score += 40;
            }
        }
    }
    for c in 0..n {
        for r in 0..=(n - 11) {
            let col_matches = (0..11).all(|k| matrix.get(r + k, c) == pat_a[k])
                || (0..11).all(|k| matrix.get(r + k, c) == pat_b[k]);
            if col_matches {
                score += 40;
            }
        }
    }

    // Rule 4: deviation from 50% dark modules.
    let dark_count = matrix.dark.iter().filter(|&&d| d).count();
    let total = n * n;
    let pct = (dark_count * 100) / total;
    let diff = pct.abs_diff(50) / 5;
    score += (diff as u32) * 10;

    score
}

/// Emit horizontal run-length merged SVG rectangles as a single `<path d="...">`.
fn matrix_to_svg(matrix: &Matrix) -> QrSvg {
    use std::fmt::Write as _;

    let n = matrix.size;
    let mut path = String::with_capacity(n * n * 2);
    for r in 0..n {
        let mut c = 0usize;
        while c < n {
            if !matrix.get(r, c) {
                c += 1;
                continue;
            }
            let start = c;
            while c < n && matrix.get(r, c) {
                c += 1;
            }
            let run = c - start;
            let _ = write!(
                path,
                "M{} {}h{}v1h-{}z",
                start + QUIET_ZONE,
                r + QUIET_ZONE,
                run,
                run
            );
        }
    }
    QrSvg {
        size: n + QUIET_ZONE * 2,
        path,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_version_spec_matches_matrix_codeword_capacity() {
        for spec in &VERSIONS_M {
            let sum = spec.group1_blocks * (spec.group1_data + spec.ec_per_block)
                + spec.group2_blocks * (spec.group2_data + spec.ec_per_block);
            assert_eq!(
                sum, spec.total_codewords,
                "version {} block sum mismatch",
                spec.version
            );

            let mut matrix = Matrix::new(spec.matrix_size());
            place_function_patterns(spec, &mut matrix);
            let free_bits = matrix.function.iter().filter(|&&f| !f).count();
            assert_eq!(
                free_bits / 8,
                spec.total_codewords,
                "version {} free module count ({free_bits}) != {} * 8",
                spec.version,
                spec.total_codewords
            );
        }
    }

    #[test]
    fn format_and_version_bch_match_iso_18004_vectors() {
        // ISO/IEC 18004 Annex C: Level M (00) + mask 0 => 0x5412; mask 4 => 0x45F9.
        assert_eq!(format_bits_level_m(0), 0x5412);
        assert_eq!(format_bits_level_m(4), 0x45F9);
        // ISO/IEC 18004 Annex D: Version 7 => 0x07C94; Version 10 => 0x0A4D3.
        assert_eq!(version_bits(7), 0x07C94);
        assert_eq!(version_bits(10), 0x0A4D3);
    }

    #[test]
    fn reed_solomon_matches_known_iso_vector() {
        // ISO/IEC 18004 Annex I example: V1-M data codewords (16 bytes) -> 10 EC bytes.
        let data = [
            0x10, 0x20, 0x0C, 0x56, 0x61, 0x80, 0xEC, 0x11, 0xEC, 0x11, 0xEC, 0x11, 0xEC, 0x11,
            0xEC, 0x11,
        ];
        let expected_ec = [0xA5, 0x24, 0xD4, 0xC1, 0xED, 0x36, 0xC7, 0x87, 0x2C, 0x55];
        let gen = rs_generator(10);
        assert_eq!(rs_remainder(&data, &gen), expected_ec);
    }

    #[test]
    fn otpauth_uri_encodes_with_valid_svg_path_and_quiet_zone() {
        let uri = "otpauth://totp/HekateKey:ada%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=HekateKey&algorithm=SHA1&digits=6&period=30";
        let qr = encode_svg(uri).expect("otpauth URI encodes");
        // 123 bytes fits in Version 7-M (45x45) + 8 quiet zone = 53.
        assert!(qr.size >= 29 && qr.size <= 89, "size={}", qr.size);
        assert!(!qr.path.is_empty());
        assert!(
            qr.path
                .chars()
                .all(|c| matches!(c, '0'..='9' | 'M' | 'h' | 'v' | 'z' | '-' | ' ')),
            "SVG path contains unexpected characters"
        );
    }

    #[test]
    fn encode_svg_rejects_empty_and_oversized_inputs() {
        assert_eq!(encode_svg(""), None);
        assert_eq!(encode_svg(&"a".repeat(MAX_QR_INPUT_BYTES + 1)), None);
        assert!(encode_svg(&"a".repeat(MAX_QR_INPUT_BYTES)).is_some());
    }
}
