//! Pure-Rust ISO/IEC 18004 QR Code encoder (Byte mode, ECC Level M, Versions 1..=15)
//! producing an SVG `<path>` string + grid dimension for inline `<svg>` rendering.
//!
//! Used by `CONFIGURE_TOTP` so authenticator apps can scan `otpauth://` URIs
//! with zero JavaScript, zero external crates, and strict CSP
//! (`script-src 'none'`, `style-src 'self'`, no `|safe` template bypass).

use serde::Serialize;

/// Quiet zone width in modules around the QR matrix (ISO/IEC 18004 requires >= 4).
const QUIET_ZONE: usize = 4;

/// Compact SVG path representation of a QR code matrix.
///
/// Rendered inside `<svg viewBox="0 0 {{ size }} {{ size }}">` with a white
/// background `<rect>` and `<path d="{{ path }}" fill="#0d0d0f"/>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct QrSvg {
    /// Total SVG viewBox width/height in modules (matrix size + 2 * quiet zone).
    pub size: usize,
    /// QR version chosen (1..=15).
    pub version: u8,
    /// SVG path `d` attribute drawing every dark module (`M x y h W v 1 h -W z`).
    pub path: String,
}

#[derive(Clone, Copy)]
struct VersionSpec {
    version: u8,
    total_cw: usize,
    ecc_per_block: usize,
    g1_blocks: usize,
    g1_data_cw: usize,
    g2_blocks: usize,
    g2_data_cw: usize,
    alignment: &'static [usize],
}

/// ISO/IEC 18004 Table 9 (ECC Level M) and Annex E alignment coordinates for versions 1..=15.
const VERSIONS: [VersionSpec; 15] = [
    VersionSpec {
        version: 1,
        total_cw: 26,
        ecc_per_block: 10,
        g1_blocks: 1,
        g1_data_cw: 16,
        g2_blocks: 0,
        g2_data_cw: 0,
        alignment: &[],
    },
    VersionSpec {
        version: 2,
        total_cw: 44,
        ecc_per_block: 16,
        g1_blocks: 1,
        g1_data_cw: 28,
        g2_blocks: 0,
        g2_data_cw: 0,
        alignment: &[6, 18],
    },
    VersionSpec {
        version: 3,
        total_cw: 70,
        ecc_per_block: 26,
        g1_blocks: 1,
        g1_data_cw: 44,
        g2_blocks: 0,
        g2_data_cw: 0,
        alignment: &[6, 22],
    },
    VersionSpec {
        version: 4,
        total_cw: 100,
        ecc_per_block: 18,
        g1_blocks: 2,
        g1_data_cw: 32,
        g2_blocks: 0,
        g2_data_cw: 0,
        alignment: &[6, 26],
    },
    VersionSpec {
        version: 5,
        total_cw: 134,
        ecc_per_block: 24,
        g1_blocks: 2,
        g1_data_cw: 43,
        g2_blocks: 0,
        g2_data_cw: 0,
        alignment: &[6, 30],
    },
    VersionSpec {
        version: 6,
        total_cw: 172,
        ecc_per_block: 16,
        g1_blocks: 4,
        g1_data_cw: 27,
        g2_blocks: 0,
        g2_data_cw: 0,
        alignment: &[6, 34],
    },
    VersionSpec {
        version: 7,
        total_cw: 196,
        ecc_per_block: 18,
        g1_blocks: 4,
        g1_data_cw: 31,
        g2_blocks: 0,
        g2_data_cw: 0,
        alignment: &[6, 22, 38],
    },
    VersionSpec {
        version: 8,
        total_cw: 242,
        ecc_per_block: 22,
        g1_blocks: 2,
        g1_data_cw: 38,
        g2_blocks: 2,
        g2_data_cw: 39,
        alignment: &[6, 24, 42],
    },
    VersionSpec {
        version: 9,
        total_cw: 292,
        ecc_per_block: 22,
        g1_blocks: 3,
        g1_data_cw: 36,
        g2_blocks: 2,
        g2_data_cw: 37,
        alignment: &[6, 26, 46],
    },
    VersionSpec {
        version: 10,
        total_cw: 346,
        ecc_per_block: 26,
        g1_blocks: 4,
        g1_data_cw: 43,
        g2_blocks: 1,
        g2_data_cw: 44,
        alignment: &[6, 28, 50],
    },
    VersionSpec {
        version: 11,
        total_cw: 404,
        ecc_per_block: 30,
        g1_blocks: 1,
        g1_data_cw: 50,
        g2_blocks: 4,
        g2_data_cw: 51,
        alignment: &[6, 30, 54],
    },
    VersionSpec {
        version: 12,
        total_cw: 466,
        ecc_per_block: 22,
        g1_blocks: 6,
        g1_data_cw: 36,
        g2_blocks: 2,
        g2_data_cw: 37,
        alignment: &[6, 32, 58],
    },
    VersionSpec {
        version: 13,
        total_cw: 532,
        ecc_per_block: 22,
        g1_blocks: 8,
        g1_data_cw: 37,
        g2_blocks: 1,
        g2_data_cw: 38,
        alignment: &[6, 34, 62],
    },
    VersionSpec {
        version: 14,
        total_cw: 581,
        ecc_per_block: 24,
        g1_blocks: 4,
        g1_data_cw: 40,
        g2_blocks: 5,
        g2_data_cw: 41,
        alignment: &[6, 26, 46, 66],
    },
    VersionSpec {
        version: 15,
        total_cw: 655,
        ecc_per_block: 24,
        g1_blocks: 5,
        g1_data_cw: 41,
        g2_blocks: 5,
        g2_data_cw: 42,
        alignment: &[6, 26, 48, 70],
    },
];

impl VersionSpec {
    const fn matrix_size(self) -> usize {
        17 + 4 * (self.version as usize)
    }

    const fn total_data_cw(self) -> usize {
        self.g1_blocks * self.g1_data_cw + self.g2_blocks * self.g2_data_cw
    }

    const fn count_bits(self) -> usize {
        if self.version <= 9 {
            8
        } else {
            16
        }
    }

    const fn max_byte_payload(self) -> usize {
        let total_bits = self.total_data_cw() * 8;
        let header_bits = 4 + self.count_bits();
        (total_bits - header_bits) / 8
    }
}

/// Encode `payload` (e.g. an `otpauth://totp/...` URI) into a QR Code SVG path.
/// Returns `None` if `payload` exceeds the Version 15-M capacity (412 bytes).
pub fn encode_svg(payload: &str) -> Option<QrSvg> {
    let bytes = payload.as_bytes();
    let (spec, matrix) = encode_matrix(bytes)?;
    let n = spec.matrix_size();
    let size = n + 2 * QUIET_ZONE;

    // Coalesce horizontal runs of dark modules into compact `M x y h len v1 h-len z` subpaths.
    let mut path = String::with_capacity(n * n * 2);
    for (r, row) in matrix.chunks_exact(n).enumerate() {
        let mut c = 0;
        while c < n {
            if !row[c] {
                c += 1;
                continue;
            }
            let start = c;
            while c < n && row[c] {
                c += 1;
            }
            let run = c - start;
            use std::fmt::Write;
            let _ = write!(
                path,
                "M{} {}h{run}v1h-{run}z",
                start + QUIET_ZONE,
                r + QUIET_ZONE
            );
        }
    }
    Some(QrSvg {
        size,
        version: spec.version,
        path,
    })
}

/// Encode `payload` into a boolean QR matrix (`true` = dark module).
fn encode_matrix(payload: &[u8]) -> Option<(VersionSpec, Vec<bool>)> {
    let spec = VERSIONS
        .iter()
        .copied()
        .find(|v| payload.len() <= v.max_byte_payload())?;
    let codewords = build_final_codewords(spec, payload);
    let n = spec.matrix_size();

    let mut is_function = vec![false; n * n];
    let mut base = vec![false; n * n];
    place_function_patterns(spec, &mut base, &mut is_function);
    place_data_bits(n, &codewords, &mut base, &is_function);

    // Evaluate all 8 mask patterns and select the lowest ISO/IEC 18004 penalty score.
    let mut best_mask = 0u8;
    let mut best_score = u32::MAX;
    let mut best_matrix = Vec::new();
    for mask in 0..8u8 {
        let mut candidate = base.clone();
        apply_mask(n, mask, &mut candidate, &is_function);
        place_format_info(n, mask, &mut candidate);
        let score = penalty_score(n, &candidate);
        if score < best_score {
            best_score = score;
            best_mask = mask;
            best_matrix = candidate;
        }
    }
    let _ = best_mask;
    Some((spec, best_matrix))
}

/// Encode Byte-mode data codewords, split into RS blocks, compute ECC, and interleave.
fn build_final_codewords(spec: VersionSpec, payload: &[u8]) -> Vec<u8> {
    let data_cw = spec.total_data_cw();
    let mut bits: Vec<bool> = Vec::with_capacity(data_cw * 8);

    let push_bits = |buf: &mut Vec<bool>, val: u32, width: usize| {
        for i in (0..width).rev() {
            buf.push(((val >> i) & 1) != 0);
        }
    };

    // Mode indicator: Byte mode = 0100.
    push_bits(&mut bits, 0b0100, 4);
    // Character count indicator.
    push_bits(&mut bits, payload.len() as u32, spec.count_bits());
    // Payload bytes.
    for &b in payload {
        push_bits(&mut bits, b as u32, 8);
    }
    // Terminator (up to 4 zero bits).
    let capacity_bits = data_cw * 8;
    let term = (capacity_bits - bits.len()).min(4);
    push_bits(&mut bits, 0, term);
    // Pad to byte boundary.
    while bits.len() % 8 != 0 {
        bits.push(false);
    }
    // Pack into bytes.
    let mut data: Vec<u8> = Vec::with_capacity(data_cw);
    for chunk in bits.chunks_exact(8) {
        let mut byte = 0u8;
        for &bit in chunk {
            byte = (byte << 1) | u8::from(bit);
        }
        data.push(byte);
    }
    // Pad bytes: alternating 0xEC, 0x11.
    let mut pad_toggle = false;
    while data.len() < data_cw {
        data.push(if pad_toggle { 0x11 } else { 0xEC });
        pad_toggle = !pad_toggle;
    }

    // Split into blocks and compute Reed-Solomon ECC for each block.
    let gen = rs_generator(spec.ecc_per_block);
    let mut data_blocks: Vec<&[u8]> = Vec::with_capacity(spec.g1_blocks + spec.g2_blocks);
    let mut ecc_blocks: Vec<Vec<u8>> = Vec::with_capacity(spec.g1_blocks + spec.g2_blocks);
    let mut offset = 0;
    for _ in 0..spec.g1_blocks {
        let block = &data[offset..offset + spec.g1_data_cw];
        offset += spec.g1_data_cw;
        ecc_blocks.push(rs_remainder(block, &gen));
        data_blocks.push(block);
    }
    for _ in 0..spec.g2_blocks {
        let block = &data[offset..offset + spec.g2_data_cw];
        offset += spec.g2_data_cw;
        ecc_blocks.push(rs_remainder(block, &gen));
        data_blocks.push(block);
    }

    // Interleave data codewords, then ECC codewords.
    let max_data_len = spec.g1_data_cw.max(spec.g2_data_cw);
    let mut out = Vec::with_capacity(spec.total_cw);
    for i in 0..max_data_len {
        for block in &data_blocks {
            if i < block.len() {
                out.push(block[i]);
            }
        }
    }
    for i in 0..spec.ecc_per_block {
        for ecc in &ecc_blocks {
            out.push(ecc[i]);
        }
    }
    out
}

// ── GF(256) Reed-Solomon (primitive polynomial 0x11D) ────────────────────

fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut out = 0u8;
    for _ in 0..8 {
        if (b & 1) != 0 {
            out ^= a;
        }
        let hi = (a & 0x80) != 0;
        a <<= 1;
        if hi {
            a ^= 0x1D;
        }
        b >>= 1;
    }
    out
}

/// Generator polynomial coefficients (excluding the leading `1` term) of degree `degree`:
/// `prod_{i=0..degree} (x - alpha^i)` where `alpha = 2`.
fn rs_generator(degree: usize) -> Vec<u8> {
    let mut poly = vec![0u8; degree];
    poly[degree - 1] = 1;
    let mut root = 1u8;
    for _ in 0..degree {
        for j in 0..degree {
            poly[j] = gf_mul(poly[j], root);
            if j + 1 < degree {
                poly[j] ^= poly[j + 1];
            }
        }
        root = gf_mul(root, 2);
    }
    poly
}

fn rs_remainder(data: &[u8], gen: &[u8]) -> Vec<u8> {
    let mut rem = vec![0u8; gen.len()];
    for &byte in data {
        let factor = byte ^ rem[0];
        rem.copy_within(1.., 0);
        if let Some(last) = rem.last_mut() {
            *last = 0;
        }
        for (r, &g) in rem.iter_mut().zip(gen.iter()) {
            *r ^= gf_mul(g, factor);
        }
    }
    rem
}

// ── Matrix placement ─────────────────────────────────────────────────────

fn set_fn(n: usize, r: usize, c: usize, dark: bool, grid: &mut [bool], is_fn: &mut [bool]) {
    grid[r * n + c] = dark;
    is_fn[r * n + c] = true;
}

fn place_finder(n: usize, top: usize, left: usize, grid: &mut [bool], is_fn: &mut [bool]) {
    for dr in -1i32..=7 {
        for dc in -1i32..=7 {
            let r = top as i32 + dr;
            let c = left as i32 + dc;
            if r < 0 || c < 0 || r >= n as i32 || c >= n as i32 {
                continue;
            }
            let dist = (dr - 3).abs().max((dc - 3).abs());
            let dark = dist != 2 && dist != 4;
            set_fn(n, r as usize, c as usize, dark, grid, is_fn);
        }
    }
}

fn place_alignment(n: usize, center_r: usize, center_c: usize, grid: &mut [bool], is_fn: &mut [bool]) {
    for dr in -2i32..=2 {
        for dc in -2i32..=2 {
            let dist = dr.abs().max(dc.abs());
            let dark = dist != 1;
            set_fn(
                n,
                (center_r as i32 + dr) as usize,
                (center_c as i32 + dc) as usize,
                dark,
                grid,
                is_fn,
            );
        }
    }
}

fn place_function_patterns(spec: VersionSpec, grid: &mut [bool], is_fn: &mut [bool]) {
    let n = spec.matrix_size();

    // Timing patterns (row 6 and col 6).
    for i in 0..n {
        set_fn(n, 6, i, i % 2 == 0, grid, is_fn);
        set_fn(n, i, 6, i % 2 == 0, grid, is_fn);
    }

    // Three finder patterns + white separators.
    place_finder(n, 0, 0, grid, is_fn);
    place_finder(n, 0, n - 7, grid, is_fn);
    place_finder(n, n - 7, 0, grid, is_fn);

    // Alignment patterns (skipping corners overlapping finder patterns).
    let coords = spec.alignment;
    for (ir, &r) in coords.iter().enumerate() {
        for (ic, &c) in coords.iter().enumerate() {
            let top_left = ir == 0 && ic == 0;
            let top_right = ir == 0 && ic + 1 == coords.len();
            let bottom_left = ir + 1 == coords.len() && ic == 0;
            if top_left || top_right || bottom_left {
                continue;
            }
            place_alignment(n, r, c, grid, is_fn);
        }
    }

    // Reserve format information strips + fixed dark module (4*v + 9, 8).
    for i in 0..=8 {
        if i != 6 {
            set_fn(n, 8, i, false, grid, is_fn);
            set_fn(n, i, 8, false, grid, is_fn);
        }
    }
    for i in 0..8 {
        set_fn(n, 8, n - 1 - i, false, grid, is_fn);
    }
    for i in 0..7 {
        set_fn(n, n - 1 - i, 8, false, grid, is_fn);
    }
    set_fn(n, n - 8, 8, true, grid, is_fn);

    // Version information blocks for versions >= 7 (Golay(18, 6), poly 0x1F25).
    if spec.version >= 7 {
        let bits = version_info_bits(spec.version);
        for i in 0..18 {
            let dark = ((bits >> i) & 1) != 0;
            let a = n - 11 + (i % 3);
            let b = i / 3;
            set_fn(n, a, b, dark, grid, is_fn);
            set_fn(n, b, a, dark, grid, is_fn);
        }
    }
}

fn format_info_bits_level_m(mask: u8) -> u16 {
    // ECC Level M indicator is `00`.
    let data = u32::from(mask & 0b111);
    let mut rem = data << 10;
    for i in (10..=14).rev() {
        if ((rem >> i) & 1) != 0 {
            rem ^= 0x537 << (i - 10);
        }
    }
    (((data << 10) | rem) ^ 0x5412) as u16
}

fn version_info_bits(version: u8) -> u32 {
    let data = u32::from(version);
    let mut rem = data << 12;
    for i in (12..=17).rev() {
        if ((rem >> i) & 1) != 0 {
            rem ^= 0x1F25 << (i - 12);
        }
    }
    (data << 12) | rem
}

fn place_format_info(n: usize, mask: u8, grid: &mut [bool]) {
    let bits = format_info_bits_level_m(mask);
    // First copy around top-left finder.
    for i in 0..=5 {
        grid[8 * n + i] = ((bits >> (14 - i)) & 1) != 0;
    }
    grid[8 * n + 7] = ((bits >> 8) & 1) != 0;
    grid[8 * n + 8] = ((bits >> 7) & 1) != 0;
    grid[7 * n + 8] = ((bits >> 6) & 1) != 0;
    for i in 0..=5 {
        grid[(5 - i) * n + 8] = ((bits >> (5 - i)) & 1) != 0;
    }
    // Second copy along bottom-left and top-right finders.
    for i in 0..7 {
        grid[(n - 1 - i) * n + 8] = ((bits >> (14 - i)) & 1) != 0;
    }
    for i in 0..8 {
        grid[8 * n + (n - 8 + i)] = ((bits >> (7 - i)) & 1) != 0;
    }
}

fn place_data_bits(n: usize, codewords: &[u8], grid: &mut [bool], is_fn: &[bool]) {
    let total_bits = codewords.len() * 8;
    let mut bit_idx = 0usize;
    let mut right = n as i32 - 1;
    let mut upward = true;

    while right >= 1 {
        if right == 6 {
            right -= 1;
        }
        for step in 0..n {
            let r = if upward { n - 1 - step } else { step };
            for dx in 0..2 {
                let c = (right - dx) as usize;
                let idx = r * n + c;
                if is_fn[idx] {
                    continue;
                }
                let dark = if bit_idx < total_bits {
                    ((codewords[bit_idx / 8] >> (7 - (bit_idx % 8))) & 1) != 0
                } else {
                    false
                };
                grid[idx] = dark;
                bit_idx += 1;
            }
        }
        upward = !upward;
        right -= 2;
    }
}

fn mask_bit(mask: u8, r: usize, c: usize) -> bool {
    match mask {
        0 => (r + c) % 2 == 0,
        1 => r % 2 == 0,
        2 => c % 3 == 0,
        3 => (r + c) % 3 == 0,
        4 => ((r / 2) + (c / 3)) % 2 == 0,
        5 => ((r * c) % 2) + ((r * c) % 3) == 0,
        6 => (((r * c) % 2) + ((r * c) % 3)) % 2 == 0,
        7 => (((r + c) % 2) + ((r * c) % 3)) % 2 == 0,
        _ => false,
    }
}

fn apply_mask(n: usize, mask: u8, grid: &mut [bool], is_fn: &[bool]) {
    for r in 0..n {
        for c in 0..n {
            let idx = r * n + c;
            if !is_fn[idx] && mask_bit(mask, r, c) {
                grid[idx] = !grid[idx];
            }
        }
    }
}

fn penalty_score(n: usize, grid: &[bool]) -> u32 {
    let mut score = 0u32;

    // Rule 1: adjacent runs of 5+ same-color modules in rows and columns.
    for r in 0..n {
        let mut run_color = grid[r * n];
        let mut run_len = 1u32;
        for c in 1..n {
            let color = grid[r * n + c];
            if color == run_color {
                run_len += 1;
            } else {
                if run_len >= 5 {
                    score += run_len - 2;
                }
                run_color = color;
                run_len = 1;
            }
        }
        if run_len >= 5 {
            score += run_len - 2;
        }
    }
    for c in 0..n {
        let mut run_color = grid[c];
        let mut run_len = 1u32;
        for r in 1..n {
            let color = grid[r * n + c];
            if color == run_color {
                run_len += 1;
            } else {
                if run_len >= 5 {
                    score += run_len - 2;
                }
                run_color = color;
                run_len = 1;
            }
        }
        if run_len >= 5 {
            score += run_len - 2;
        }
    }

    // Rule 2: 2x2 blocks of same color.
    for r in 0..(n - 1) {
        for c in 0..(n - 1) {
            let color = grid[r * n + c];
            if color == grid[r * n + c + 1]
                && color == grid[(r + 1) * n + c]
                && color == grid[(r + 1) * n + c + 1]
            {
                score += 3;
            }
        }
    }

    // Rule 3: finder-like 1:1:3:1:1 patterns with 4-module light quiet margin.
    const P1: [bool; 11] = [
        true, false, true, true, true, false, true, false, false, false, false,
    ];
    const P2: [bool; 11] = [
        false, false, false, false, true, false, true, true, true, false, true,
    ];
    for r in 0..n {
        for c in 0..=(n - 11) {
            let slice = &grid[r * n + c..r * n + c + 11];
            if slice == P1 || slice == P2 {
                score += 40;
            }
        }
    }
    for c in 0..n {
        for r in 0..=(n - 11) {
            let mut m1 = true;
            let mut m2 = true;
            for k in 0..11 {
                let v = grid[(r + k) * n + c];
                if v != P1[k] {
                    m1 = false;
                }
                if v != P2[k] {
                    m2 = false;
                }
                if !m1 && !m2 {
                    break;
                }
            }
            if m1 || m2 {
                score += 40;
            }
        }
    }

    // Rule 4: balance of dark vs light modules.
    let dark = grid.iter().filter(|&&b| b).count() as i64;
    let total = (n * n) as i64;
    let deviation = ((dark * 20 - total * 10).abs() / total) as u32;
    score + deviation * 10
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_version_spec_matches_matrix_module_capacity() {
        // Remainder bits per ISO/IEC 18004 Table 1 for versions 1..=15.
        let remainder_bits = [0, 7, 7, 7, 7, 7, 0, 0, 0, 0, 0, 0, 0, 3, 3];
        for (spec, expected_rem) in VERSIONS.iter().zip(remainder_bits) {
            let cw_sum = spec.g1_blocks * (spec.g1_data_cw + spec.ecc_per_block)
                + spec.g2_blocks * (spec.g2_data_cw + spec.ecc_per_block);
            assert_eq!(cw_sum, spec.total_cw, "version {}", spec.version);

            let n = spec.matrix_size();
            let mut grid = vec![false; n * n];
            let mut is_fn = vec![false; n * n];
            place_function_patterns(*spec, &mut grid, &mut is_fn);
            let data_modules = is_fn.iter().filter(|&&f| !f).count();
            assert_eq!(
                data_modules,
                spec.total_cw * 8 + expected_rem,
                "version {} free module count mismatch",
                spec.version
            );
        }
    }

    #[test]
    fn format_and_version_info_match_iso_vectors() {
        // ISO/IEC 18004 Table C.1 for ECC Level M, masks 0..=7.
        let expected_m: [u16; 8] = [
            0x5412, 0x5125, 0x5E7C, 0x5B4B, 0x45F9, 0x40CE, 0x4F97, 0x4AA0,
        ];
        for (mask, expected) in expected_m.iter().enumerate() {
            assert_eq!(format_info_bits_level_m(mask as u8), *expected, "mask {mask}");
        }
        // ISO/IEC 18004 Annex D for versions 7..=10.
        assert_eq!(version_info_bits(7), 0x07C94);
        assert_eq!(version_info_bits(8), 0x085BC);
        assert_eq!(version_info_bits(9), 0x09A99);
        assert_eq!(version_info_bits(10), 0x0A4D3);
    }

    #[test]
    fn reed_solomon_syndromes_are_zero_for_every_block() {
        // Verify RS codeword polynomial evaluates to 0 at every root alpha^0..alpha^(e-1).
        for spec in VERSIONS {
            let payload = vec![b'A'; spec.max_byte_payload().min(120)];
            let gen = rs_generator(spec.ecc_per_block);
            let block = &payload[..spec.g1_data_cw.min(payload.len())];
            let ecc = rs_remainder(block, &gen);
            let mut full = block.to_vec();
            full.extend_from_slice(&ecc);

            let mut root = 1u8;
            for root_idx in 0..spec.ecc_per_block {
                let mut eval = 0u8;
                for &coeff in &full {
                    eval = gf_mul(eval, root) ^ coeff;
                }
                assert_eq!(
                    eval, 0,
                    "non-zero RS syndrome for version {} root {root_idx}",
                    spec.version
                );
                root = gf_mul(root, 2);
            }
        }
    }

    #[test]
    fn encodes_otpauth_uri_with_valid_finder_patterns_and_svg_path() {
        let uri = "otpauth://totp/Hekatekey:ada%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=Hekatekey&algorithm=SHA1&digits=6&period=30";
        let qr = encode_svg(uri).expect("encodes otpauth URI");
        assert!(qr.version >= 5 && qr.version <= 8, "version {}", qr.version);
        assert_eq!(qr.size, 17 + 4 * qr.version as usize + 2 * QUIET_ZONE);
        assert!(qr.path.starts_with('M'));
        assert!(!qr.path.contains('<') && !qr.path.contains('"'));

        // Verify top-left finder pattern dark border in the matrix.
        let (spec, matrix) = encode_matrix(uri.as_bytes()).unwrap();
        let n = spec.matrix_size();
        for i in 0..7 {
            assert!(matrix[i], "top finder row 0 col {i}");
            assert!(matrix[6 * n + i], "top finder row 6 col {i}");
            assert!(matrix[i * n], "top finder col 0 row {i}");
            assert!(matrix[i * n + 6], "top finder col 6 row {i}");
        }
        // Center 3x3 of top-left finder is dark.
        for r in 2..=4 {
            for c in 2..=4 {
                assert!(matrix[r * n + c], "finder center ({r},{c})");
            }
        }
        // Fixed dark module at (4*v + 9, 8).
        assert!(matrix[(n - 8) * n + 8]);
    }

    #[test]
    fn handles_empty_max_and_oversized_payloads() {
        let empty = encode_svg("").expect("encodes 0-byte payload");
        assert_eq!(empty.version, 1);
        assert_eq!(empty.size, 21 + 2 * QUIET_ZONE);

        let max_v15 = "a".repeat(412);
        let max_qr = encode_svg(&max_v15).expect("encodes 412-byte payload at v15-M");
        assert_eq!(max_qr.version, 15);
        assert_eq!(max_qr.size, 77 + 2 * QUIET_ZONE);

        let too_large = "a".repeat(413);
        assert!(encode_svg(&too_large).is_none());
    }
}
