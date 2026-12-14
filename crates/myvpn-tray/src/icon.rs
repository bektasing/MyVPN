use std::fs::File;
use std::io::{self, BufWriter, Write};
use std::path::Path;

use tray_icon::Icon;

/// Retina (@2x for 22pt macOS menu bar) monochrome template icon dimensions.
pub const ICON_SIZE: u32 = 44;

/// High-resolution macOS AppIcon master size (`512x512@2x` for `iconutil`).
pub const APP_ICON_SIZE: u32 = 1024;

/// Visual state represented by the menu bar shield icon.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IconKind {
    Disconnected,
    Transitioning,
    Connected,
}

/// Renders a crisp anti-aliased monochrome RGBA template icon for the macOS menu bar.
///
/// macOS uses the alpha channel of template icons and automatically adapts foreground
/// ink for light mode, dark mode, and menu bar vibrancy.
pub fn render_rgba(kind: IconKind) -> Vec<u8> {
    let size = ICON_SIZE as usize;
    let mut rgba = vec![0u8; size * size * 4];

    for py in 0..size {
        for px in 0..size {
            // 4x4 supersampling for smooth anti-aliased edges at Retina resolution.
            let mut coverage = 0.0_f32;
            for sy in 0..4 {
                for sx in 0..4 {
                    let x = (px as f32 + (sx as f32 + 0.5) / 4.0) / ICON_SIZE as f32;
                    let y = (py as f32 + (sy as f32 + 0.5) / 4.0) / ICON_SIZE as f32;
                    if sample_icon(kind, x, y) {
                        coverage += 1.0 / 16.0;
                    }
                }
            }

            let alpha = (coverage.clamp(0.0, 1.0) * 255.0).round() as u8;
            let idx = (py * size + px) * 4;
            // Pure black RGB with anti-aliased alpha (macOS template icon convention).
            rgba[idx] = 0;
            rgba[idx + 1] = 0;
            rgba[idx + 2] = 0;
            rgba[idx + 3] = alpha;
        }
    }

    rgba
}

pub fn build_icon(kind: IconKind) -> Result<Icon, tray_icon::BadIcon> {
    let rgba = render_rgba(kind);
    Icon::from_rgba(rgba, ICON_SIZE, ICON_SIZE)
}

/// Evaluates whether normalized point `(x, y)` in `[0, 1]^2` is inked for the given icon kind.
fn sample_icon(kind: IconKind, x: f32, y: f32) -> bool {
    let outer = in_shield(x, y, 0.0);
    if !outer {
        return false;
    }

    match kind {
        IconKind::Disconnected => {
            // Crisp hollow shield outline.
            !in_shield(x, y, 0.095)
        }
        IconKind::Transitioning => {
            // Hollow shield outline with a centered indicator dot.
            let outline = !in_shield(x, y, 0.095);
            let dx = x - 0.50;
            let dy = y - 0.50;
            let center_dot = (dx * dx + dy * dy) <= 0.095_f32.powi(2);
            outline || center_dot
        }
        IconKind::Connected => {
            // Solid shield with a clean checkmark cutout.
            !in_checkmark(x, y)
        }
    }
}

/// Signed shield silhouette inset by `inset` (0.0 = outer boundary, positive = shrunk interior).
fn in_shield(x: f32, y: f32, inset: f32) -> bool {
    let top = 0.12 + inset;
    let bottom = 0.89 - inset;
    if y < top || y > bottom {
        return false;
    }

    // Slight peaked arch at the top of the shield.
    let dx = (x - 0.5).abs();
    let arch_top = top + 0.05 * (dx / 0.36).min(1.0);
    if y < arch_top {
        return false;
    }

    let max_half_width = (0.35 - inset).max(0.0);
    let taper_start = 0.48;
    let half_w = if y <= taper_start {
        max_half_width
    } else {
        let t = ((y - taper_start) / (bottom - taper_start)).clamp(0.0, 1.0);
        // Smooth heraldic taper to a rounded bottom point.
        max_half_width * (1.0 - t * t).max(0.0)
    };

    dx <= half_w
}

/// Checkmark geometry carved out of the connected shield.
fn in_checkmark(x: f32, y: f32) -> bool {
    let radius = 0.052;
    dist_to_segment(x, y, 0.34, 0.52, 0.46, 0.64) <= radius
        || dist_to_segment(x, y, 0.46, 0.64, 0.67, 0.39) <= radius
}

fn dist_to_segment(px: f32, py: f32, ax: f32, ay: f32, bx: f32, by: f32) -> f32 {
    let vx = bx - ax;
    let vy = by - ay;
    let wx = px - ax;
    let wy = py - ay;
    let len_sq = vx * vx + vy * vy;
    let t = if len_sq <= f32::EPSILON {
        0.0
    } else {
        ((wx * vx + wy * vy) / len_sq).clamp(0.0, 1.0)
    };
    let cx = ax + t * vx;
    let cy = ay + t * vy;
    ((px - cx).powi(2) + (py - cy).powi(2)).sqrt()
}

/// Renders the dark-slate + glowing cyan shield macOS application icon (`size x size` RGBA).
pub fn render_app_icon_rgba(size: u32) -> Vec<u8> {
    let s = size as usize;
    let inv = 1.0 / (size as f32);
    let mut rgba = vec![0u8; s * s * 4];

    for py in 0..s {
        let y = (py as f32 + 0.5) * inv;
        for px in 0..s {
            let x = (px as f32 + 0.5) * inv;
            let [r, g, b, a] = sample_app_icon_pixel(x, y);
            let idx = (py * s + px) * 4;
            rgba[idx] = r;
            rgba[idx + 1] = g;
            rgba[idx + 2] = b;
            rgba[idx + 3] = a;
        }
    }

    rgba
}

/// Writes the high-resolution `1024x1024` macOS AppIcon PNG to `path` with zero external crates.
pub fn write_app_icon_png(path: &Path) -> io::Result<()> {
    let rgba = render_app_icon_rgba(APP_ICON_SIZE);
    write_rgba_png(path, APP_ICON_SIZE, APP_ICON_SIZE, &rgba)
}

fn sample_app_icon_pixel(x: f32, y: f32) -> [u8; 4] {
    // Standard macOS Big Sur+ icon inset (~9.8% margin, corner radius ~22% of box).
    let d_sq = sdf_rounded_rect(x - 0.5, y - 0.5, 0.402, 0.402, 0.180);
    // Smooth anti-aliased edge (~1.5px at 1024px)
    let edge_aa = (0.5 - d_sq * 512.0).clamp(0.0, 1.0);
    if edge_aa <= 0.001 {
        return [0, 0, 0, 0];
    }

    // Dark slate gradient background (#1c2631 top -> #0f141b bottom)
    let t_y = ((y - 0.098) / 0.804).clamp(0.0, 1.0);
    let mut r = 29.0 * (1.0 - t_y) + 14.0 * t_y;
    let mut g = 39.0 * (1.0 - t_y) + 19.0 * t_y;
    let mut b = 50.0 * (1.0 - t_y) + 26.0 * t_y;

    // Subtle radial cyan ambient glow behind the shield
    let dx_c = x - 0.5;
    let dy_c = y - 0.48;
    let dist_c = (dx_c * dx_c + dy_c * dy_c).sqrt();
    let glow = (1.0 - (dist_c / 0.36).clamp(0.0, 1.0)).powi(2) * 0.28;
    r += (66.0 - r) * glow;
    g += (235.0 - g) * glow;
    b += (217.0 - b) * glow;

    // Crisp subtle glass rim right inside the squircle edge
    if d_sq > -0.009 && d_sq <= 0.0 {
        let rim = (1.0 - (d_sq.abs() / 0.009)).clamp(0.0, 1.0) * 0.18;
        r += (255.0 - r) * rim;
        g += (255.0 - g) * rim;
        b += (255.0 - b) * rim;
    }

    // Transform into shield space centered slightly inside the squircle
    let sx = (x - 0.5) / 0.72 + 0.5;
    let sy = (y - 0.5) / 0.72 + 0.5;

    let outer_shield = in_shield(sx, sy, 0.0);
    let inner_shield = in_shield(sx, sy, 0.078);
    let shield_stroke = outer_shield && !inner_shield;

    // Inner translucent teal tint inside the shield
    if inner_shield {
        let fill = 0.11;
        r += (66.0 - r) * fill;
        g += (235.0 - g) * fill;
        b += (217.0 - b) * fill;
    }

    // Power-stem + M-chevrons emblem inside shield
    let emblem = in_app_emblem(sx, sy);

    if shield_stroke || emblem {
        // Bright cyan-teal vertical gradient (#56f5e4 -> #2dd4bf)
        let st = ((sy - 0.12) / 0.77).clamp(0.0, 1.0);
        r = 86.0 * (1.0 - st) + 45.0 * st;
        g = 245.0 * (1.0 - st) + 212.0 * st;
        b = 228.0 * (1.0 - st) + 191.0 * st;
    }

    [
        r.clamp(0.0, 255.0).round() as u8,
        g.clamp(0.0, 255.0).round() as u8,
        b.clamp(0.0, 255.0).round() as u8,
        (edge_aa * 255.0).round() as u8,
    ]
}

fn sdf_rounded_rect(px: f32, py: f32, half_w: f32, half_h: f32, radius: f32) -> f32 {
    let qx = px.abs() - (half_w - radius);
    let qy = py.abs() - (half_h - radius);
    let out_dist = (qx.max(0.0).powi(2) + qy.max(0.0).powi(2)).sqrt();
    let in_dist = qx.max(qy).min(0.0);
    out_dist + in_dist - radius
}

/// Crisp stylized 'M' emblem inside the shield matching the popover header mark.
fn in_app_emblem(x: f32, y: f32) -> bool {
    let r = 0.033;
    dist_to_segment(x, y, 0.36, 0.63, 0.36, 0.37) <= r
        || dist_to_segment(x, y, 0.36, 0.37, 0.50, 0.53) <= r
        || dist_to_segment(x, y, 0.50, 0.53, 0.64, 0.37) <= r
        || dist_to_segment(x, y, 0.64, 0.37, 0.64, 0.63) <= r
}

/// Minimal zero-dependency RGBA PNG writer using RFC 1950 stored-block zlib streams.
fn write_rgba_png(path: &Path, width: u32, height: u32, rgba: &[u8]) -> io::Result<()> {
    let file = File::create(path)?;
    let mut out = BufWriter::new(file);

    // PNG signature
    out.write_all(&[137, 80, 78, 71, 13, 10, 26, 10])?;

    // IHDR chunk
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.push(8); // bit depth
    ihdr.push(6); // color type RGBA
    ihdr.push(0); // compression
    ihdr.push(0); // filter
    ihdr.push(0); // interlace
    write_png_chunk(&mut out, b"IHDR", &ihdr)?;

    // Build unfiltered scanlines (filter byte 0 + row RGBA bytes)
    let row_bytes = (width as usize) * 4;
    let mut raw = Vec::with_capacity((row_bytes + 1) * (height as usize));
    for row in 0..(height as usize) {
        raw.push(0);
        let start = row * row_bytes;
        raw.extend_from_slice(&rgba[start..start + row_bytes]);
    }

    // Wrap raw scanlines in valid zlib stored blocks (no external compression crate needed)
    let zlib = wrap_zlib_stored(&raw);
    write_png_chunk(&mut out, b"IDAT", &zlib)?;
    write_png_chunk(&mut out, b"IEND", &[])?;
    out.flush()
}

fn write_png_chunk<W: Write>(out: &mut W, chunk_type: &[u8; 4], data: &[u8]) -> io::Result<()> {
    out.write_all(&(data.len() as u32).to_be_bytes())?;
    out.write_all(chunk_type)?;
    out.write_all(data)?;
    let crc = crc32_png(chunk_type, data);
    out.write_all(&crc.to_be_bytes())
}

fn wrap_zlib_stored(data: &[u8]) -> Vec<u8> {
    const MAX_BLOCK: usize = 65_535;
    let num_blocks = data.len().div_ceil(MAX_BLOCK).max(1);
    let mut out = Vec::with_capacity(2 + data.len() + num_blocks * 5 + 4);
    // Zlib header: CMF=0x78 (deflate, 32K window), FLG=0x01 (check bits)
    out.push(0x78);
    out.push(0x01);

    let mut offset = 0usize;
    loop {
        let remaining = data.len() - offset;
        let len = remaining.min(MAX_BLOCK);
        let is_final = offset + len >= data.len();
        out.push(if is_final { 0x01 } else { 0x00 });
        let len_u16 = len as u16;
        let nlen_u16 = !len_u16;
        out.extend_from_slice(&len_u16.to_le_bytes());
        out.extend_from_slice(&nlen_u16.to_le_bytes());
        out.extend_from_slice(&data[offset..offset + len]);
        offset += len;
        if is_final {
            break;
        }
    }

    let adler = adler32(data);
    out.extend_from_slice(&adler.to_be_bytes());
    out
}

fn adler32(data: &[u8]) -> u32 {
    const MOD: u32 = 65_521;
    let mut s1: u32 = 1;
    let mut s2: u32 = 0;
    for &b in data {
        s1 = (s1 + u32::from(b)) % MOD;
        s2 = (s2 + s1) % MOD;
    }
    (s2 << 16) | s1
}

fn crc32_png(chunk_type: &[u8; 4], data: &[u8]) -> u32 {
    let mut crc: u32 = 0xffff_ffff;
    for &b in chunk_type.iter().chain(data.iter()) {
        crc ^= u32::from(b);
        for _ in 0..8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ 0xedb8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn renders_valid_distinct_icons() {
        let disc = render_rgba(IconKind::Disconnected);
        let trans = render_rgba(IconKind::Transitioning);
        let conn = render_rgba(IconKind::Connected);

        let expected_len = (ICON_SIZE * ICON_SIZE * 4) as usize;
        assert_eq!(disc.len(), expected_len);
        assert_eq!(trans.len(), expected_len);
        assert_eq!(conn.len(), expected_len);

        let alpha_sum =
            |buf: &[u8]| -> usize { buf.chunks_exact(4).map(|px| usize::from(px[3])).sum() };
        let disc_sum = alpha_sum(&disc);
        let trans_sum = alpha_sum(&trans);
        let conn_sum = alpha_sum(&conn);

        assert!(disc_sum > 0, "disconnected icon should have visible pixels");
        assert!(
            trans_sum > disc_sum,
            "transitioning icon should add center dot"
        );
        assert!(
            conn_sum > trans_sum,
            "connected solid shield should have more ink than outline"
        );
        assert_ne!(disc, conn);
    }

    #[test]
    fn writes_valid_app_icon_png_header() {
        let tmp = TempDir::new().unwrap();
        let out = tmp.path().join("app.png");
        let small = render_app_icon_rgba(64);
        write_rgba_png(&out, 64, 64, &small).unwrap();
        let bytes = std::fs::read(&out).unwrap();
        assert_eq!(&bytes[..8], &[137, 80, 78, 71, 13, 10, 26, 10]);
        assert_eq!(&bytes[12..16], b"IHDR");
    }
}
