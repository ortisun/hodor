//! Logos of a tenant and of its organizations: PNG files that Hodor
//! decodes whole and writes again, so that what it serves is pixels it
//! wrote and nothing else.
//!
//! Specified in `docs/architecture/contexts/tenant.md`, "Logos"; the
//! reasons are Decision 0129.

use crate::domain::purge::hex;
use hodor_kernel::{Actor, Digest, DomainError, OrganizationId, Timestamp};
use std::io::Cursor;

hodor_kernel::define_id!(
    /// Identifies a stored logo.
    LogoId
);

/// The largest logo file taken, in bytes: 256 kibibytes.
pub const LARGEST_LOGO_BYTES: usize = 262_144;

/// The longest side of a logo, in pixels.
pub const LONGEST_LOGO_SIDE: u32 = 1024;

/// The eight bytes every PNG file starts with.
const PNG_SIGNATURE: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];

/// What the decoder may allocate: the pixels of the largest logo, four
/// bytes each, twice, and room for its tables.
const DECODER_MEMORY: usize = 16 * 1024 * 1024;

fn logo_invalid(message: impl Into<String>) -> DomainError {
    DomainError::invalid("tenant.logo_invalid", message.into())
}

/// The refusal of a file larger than [`LARGEST_LOGO_BYTES`].
#[must_use]
pub fn logo_too_large(length: usize) -> DomainError {
    DomainError::invalid(
        "tenant.logo_too_large",
        format!("a logo is at most {LARGEST_LOGO_BYTES} bytes; this file has {length}"),
    )
}

/// The answer when there is no such logo.
#[must_use]
pub fn logo_not_found() -> DomainError {
    DomainError::not_found("tenant.logo_not_found", "there is no such logo")
}

/// Whose logo it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum LogoOwner {
    /// The tenant's own logo.
    Tenant,
    /// An organization's logo.
    Organization(OrganizationId),
}

impl LogoOwner {
    /// The organization, or none for the tenant's own logo.
    #[must_use]
    pub const fn organization(self) -> Option<OrganizationId> {
        match self {
            Self::Tenant => None,
            Self::Organization(organization) => Some(organization),
        }
    }
}

/// A PNG that Hodor wrote from the pixels of a file it was given.
#[derive(Clone, PartialEq, Eq)]
pub struct LogoImage {
    png: Vec<u8>,
    width: u32,
    height: u32,
}

impl std::fmt::Debug for LogoImage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LogoImage")
            .field("bytes", &self.png.len())
            .field("width", &self.width)
            .field("height", &self.height)
            .finish()
    }
}

impl LogoImage {
    /// Decodes a file sent as a logo and writes its pixels again.
    ///
    /// The file must be a PNG of at most [`LARGEST_LOGO_BYTES`] that
    /// decodes whole, every chunk's checksum included, and whose sides are
    /// at most [`LONGEST_LOGO_SIDE`]. The sides are read from the header
    /// before any pixel is decoded. Only the first frame of an animation is
    /// kept, and nothing beside the pixels.
    ///
    /// # Errors
    ///
    /// Returns `tenant.logo_too_large` for a larger file and
    /// `tenant.logo_invalid`, saying which rule, for anything else.
    pub fn from_upload(file: &[u8]) -> Result<Self, DomainError> {
        if file.len() > LARGEST_LOGO_BYTES {
            return Err(logo_too_large(file.len()));
        }
        if !file.starts_with(&PNG_SIGNATURE) {
            return Err(logo_invalid(
                "a logo is a PNG file, and this file does not start as one",
            ));
        }
        let undecodable =
            |_| logo_invalid("the PNG file does not decode: it is damaged or cut short");
        let mut decoder = png::Decoder::new_with_limits(
            Cursor::new(file),
            png::Limits {
                bytes: DECODER_MEMORY,
            },
        );
        decoder.set_ignore_text_chunk(true);
        decoder.set_transformations(
            png::Transformations::EXPAND
                | png::Transformations::STRIP_16
                | png::Transformations::ALPHA,
        );
        let header = decoder.read_header_info().map_err(undecodable)?;
        let (width, height) = (header.width, header.height);
        if width > LONGEST_LOGO_SIDE || height > LONGEST_LOGO_SIDE {
            return Err(logo_invalid(format!(
                "a logo is at most {LONGEST_LOGO_SIDE} pixels on each side; this one is \
                 {width} by {height}"
            )));
        }
        let mut reader = decoder.read_info().map_err(undecodable)?;
        let size = reader
            .output_buffer_size()
            .ok_or_else(|| logo_invalid("the PNG file is too large to decode"))?;
        let mut pixels = vec![0; size];
        let frame = reader.next_frame(&mut pixels).map_err(undecodable)?;
        reader.finish().map_err(undecodable)?;
        if frame.bit_depth != png::BitDepth::Eight {
            return Err(logo_invalid("the PNG file does not decode to 8-bit pixels"));
        }
        let pixels = &pixels[..frame.buffer_size()];
        let rgba = to_rgba(pixels, frame.color_type)
            .ok_or_else(|| logo_invalid("the PNG file does not decode to colors"))?;
        let png = write_png(&rgba, frame.width, frame.height)?;
        Ok(Self {
            png,
            width: frame.width,
            height: frame.height,
        })
    }

    /// The PNG Hodor wrote.
    #[must_use]
    pub fn png(&self) -> &[u8] {
        &self.png
    }

    /// Its width, in pixels.
    #[must_use]
    pub const fn width(&self) -> u32 {
        self.width
    }

    /// Its height, in pixels.
    #[must_use]
    pub const fn height(&self) -> u32 {
        self.height
    }

    /// The SHA-256 of the PNG Hodor wrote, in lowercase hexadecimal: the
    /// logo's name.
    #[must_use]
    pub fn sha256(&self, digest: &dyn Digest) -> String {
        hex(&digest.sha256(&self.png))
    }
}

/// Every pixel as red, green, blue and alpha, from what the decoder gave.
fn to_rgba(pixels: &[u8], color: png::ColorType) -> Option<Vec<u8>> {
    let rgba = match color {
        png::ColorType::Rgba => pixels.to_vec(),
        png::ColorType::Rgb => pixels
            .as_chunks::<3>()
            .0
            .iter()
            .flat_map(|[red, green, blue]| [*red, *green, *blue, 0xff])
            .collect(),
        png::ColorType::GrayscaleAlpha => pixels
            .as_chunks::<2>()
            .0
            .iter()
            .flat_map(|[grey, alpha]| [*grey, *grey, *grey, *alpha])
            .collect(),
        png::ColorType::Grayscale => pixels
            .iter()
            .flat_map(|grey| [*grey, *grey, *grey, 0xff])
            .collect(),
        png::ColorType::Indexed => return None,
    };
    Some(rgba)
}

/// A PNG of 8-bit red, green, blue and alpha, holding its header, its data
/// and its end, nothing more.
fn write_png(rgba: &[u8], width: u32, height: u32) -> Result<Vec<u8>, DomainError> {
    let failed = |error: png::EncodingError| {
        DomainError::internal("tenant.logo_unwritable", "the logo could not be written")
            .with_detail(error.to_string())
    };
    let mut png = Vec::new();
    let mut encoder = png::Encoder::new(&mut png, width, height);
    encoder.set_color(png::ColorType::Rgba);
    encoder.set_depth(png::BitDepth::Eight);
    encoder.set_compression(png::Compression::Balanced);
    let mut writer = encoder.write_header().map_err(failed)?;
    writer.write_image_data(rgba).map_err(failed)?;
    writer.finish().map_err(failed)?;
    Ok(png)
}

/// A logo as it is stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Logo {
    /// Its identifier.
    pub id: LogoId,
    /// Whose logo it is.
    pub owner: LogoOwner,
    /// The SHA-256 of its PNG, in lowercase hexadecimal.
    pub sha256: String,
    /// The PNG Hodor wrote.
    pub png: Vec<u8>,
    /// Its width, in pixels.
    pub width: u32,
    /// Its height, in pixels.
    pub height: u32,
    /// Who set it.
    pub changed_by: Actor,
    /// When it was set.
    pub changed_at: Timestamp,
}

impl Logo {
    /// A new logo of an owner, from an image Hodor wrote.
    #[must_use]
    pub fn new(
        owner: LogoOwner,
        image: LogoImage,
        digest: &dyn Digest,
        changed_by: Actor,
        changed_at: Timestamp,
    ) -> Self {
        let sha256 = image.sha256(digest);
        Self {
            id: LogoId::generate(),
            owner,
            sha256,
            width: image.width,
            height: image.height,
            png: image.png,
            changed_by,
            changed_at,
        }
    }

    /// What the interfaces show of it, without its bytes.
    #[must_use]
    pub fn summary(&self) -> LogoSummary {
        LogoSummary {
            sha256: self.sha256.clone(),
            width: self.width,
            height: self.height,
            changed_at: self.changed_at,
        }
    }
}

/// What the interfaces show of a logo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogoSummary {
    /// The SHA-256 of its PNG, in lowercase hexadecimal: its name.
    pub sha256: String,
    /// Its width, in pixels.
    pub width: u32,
    /// Its height, in pixels.
    pub height: u32,
    /// When it was set.
    pub changed_at: Timestamp,
}

/// Whether a name is one a logo could have: 64 lowercase hexadecimal
/// digits.
#[must_use]
pub fn is_logo_name(name: &str) -> bool {
    name.len() == 64
        && name
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A PNG written by the library, of the given pixels and kind.
    pub(crate) fn encoded(
        width: u32,
        height: u32,
        color: png::ColorType,
        depth: png::BitDepth,
        pixels: &[u8],
        extra: impl FnOnce(&mut png::Encoder<'_, &mut Vec<u8>>),
    ) -> Vec<u8> {
        let mut file = Vec::new();
        let mut encoder = png::Encoder::new(&mut file, width, height);
        encoder.set_color(color);
        encoder.set_depth(depth);
        extra(&mut encoder);
        let mut writer = encoder.write_header().expect("header");
        writer.write_image_data(pixels).expect("pixels");
        writer.finish().expect("end");
        file
    }

    /// A small logo of red, green, blue and alpha.
    pub(crate) fn rgba_logo(width: u32, height: u32) -> Vec<u8> {
        let pixels: Vec<u8> = (0..width * height)
            .flat_map(|index| {
                let value = u8::try_from(index % 251).expect("a byte");
                [value, 0x5c, 0xad, 0xff]
            })
            .collect();
        encoded(
            width,
            height,
            png::ColorType::Rgba,
            png::BitDepth::Eight,
            &pixels,
            |_| {},
        )
    }

    /// The types of the chunks of a PNG, in order.
    fn chunk_types(file: &[u8]) -> Vec<String> {
        assert!(file.starts_with(&PNG_SIGNATURE));
        let mut types = Vec::new();
        let mut at = 8;
        while at < file.len() {
            let length = u32::from_be_bytes(file[at..at + 4].try_into().expect("a length"));
            let length = usize::try_from(length).expect("a length");
            types.push(String::from_utf8_lossy(&file[at + 4..at + 8]).into_owned());
            at += 12 + length;
        }
        assert_eq!(at, file.len(), "nothing after the last chunk");
        types
    }

    fn decoded_pixels(file: &[u8]) -> (png::ColorType, Vec<u8>) {
        let mut reader = png::Decoder::new(Cursor::new(file))
            .read_info()
            .expect("decodes");
        let mut pixels = vec![0; reader.output_buffer_size().expect("a size")];
        let frame = reader.next_frame(&mut pixels).expect("a frame");
        pixels.truncate(frame.buffer_size());
        (frame.color_type, pixels)
    }

    fn refused(file: &[u8]) -> DomainError {
        LogoImage::from_upload(file).expect_err("refused")
    }

    #[test]
    fn a_png_is_written_again_as_red_green_blue_and_alpha_with_three_kinds_of_chunk() {
        let file = rgba_logo(12, 3);
        let image = LogoImage::from_upload(&file).expect("a logo");
        assert_eq!((image.width(), image.height()), (12, 3));
        assert_eq!(chunk_types(image.png()), ["IHDR", "IDAT", "IEND"]);
        let (color, pixels) = decoded_pixels(image.png());
        assert_eq!(color, png::ColorType::Rgba);
        assert_eq!(pixels, decoded_pixels(&file).1);
    }

    #[test]
    fn every_kind_of_png_becomes_the_same_colors() {
        // Grey, 16 bits a sample: two pixels, black and white.
        let grey = encoded(
            2,
            1,
            png::ColorType::Grayscale,
            png::BitDepth::Sixteen,
            &[0, 0, 0xff, 0xff],
            |_| {},
        );
        let (_, pixels) = decoded_pixels(LogoImage::from_upload(&grey).expect("grey").png());
        assert_eq!(pixels, [0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff]);

        // A palette of two colors, the second transparent.
        let indexed = encoded(
            2,
            1,
            png::ColorType::Indexed,
            png::BitDepth::Eight,
            &[0, 1],
            |encoder| {
                encoder.set_palette(vec![0x0b, 0x5c, 0xad, 0xff, 0xff, 0xff]);
                encoder.set_trns(vec![0xff, 0x00]);
            },
        );
        let (color, pixels) =
            decoded_pixels(LogoImage::from_upload(&indexed).expect("indexed").png());
        assert_eq!(color, png::ColorType::Rgba);
        assert_eq!(pixels, [0x0b, 0x5c, 0xad, 0xff, 0xff, 0xff, 0xff, 0x00]);

        // Red, green and blue without alpha.
        let rgb = encoded(
            1,
            1,
            png::ColorType::Rgb,
            png::BitDepth::Eight,
            &[1, 2, 3],
            |_| {},
        );
        let (_, pixels) = decoded_pixels(LogoImage::from_upload(&rgb).expect("rgb").png());
        assert_eq!(pixels, [1, 2, 3, 0xff]);
    }

    #[test]
    fn text_and_metadata_beside_the_pixels_are_gone() {
        let file = encoded(
            1,
            1,
            png::ColorType::Rgba,
            png::BitDepth::Eight,
            &[1, 2, 3, 4],
            |encoder| {
                encoder
                    .add_text_chunk("Comment".into(), "<script>alert(1)</script>".into())
                    .expect("text");
                encoder
                    .add_ztxt_chunk("Author".into(), "someone".into())
                    .expect("compressed text");
                encoder
                    .add_itxt_chunk("Description".into(), "tracking".into())
                    .expect("international text");
                encoder.set_source_gamma(png::ScaledFloat::new(0.45455));
            },
        );
        assert!(chunk_types(&file).len() > 3);
        let image = LogoImage::from_upload(&file).expect("a logo");
        assert_eq!(chunk_types(image.png()), ["IHDR", "IDAT", "IEND"]);
        let written = String::from_utf8_lossy(image.png());
        assert!(!written.contains("script"));
        assert!(!written.contains("Comment"));
    }

    #[test]
    fn a_file_hidden_after_the_end_is_not_kept() {
        // A polyglot: a PNG followed by markup, which a browser sniffing
        // the file might read as a page.
        let mut file = rgba_logo(4, 4);
        file.extend_from_slice(b"<html><script>alert(document.domain)</script></html>");
        let image = LogoImage::from_upload(&file).expect("the PNG decodes");
        assert_eq!(chunk_types(image.png()), ["IHDR", "IDAT", "IEND"]);
        assert!(!String::from_utf8_lossy(image.png()).contains("script"));
    }

    #[test]
    fn only_the_first_frame_of_an_animation_is_kept() {
        let mut file = Vec::new();
        let mut encoder = png::Encoder::new(&mut file, 1, 1);
        encoder.set_color(png::ColorType::Rgba);
        encoder.set_depth(png::BitDepth::Eight);
        encoder.set_animated(2, 0).expect("animated");
        let mut writer = encoder.write_header().expect("header");
        writer
            .write_image_data(&[9, 9, 9, 255])
            .expect("first frame");
        writer
            .write_image_data(&[200, 0, 0, 255])
            .expect("second frame");
        writer.finish().expect("end");
        assert!(chunk_types(&file).contains(&"acTL".to_owned()));

        let image = LogoImage::from_upload(&file).expect("a logo");
        assert_eq!(chunk_types(image.png()), ["IHDR", "IDAT", "IEND"]);
        assert_eq!(decoded_pixels(image.png()).1, [9, 9, 9, 255]);
    }

    #[test]
    fn a_file_that_is_not_a_png_is_refused() {
        let jpeg = [0xff, 0xd8, 0xff, 0xe0, 0, 0x10, b'J', b'F', b'I', b'F', 0];
        let svg = br#"<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>"#;
        let gif = b"GIF89a\x01\x00\x01\x00";
        for file in [&jpeg[..], &svg[..], &gif[..], b"", b"\x89PNG"] {
            let error = refused(file);
            assert_eq!(error.code(), "tenant.logo_invalid");
        }
        assert_eq!(
            refused(&jpeg).message(),
            "a logo is a PNG file, and this file does not start as one"
        );
    }

    #[test]
    fn a_damaged_or_cut_png_is_refused() {
        let file = rgba_logo(16, 16);
        // Cut before the end.
        let error = refused(&file[..file.len() - 20]);
        assert_eq!(error.code(), "tenant.logo_invalid");
        assert_eq!(
            error.message(),
            "the PNG file does not decode: it is damaged or cut short"
        );
        // One byte of the image's data changed: its checksum fails.
        let idat = file
            .windows(4)
            .position(|window| window == b"IDAT")
            .expect("image data");
        let mut damaged = file.clone();
        damaged[idat + 6] ^= 0x01;
        assert_eq!(refused(&damaged).code(), "tenant.logo_invalid");
    }

    #[test]
    fn a_png_wider_or_higher_than_1024_pixels_is_refused() {
        assert!(LogoImage::from_upload(&rgba_logo(1024, 1)).is_ok());
        for (width, height) in [(1025, 1), (1, 1025)] {
            let file = encoded(
                width,
                height,
                png::ColorType::Grayscale,
                png::BitDepth::One,
                &vec![0; usize::try_from(height * width.div_ceil(8)).expect("a size")],
                |_| {},
            );
            let error = refused(&file);
            assert_eq!(error.code(), "tenant.logo_invalid");
            assert!(
                error.message().contains("at most 1024 pixels"),
                "{}",
                error.message()
            );
        }
    }

    #[test]
    fn a_header_that_claims_a_huge_image_is_refused_before_any_pixel() {
        // A header of 60000 by 60000 pixels, then nothing: the header is
        // enough to refuse it.
        let real = rgba_logo(1, 1);
        let mut file = real[..8].to_vec();
        let mut header = b"IHDR".to_vec();
        header.extend_from_slice(&60_000_u32.to_be_bytes());
        header.extend_from_slice(&60_000_u32.to_be_bytes());
        header.extend_from_slice(&[8, 6, 0, 0, 0]);
        file.extend_from_slice(&13_u32.to_be_bytes());
        file.extend_from_slice(&header);
        file.extend_from_slice(&crc32(&header).to_be_bytes());
        let error = refused(&file);
        assert!(
            error.message().contains("60000 by 60000"),
            "{}",
            error.message()
        );
    }

    #[test]
    fn a_file_larger_than_256_kibibytes_is_refused_before_it_is_read() {
        let mut file = rgba_logo(1, 1);
        file.resize(LARGEST_LOGO_BYTES + 1, 0);
        let error = refused(&file);
        assert_eq!(error.code(), "tenant.logo_too_large");
    }

    #[test]
    fn a_logo_is_named_by_the_sha256_of_what_hodor_wrote() {
        let digest = hodor_kernel::random::testing::FakeDigest;
        let mut file = rgba_logo(2, 2);
        file.extend_from_slice(b"after the end");
        let image = LogoImage::from_upload(&file).expect("a logo");
        let name = image.sha256(&digest);
        assert!(is_logo_name(&name));
        assert_eq!(name, hex(&digest.sha256(image.png())));
        assert_ne!(name, hex(&digest.sha256(&file)));
        assert!(!is_logo_name(&name.to_uppercase()));
        assert!(!is_logo_name("../../etc/passwd"));
    }

    /// The checksum of a chunk, for writing a header by hand.
    fn crc32(data: &[u8]) -> u32 {
        let mut crc = 0xffff_ffff_u32;
        for byte in data {
            crc ^= u32::from(*byte);
            for _ in 0..8 {
                crc = if crc & 1 == 1 {
                    (crc >> 1) ^ 0xedb8_8320
                } else {
                    crc >> 1
                };
            }
        }
        !crc
    }
}
