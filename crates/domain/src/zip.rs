//! A writer of ZIP archives, for the audit archive ([`crate::audit_archive`]).
//!
//! It writes what the archive needs and nothing more: deflate-compressed entries, UTF-8 names,
//! no encryption, no ZIP64 and no data descriptors. Every size and checksum is known before an
//! entry is written, so a reader never has to look ahead. The writer does not hold the output:
//! [`ZipWriter::add`] and [`ZipWriter::finish`] return the bytes to send, so that the caller
//! can stream them and keep one entry in memory at a time.
//!
//! A stored document is already compressed with gzip ([`crate::documents`]). Its deflate stream
//! is the content of a ZIP entry, and the gzip trailer holds the checksum and the size that the
//! entry needs: [`ZipWriter::add_gzip`] copies the stream as it is, without inflating or
//! compressing anything.
//!
//! # Limits
//!
//! Without ZIP64, an archive holds at most 65,534 entries and its size, and the size of each
//! entry, stay under 4 GiB. A write that would exceed a limit fails with
//! [`std::io::ErrorKind::InvalidInput`].

use std::io::{Error, ErrorKind, Result, Write};

use chrono::{DateTime, Datelike, Timelike, Utc};
use flate2::{Compression, Crc, write::DeflateEncoder};

/// The most entries an archive holds. The end record counts them in 16 bits, and 65,535 means
/// that ZIP64 holds the real count.
pub const MAXIMUM_ENTRIES: usize = 65_534;
/// The most bytes an archive holds, and the most one entry holds: offsets and sizes are 32 bits.
pub const MAXIMUM_BYTES: u64 = u32::MAX as u64;

/// The bytes an entry named `name` adds to an archive besides its content: its local header and
/// its record of the central directory.
pub fn entry_overhead(name: &str) -> u64 {
    // 30 bytes of local header and 46 of central record, and the name in both.
    (30 + 46 + 2 * name.len()) as u64
}

const LOCAL_HEADER: u32 = 0x0403_4b50;
const CENTRAL_HEADER: u32 = 0x0201_4b50;
const END_OF_DIRECTORY: u32 = 0x0605_4b50;
/// Deflate needs version 2.0 to read.
const VERSION_NEEDED: u16 = 20;
/// The made-by field: Unix (3) and version 2.0, so that the external attributes are permissions.
const MADE_BY: u16 = (3 << 8) | 20;
/// Bit 11: names are UTF-8.
const UTF8_NAMES: u16 = 1 << 11;
const DEFLATE: u16 = 8;
/// A regular file, readable by everyone and writable by its owner.
const FILE_MODE: u32 = 0o100_644 << 16;
/// The size of a gzip header without optional fields, which [`crate::documents`] writes.
const GZIP_HEADER: usize = 10;
const GZIP_TRAILER: usize = 8;

struct Entry {
    name: String,
    crc32: u32,
    compressed_size: u32,
    size: u32,
    offset: u32,
}

/// The state of an archive being written.
pub struct ZipWriter {
    /// The time of every entry, in the format of MS-DOS: ZIP has no time zone, so UTC.
    time: u16,
    date: u16,
    /// Bytes written so far.
    offset: u64,
    entries: Vec<Entry>,
}

impl ZipWriter {
    /// A writer that stamps every entry with `modified`.
    pub fn new(modified: DateTime<Utc>) -> Self {
        // MS-DOS dates start in 1980 and have a resolution of two seconds.
        let year = u16::try_from(modified.year().clamp(1980, 2107) - 1980).unwrap_or_default();
        let date = (year << 9) | ((modified.month() as u16) << 5) | modified.day() as u16;
        let time = ((modified.hour() as u16) << 11)
            | ((modified.minute() as u16) << 5)
            | (modified.second() / 2) as u16;
        Self {
            time,
            date,
            offset: 0,
            entries: Vec::new(),
        }
    }

    /// The bytes of an entry named `name` that holds `content`, compressed with deflate.
    pub fn add(&mut self, name: &str, content: &[u8]) -> Result<Vec<u8>> {
        let size = u32::try_from(content.len()).map_err(|_| too_large(name))?;
        let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(content)?;
        let deflated = encoder.finish()?;
        let mut crc = Crc::new();
        crc.update(content);
        self.add_deflated(name, &deflated, crc.sum(), size)
    }

    /// The bytes of an entry named `name` whose content is the document `gzip`, as
    /// [`crate::documents`] compresses it, `size` bytes once inflated. The deflate stream is
    /// copied as it is. It fails when `gzip` is not such a document or when its trailer does
    /// not give `size`.
    pub fn add_gzip(&mut self, name: &str, gzip: &[u8], size: u64) -> Result<Vec<u8>> {
        let invalid = || Error::new(ErrorKind::InvalidData, "the stored document is damaged");
        // A document that large is no damage: the format cannot hold it.
        let size = u32::try_from(size).map_err(|_| too_large(name))?;
        if gzip.len() < GZIP_HEADER + GZIP_TRAILER
            // Magic number, deflate, and no optional field (name, comment, extra data).
            || gzip[..4] != [0x1f, 0x8b, 8, 0]
        {
            return Err(invalid());
        }
        let (deflated, trailer) =
            gzip[GZIP_HEADER..].split_at(gzip.len() - GZIP_HEADER - GZIP_TRAILER);
        let crc32 = u32::from_le_bytes(trailer[..4].try_into().map_err(|_| invalid())?);
        let inflated = u32::from_le_bytes(trailer[4..].try_into().map_err(|_| invalid())?);
        if inflated != size {
            return Err(invalid());
        }
        self.add_deflated(name, deflated, crc32, size)
    }

    fn add_deflated(
        &mut self,
        name: &str,
        deflated: &[u8],
        crc32: u32,
        size: u32,
    ) -> Result<Vec<u8>> {
        if self.entries.len() >= MAXIMUM_ENTRIES {
            return Err(too_large("the number of entries"));
        }
        let compressed_size = u32::try_from(deflated.len()).map_err(|_| too_large(name))?;
        let name_length = u16::try_from(name.len()).map_err(|_| too_large(name))?;
        let offset = u32::try_from(self.offset).map_err(|_| too_large(name))?;
        let mut bytes = Vec::with_capacity(30 + name.len() + deflated.len());
        bytes.extend(LOCAL_HEADER.to_le_bytes());
        bytes.extend(VERSION_NEEDED.to_le_bytes());
        bytes.extend(UTF8_NAMES.to_le_bytes());
        bytes.extend(DEFLATE.to_le_bytes());
        bytes.extend(self.time.to_le_bytes());
        bytes.extend(self.date.to_le_bytes());
        bytes.extend(crc32.to_le_bytes());
        bytes.extend(compressed_size.to_le_bytes());
        bytes.extend(size.to_le_bytes());
        bytes.extend(name_length.to_le_bytes());
        // No extra field.
        bytes.extend(0u16.to_le_bytes());
        bytes.extend(name.as_bytes());
        bytes.extend(deflated);
        // The central directory and its end record follow, so the new offset must still fit.
        let next_offset = self.offset + bytes.len() as u64;
        u32::try_from(next_offset).map_err(|_| too_large(name))?;
        self.offset = next_offset;
        self.entries.push(Entry {
            name: name.to_owned(),
            crc32,
            compressed_size,
            size,
            offset,
        });
        Ok(bytes)
    }

    /// The central directory and the end record, which close the archive.
    pub fn finish(self) -> Result<Vec<u8>> {
        let mut bytes = Vec::new();
        for entry in &self.entries {
            bytes.extend(CENTRAL_HEADER.to_le_bytes());
            bytes.extend(MADE_BY.to_le_bytes());
            bytes.extend(VERSION_NEEDED.to_le_bytes());
            bytes.extend(UTF8_NAMES.to_le_bytes());
            bytes.extend(DEFLATE.to_le_bytes());
            bytes.extend(self.time.to_le_bytes());
            bytes.extend(self.date.to_le_bytes());
            bytes.extend(entry.crc32.to_le_bytes());
            bytes.extend(entry.compressed_size.to_le_bytes());
            bytes.extend(entry.size.to_le_bytes());
            // The name length fits: it was checked when the entry was added.
            bytes.extend((entry.name.len() as u16).to_le_bytes());
            // Extra field, comment, disk number and internal attributes.
            bytes.extend([0u8; 8]);
            bytes.extend(FILE_MODE.to_le_bytes());
            bytes.extend(entry.offset.to_le_bytes());
            bytes.extend(entry.name.as_bytes());
        }
        let directory_size =
            u32::try_from(bytes.len()).map_err(|_| too_large("central directory"))?;
        let directory_offset =
            u32::try_from(self.offset).map_err(|_| too_large("central directory"))?;
        // The sum of the sizes must fit too, or the end record would point nowhere.
        directory_offset
            .checked_add(directory_size)
            .ok_or_else(|| too_large("central directory"))?;
        let count = u16::try_from(self.entries.len()).map_err(|_| too_large("entries"))?;
        bytes.extend(END_OF_DIRECTORY.to_le_bytes());
        // Disk numbers.
        bytes.extend([0u8; 4]);
        bytes.extend(count.to_le_bytes());
        bytes.extend(count.to_le_bytes());
        bytes.extend(directory_size.to_le_bytes());
        bytes.extend(directory_offset.to_le_bytes());
        // No comment.
        bytes.extend(0u16.to_le_bytes());
        Ok(bytes)
    }
}

fn too_large(what: &str) -> Error {
    Error::new(
        ErrorKind::InvalidInput,
        format!("{what} exceeds what a ZIP archive without ZIP64 holds"),
    )
}
