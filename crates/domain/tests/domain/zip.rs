//! The ZIP writer of the audit archive, read back with a reader written for the tests.

use std::io::{Read, Write};

use chrono::{TimeZone, Utc};
use flate2::{Compression, Crc, read::DeflateDecoder, write::GzEncoder};
use nanobom_domain::zip::ZipWriter;

/// One entry of an archive, as a reader sees it.
pub struct Entry {
    pub name: String,
    pub content: Vec<u8>,
    /// The time stamp in the central directory: MS-DOS date, then time.
    pub dos_date: u16,
    pub dos_time: u16,
    pub external_attributes: u32,
}

fn le16(bytes: &[u8], at: usize) -> u16 {
    u16::from_le_bytes(bytes[at..at + 2].try_into().unwrap())
}

fn le32(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}

/// Reads every entry of an archive through its central directory, as `unzip` does, and checks
/// the size and the CRC-32 of each.
pub fn read(archive: &[u8]) -> Vec<Entry> {
    // The record has no comment, so it is the last 22 bytes.
    let end = archive.len() - 22;
    assert_eq!(
        le32(archive, end),
        0x0605_4b50,
        "the end of central directory record"
    );
    let count = usize::from(le16(archive, end + 10));
    assert_eq!(usize::from(le16(archive, end + 8)), count);
    let directory_size = le32(archive, end + 12) as usize;
    let mut at = le32(archive, end + 16) as usize;
    assert_eq!(
        at + directory_size,
        end,
        "the directory ends at the end record"
    );
    assert_eq!(le16(archive, end + 20), 0, "no comment");
    let mut entries = Vec::new();
    for _ in 0..count {
        assert_eq!(le32(archive, at), 0x0201_4b50);
        assert_eq!(le16(archive, at + 8) & (1 << 11), 1 << 11, "UTF-8 names");
        assert_eq!(le16(archive, at + 10), 8, "deflate");
        let crc32 = le32(archive, at + 16);
        let compressed_size = le32(archive, at + 20) as usize;
        let size = le32(archive, at + 24) as usize;
        let name_length = usize::from(le16(archive, at + 28));
        let extra_length = usize::from(le16(archive, at + 30));
        let comment_length = usize::from(le16(archive, at + 32));
        let local = le32(archive, at + 42) as usize;
        let name = String::from_utf8(archive[at + 46..at + 46 + name_length].to_vec()).unwrap();

        assert_eq!(le32(archive, local), 0x0403_4b50);
        assert_eq!(le32(archive, local + 14), crc32);
        assert_eq!(le32(archive, local + 18) as usize, compressed_size);
        assert_eq!(le32(archive, local + 22) as usize, size);
        let local_name = usize::from(le16(archive, local + 26));
        let local_extra = usize::from(le16(archive, local + 28));
        assert_eq!(
            &archive[local + 30..local + 30 + local_name],
            name.as_bytes()
        );
        let data = local + 30 + local_name + local_extra;
        let mut content = Vec::new();
        DeflateDecoder::new(&archive[data..data + compressed_size])
            .read_to_end(&mut content)
            .unwrap();
        assert_eq!(content.len(), size, "{name}: size");
        let mut crc = Crc::new();
        crc.update(&content);
        assert_eq!(crc.sum(), crc32, "{name}: CRC-32");
        entries.push(Entry {
            name,
            content,
            dos_time: le16(archive, at + 12),
            dos_date: le16(archive, at + 14),
            external_attributes: le32(archive, at + 38),
        });
        at += 46 + name_length + extra_length + comment_length;
    }
    assert_eq!(at, end);
    entries
}

fn writer() -> ZipWriter {
    ZipWriter::new(Utc.with_ymd_and_hms(2026, 12, 21, 14, 30, 58).unwrap())
}

fn gzip(content: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(content).unwrap();
    encoder.finish().unwrap()
}

#[test]
fn entries_are_read_back_with_their_names_and_content() {
    let mut zip = writer();
    let mut archive = Vec::new();
    archive.extend(zip.add("manifest.json", b"{}").unwrap());
    archive.extend(zip.add("sbom/é.json", &[7; 100_000]).unwrap());
    archive.extend(zip.add("empty", b"").unwrap());
    archive.extend(zip.finish().unwrap());

    let entries = read(&archive);
    let names: Vec<&str> = entries.iter().map(|entry| entry.name.as_str()).collect();
    assert_eq!(names, ["manifest.json", "sbom/é.json", "empty"]);
    assert_eq!(entries[0].content, b"{}");
    assert_eq!(entries[1].content, vec![7; 100_000]);
    assert!(entries[2].content.is_empty());
    // 2026-12-21 14:30:58 UTC, in MS-DOS fields, with seconds counted by two.
    assert_eq!(entries[0].dos_date, (46 << 9) | (12 << 5) | 21);
    assert_eq!(entries[0].dos_time, (14 << 11) | (30 << 5) | 29);
    // A regular file with mode 0644.
    assert_eq!(entries[0].external_attributes >> 16, 0o100_644);
}

#[test]
fn a_gzip_stream_is_copied_without_being_compressed_again() {
    let document = br#"{"bomFormat":"CycloneDX","components":[]}"#.repeat(500);
    let gzip = gzip(&document);
    let mut zip = writer();
    let mut archive = zip
        .add_gzip("sbom/a.cdx.json", &gzip, document.len() as u64)
        .unwrap();
    archive.extend(zip.finish().unwrap());

    let entries = read(&archive);
    assert_eq!(entries[0].content, document);
    // The deflate stream is in the archive byte for byte: after the 10 bytes of the gzip
    // header and before its 8 bytes of trailer.
    let deflated = &gzip[10..gzip.len() - 8];
    assert!(
        archive
            .windows(deflated.len())
            .any(|window| window == deflated)
    );
}

#[test]
fn a_damaged_or_foreign_gzip_stream_is_refused() {
    let document = b"hello".repeat(100);
    let good = gzip(&document);
    let size = document.len() as u64;
    let mut zip = writer();

    // Not gzip at all, and too short to hold a header and a trailer.
    assert!(
        zip.add_gzip("a", b"not gzip, not gzip, not gzip", size)
            .is_err()
    );
    assert!(zip.add_gzip("a", &good[..12], size).is_err());
    // The size recorded with the document does not match the trailer.
    assert!(zip.add_gzip("a", &good, size + 1).is_err());
    // A header with optional fields (here, a file name) is not what nanobom writes.
    let mut named = good.clone();
    named[3] = 0x08;
    assert!(zip.add_gzip("a", &named, size).is_err());
    // A document of 4 GiB or more is too large for the format, which is not damage.
    let error = zip
        .add_gzip("a", &good, u64::from(u32::MAX) + 1)
        .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    // Nothing was added by the refused calls.
    assert!(read(&zip.finish().unwrap()).is_empty());
}

#[test]
fn names_and_counts_beyond_what_zip_holds_are_refused() {
    let mut zip = writer();
    let long = "x".repeat(70_000);
    assert!(zip.add(&long, b"").is_err());
    let mut archive = Vec::new();
    for index in 0..65_534 {
        archive.extend(zip.add(&index.to_string(), b"").unwrap());
    }
    assert!(zip.add("one too many", b"").is_err());
    // The archive stays valid with the entries that fit.
    archive.extend(zip.finish().unwrap());
    assert_eq!(read(&archive).len(), 65_534);
}
