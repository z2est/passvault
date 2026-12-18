//! 백업 묶음 틀 테스트.

use std::io::{self, Cursor, Read, Seek, SeekFrom};

use super::*;

/// V21의 블롭 ID(`e0e1…ef`).
fn bid() -> BlobId {
    BlobId::from_hex("e0e1e2e3e4e5e6e7e8e9eaebecedeeef").unwrap()
}

fn id(n: u32) -> BlobId {
    let mut bytes = [0u8; 16];
    bytes[12..].copy_from_slice(&n.to_be_bytes());
    BlobId::from_bytes(bytes)
}

/// 기대 바이트(104바이트).
const V21: &str = concat!(
    "50 56 42 41 43 4b 00 01",
    "00 00 00 00 69 36 15 00",
    "00 0f 76 61 75 6c 74 2e 70 61 73 73 76 61 75 6c 74",
    "00 00 00 00 00 00 00 03 61 62 63",
    "00 2a 62 6c 6f 62 73 2f 65 30 65 31 65 32 65 33 65 34 65 35 65 36",
    "65 37 65 38 65 39 65 61 65 62 65 63 65 64 65 65 65 66 2e 65 6e",
    "63",
    "00 00 00 00 00 00 00 02 68 69",
    "00 00 00 00 00 02",
);

fn v21() -> Vec<u8> {
    hex::decode(V21.replace(' ', "")).unwrap()
}

/// 볼트 `vault`와 블롭들로 묶음을 씁니다.
fn bundle(created_at: u64, vault: &[u8], blobs: &[(BlobId, &[u8])]) -> Vec<u8> {
    let mut writer = BackupWriter::new(Vec::new(), created_at, vault).unwrap();
    for (id, data) in blobs {
        writer.blob(id, data).unwrap();
    }
    writer.finish().unwrap().0
}

/// 읽은 항목과 데이터.
type Items = Vec<(BackupEntry, Vec<u8>)>;

/// 묶음을 끝까지 읽어 `created_at`과 항목·데이터를 돌려줍니다.
fn read_all(bytes: &[u8]) -> Result<(u64, Items), CoreError> {
    let mut reader = BackupReader::new(Cursor::new(bytes), bytes.len() as u64)?;
    let mut items = Vec::new();
    while let Some(item) = reader.next_item()? {
        let data = reader.read_data()?;
        assert_eq!(data.len() as u64, item.len);
        items.push((item.entry, data));
    }
    Ok((reader.created_at(), items))
}

fn read_err(bytes: &[u8]) -> CoreError {
    read_all(bytes).unwrap_err()
}

/// 틀 하나를 손으로 조립합니다.
struct Raw(Vec<u8>);

impl Raw {
    fn head(created_at: u64) -> Self {
        let mut v = b"PVBACK\x00\x01".to_vec();
        v.extend_from_slice(&created_at.to_be_bytes());
        Self(v)
    }
    fn entry(mut self, name: &[u8], data: &[u8]) -> Self {
        self.0.extend_from_slice(&(name.len() as u16).to_be_bytes());
        self.0.extend_from_slice(name);
        self.0.extend_from_slice(&(data.len() as u64).to_be_bytes());
        self.0.extend_from_slice(data);
        self
    }
    fn name_len(mut self, len: u16) -> Self {
        self.0.extend_from_slice(&len.to_be_bytes());
        self
    }
    fn end(mut self, count: u32) -> Self {
        self.0.extend_from_slice(&[0, 0]);
        self.0.extend_from_slice(&count.to_be_bytes());
        self
    }
    fn blob_name(id: &BlobId) -> Vec<u8> {
        format!("blobs/{}.enc", id.to_hex()).into_bytes()
    }
}

#[test]
fn v21_write_and_read() {
    let written = bundle(1_765_152_000, b"abc", &[(bid(), b"hi")]);
    assert_eq!(written.len(), 104);
    assert_eq!(hex::encode(&written), hex::encode(v21()));
    let (created_at, items) = read_all(&written).unwrap();
    assert_eq!(created_at, 1_765_152_000);
    assert_eq!(
        items,
        vec![
            (BackupEntry::Vault, b"abc".to_vec()),
            (BackupEntry::Blob(bid()), b"hi".to_vec())
        ]
    );
    assert_eq!(backup_size(3, &[2]).unwrap(), 104);
}

#[test]
fn round_trip_many_blobs_and_skips() {
    let blobs: Vec<(BlobId, Vec<u8>)> = (1..=5)
        .map(|n| (id(n), vec![n as u8; n as usize]))
        .collect();
    let refs: Vec<(BlobId, &[u8])> = blobs.iter().map(|(i, d)| (*i, d.as_slice())).collect();
    let bytes = bundle(0, b"vault-bytes", &refs);
    assert_eq!(
        backup_size(
            11,
            &blobs
                .iter()
                .map(|(_, d)| d.len() as u64)
                .collect::<Vec<_>>()
        )
        .unwrap(),
        bytes.len() as u64
    );
    // 데이터를 받지 않고 넘겨도 끝까지 같은 순서로 읽고, 끝을 확인합니다.
    let mut reader = BackupReader::new(Cursor::new(&bytes), bytes.len() as u64).unwrap();
    let mut seen = Vec::new();
    while let Some(item) = reader.next_item().unwrap() {
        seen.push(item.entry);
        if item.entry == BackupEntry::Blob(id(3)) {
            assert_eq!(reader.read_data().unwrap(), vec![3u8; 3]);
        }
    }
    assert_eq!(seen.len(), 6);
    assert_eq!(reader.next_item().unwrap(), None);
    // 같은 핸들을 되감아 다시 읽습니다(두 번째 읽기).
    let mut again = BackupReader::new(reader.into_inner(), bytes.len() as u64).unwrap();
    assert_eq!(
        again.next_item().unwrap().unwrap().entry,
        BackupEntry::Vault
    );
    assert_eq!(again.read_data().unwrap(), b"vault-bytes");
    // 블롭 없는 묶음.
    let (_, items) = read_all(&bundle(5, b"v", &[])).unwrap();
    assert_eq!(items, vec![(BackupEntry::Vault, b"v".to_vec())]);
}

#[test]
fn writer_refuses_order_and_limits_before_writing() {
    // 볼트 파일 상한과 빈 볼트.
    assert_eq!(
        BackupWriter::new(Vec::new(), 0, &[]).err(),
        Some(CoreError::LimitExceeded(Limit::VaultFile))
    );
    let big = vec![0u8; MAX_VAULT_FILE + 1];
    assert_eq!(
        BackupWriter::new(Vec::new(), 0, &big).err(),
        Some(CoreError::LimitExceeded(Limit::VaultFile))
    );
    assert_eq!(
        BackupWriter::new(Vec::new(), MAX_SAFE_INTEGER + 1, b"v").err(),
        Some(CoreError::Malformed("backup.header"))
    );
    let mut writer = BackupWriter::new(Vec::new(), 0, b"v").unwrap();
    writer.blob(&id(2), b"x").unwrap();
    let before = writer.written;
    assert_eq!(
        writer.blob(&id(2), b"x"),
        Err(CoreError::Malformed("backup.order"))
    );
    assert_eq!(
        writer.blob(&id(1), b"x"),
        Err(CoreError::Malformed("backup.order"))
    );
    let too_big = vec![0u8; MAX_BLOB_FILE + 1];
    assert_eq!(
        writer.blob(&id(3), &too_big),
        Err(CoreError::LimitExceeded(Limit::BlobPlaintext))
    );
    assert_eq!(writer.written, before);
    // 블롭 수 상한.
    let mut writer = BackupWriter::new(Vec::new(), 0, b"v").unwrap();
    for n in 1..=MAX_BACKUP_BLOBS as u32 {
        writer.blob(&id(n), b"").unwrap();
    }
    assert_eq!(
        writer.blob(&id(MAX_BACKUP_BLOBS as u32 + 1), b""),
        Err(CoreError::LimitExceeded(Limit::BackupBlobs))
    );
    let (bytes, size) = writer.finish().unwrap();
    assert_eq!(size, bytes.len() as u64);
    assert_eq!(read_all(&bytes).unwrap().1.len(), MAX_BACKUP_BLOBS + 1);
    // 크기 미리 보기.
    assert_eq!(
        backup_size(1, &vec![0; MAX_BACKUP_BLOBS + 1]),
        Err(CoreError::LimitExceeded(Limit::BackupBlobs))
    );
    assert_eq!(
        backup_size(1, &vec![MAX_BLOB_FILE as u64; 820]),
        Err(CoreError::LimitExceeded(Limit::BackupFile))
    );
    assert!(backup_size(MAX_VAULT_FILE as u64, &vec![MAX_BLOB_FILE as u64; 800]).is_ok());
}

/// 16GiB 직전까지 쓴 것으로 셈한 묶음은 블롭을 더 받지 않습니다(쓰지 않고 거부).
#[test]
fn writer_refuses_bundle_over_file_limit() {
    let mut writer = BackupWriter::new(io::sink(), 0, b"v").unwrap();
    writer.written = MAX_BACKUP_FILE - END_LEN - entry_len(BLOB_NAME_LEN, 2) + 1;
    assert_eq!(
        writer.blob(&id(1), b"hi"),
        Err(CoreError::LimitExceeded(Limit::BackupFile))
    );
    writer.written -= 1;
    assert_eq!(writer.blob(&id(1), b"hi"), Ok(()));
    assert_eq!(writer.written, MAX_BACKUP_FILE - END_LEN);
}

/// 형식 밖 이름은 모두 `backup.name`입니다. `name_len` 65는 이름을 읽기 전입니다.
#[test]
fn n26_names_outside_the_two_forms() {
    let hex = "e0e1e2e3e4e5e6e7e8e9eaebecedeeef";
    let names: Vec<Vec<u8>> = vec![
        b"../vault.passvault".to_vec(),
        b"/vault.passvault".to_vec(),
        b"blobs/../vault.passvault".to_vec(),
        format!("blobs\\{hex}.enc").into_bytes(),
        b"C:vault.passvault".to_vec(),
        b"\\\\server\\vault.passvault".to_vec(),
        b"vault.passvault:x".to_vec(),
        b"vault.passvault.".to_vec(),
        b"vault.passvault ".to_vec(),
        b"./vault.passvault".to_vec(),
        b"Vault.passvault".to_vec(),
        format!("blobs/{}.enc", hex.to_uppercase()).into_bytes(),
        format!("blobs/{hex}.ENC").into_bytes(),
        format!("blobs/{}.enc", &hex[..31]).into_bytes(),
        format!("blobs/{hex}0.enc").into_bytes(),
        format!("blobs/{hex}").into_bytes(),
        format!("blobs/{hex}.enc/").into_bytes(),
        format!("blobs//{hex}.enc").into_bytes(),
        b"vault\0passvault".to_vec(),
        "\u{ff56}ault.passvault".as_bytes().to_vec(),
        b"vault.p\xc3\xa9ssvault".to_vec(),
        b"vault.pe\xcc\x81ssvault".to_vec(),
        b"vault.bak".to_vec(),
        b"device.json".to_vec(),
        format!("snapshots/00000000000000000001-{hex}.passvault").into_bytes(),
        // 블롭 자리의 비 UTF-8 바이트.
        [b"blobs/".as_slice(), &[0xffu8; 32], b".enc"].concat(),
    ];
    for name in &names {
        // 첫 항목 자리와 블롭 자리 모두에서 거부합니다.
        let first = Raw::head(0).entry(name, b"x").end(1).0;
        assert_eq!(
            read_err(&first),
            CoreError::Malformed("backup.name"),
            "{}",
            String::from_utf8_lossy(name)
        );
        let second = Raw::head(0)
            .entry(b"vault.passvault", b"v")
            .entry(name, b"x")
            .end(2)
            .0;
        assert_eq!(read_err(&second), CoreError::Malformed("backup.name"));
    }
    // name_len 65: 이름 바이트를 읽기 전에 거부합니다(뒤에 바이트가 없어도 backup.length가 아님).
    let long = Raw::head(0).name_len(65).0;
    assert_eq!(read_err(&long), CoreError::Malformed("backup.name"));
    let long = Raw::head(0).entry(b"vault.passvault", b"v").name_len(65).0;
    assert_eq!(read_err(&long), CoreError::Malformed("backup.name"));
}

/// 틀 오류. 모두 묶음 전체 거부입니다.
#[test]
fn n27_frame_errors() {
    let good = v21();
    // 7바이트, 12바이트.
    assert_eq!(read_err(&good[..7]), CoreError::Malformed("backup.magic"));
    assert_eq!(read_err(&good[..12]), CoreError::Malformed("backup.header"));
    assert_eq!(read_err(&[]), CoreError::Malformed("backup.magic"));
    // magic 앞 7바이트 바꿈.
    for at in 0..7 {
        let mut bad = good.clone();
        bad[at] ^= 0x20;
        assert_eq!(read_err(&bad), CoreError::Malformed("backup.magic"), "{at}");
    }
    // 버전 0·2.
    for version in [0u8, 2, 0xff] {
        let mut bad = good.clone();
        bad[7] = version;
        assert_eq!(
            read_err(&bad),
            CoreError::UnsupportedFormat {
                found: u64::from(version)
            }
        );
    }
    // created_at 2^53.
    let bad = Raw::head(MAX_SAFE_INTEGER + 1)
        .entry(b"vault.passvault", b"v")
        .end(1)
        .0;
    assert_eq!(read_err(&bad), CoreError::Malformed("backup.header"));
    let edge = Raw::head(MAX_SAFE_INTEGER)
        .entry(b"vault.passvault", b"v")
        .end(1)
        .0;
    assert_eq!(read_all(&edge).unwrap().0, MAX_SAFE_INTEGER);

    let vault = b"vault.passvault".as_slice();
    let b1 = Raw::blob_name(&id(1));
    let b2 = Raw::blob_name(&id(2));
    let order = [
        // 첫 항목이 블롭.
        Raw::head(0).entry(&b1, b"x").entry(vault, b"v").end(2).0,
        // 볼트 항목 둘.
        Raw::head(0).entry(vault, b"v").entry(vault, b"v").end(2).0,
        // 같은 블롭 ID 둘.
        Raw::head(0)
            .entry(vault, b"v")
            .entry(&b1, b"x")
            .entry(&b1, b"x")
            .end(3)
            .0,
        // 블롭 ID 내림차순.
        Raw::head(0)
            .entry(vault, b"v")
            .entry(&b2, b"x")
            .entry(&b1, b"x")
            .end(3)
            .0,
        // 볼트 없이 끝 표시.
        Raw::head(0).end(0).0,
        // 블롭 뒤 볼트.
        Raw::head(0)
            .entry(vault, b"v")
            .entry(&b1, b"x")
            .entry(vault, b"v")
            .end(3)
            .0,
    ];
    for bad in &order {
        assert_eq!(read_err(bad), CoreError::Malformed("backup.order"));
    }
    // 데이터 중간에서 끝남, 이름 중간, data_len 중간.
    let full = Raw::head(0)
        .entry(vault, b"vault")
        .entry(&b1, b"blob")
        .end(2)
        .0;
    let blob_data_end = full.len() - 6;
    for cut in [
        blob_data_end - 1,
        blob_data_end - 4,
        16 + 2 + 5,
        16 + 2 + 15 + 3,
    ] {
        assert_eq!(
            read_err(&full[..cut]),
            CoreError::Malformed("backup.length"),
            "{cut}"
        );
    }
    // 항목 경계에서 끝 표시 없이 끝남, 끝 표시·항목 수 중간에서 끝남.
    for cut in [
        blob_data_end,
        blob_data_end + 1,
        blob_data_end + 2,
        blob_data_end + 5,
    ] {
        assert_eq!(
            read_err(&full[..cut]),
            CoreError::Malformed("backup.end"),
            "{cut}"
        );
    }
    // 항목 수 3.
    let bad = Raw::head(0).entry(vault, b"v").entry(&b1, b"x").end(3).0;
    assert_eq!(read_err(&bad), CoreError::Malformed("backup.count"));
    let bad = Raw::head(0).entry(vault, b"v").entry(&b1, b"x").end(1).0;
    assert_eq!(read_err(&bad), CoreError::Malformed("backup.count"));
    // 끝 뒤 바이트 1.
    let mut bad = good.clone();
    bad.push(0);
    assert_eq!(read_err(&bad), CoreError::Malformed("backup.trailing"));
}

/// 읽은 바이트를 세고, 정해진 위치 너머를 읽으려 하면 실패하는 스트림입니다(할당·읽기 전에 멈추는지).
struct Guarded {
    inner: Cursor<Vec<u8>>,
    /// 이 위치 너머는 읽지 않아야 합니다.
    fence: u64,
}

impl Read for Guarded {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let pos = self.inner.position();
        assert!(
            pos + buf.len() as u64 <= self.fence,
            "읽지 않아야 할 데이터를 읽음: {pos}+{}",
            buf.len()
        );
        self.inner.read(buf)
    }
}

impl Seek for Guarded {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        self.inner.seek(to)
    }
}

/// 항목 상한을 넘는 길이, 잘린 길이, 묶음 상한은 데이터를 읽거나 버퍼를 잡기 전에 거부합니다.
#[test]
fn n27_limits_stop_before_reading_data() {
    let vault = b"vault.passvault".as_slice();
    let header_of = |name: &[u8], data_len: u64, after_vault: bool| {
        let mut raw = Raw::head(0);
        if after_vault {
            raw = raw.entry(vault, b"v");
        }
        raw = raw.name_len(name.len() as u16);
        raw.0.extend_from_slice(name);
        raw.0.extend_from_slice(&data_len.to_be_bytes());
        raw.0
    };
    let cases = [
        (
            header_of(vault, MAX_VAULT_FILE as u64 + 1, false),
            CoreError::TooLarge {
                limit: MAX_VAULT_FILE as u64,
            },
        ),
        (
            header_of(&Raw::blob_name(&id(1)), MAX_BLOB_FILE as u64 + 1, true),
            CoreError::TooLarge {
                limit: MAX_BLOB_FILE as u64,
            },
        ),
        (
            header_of(vault, u64::MAX, false),
            CoreError::TooLarge {
                limit: MAX_VAULT_FILE as u64,
            },
        ),
        // 상한 안이지만 남은 크기보다 큰 길이(잘린 묶음): 64MiB 버퍼를 잡지 않습니다.
        (
            header_of(vault, MAX_VAULT_FILE as u64, false),
            CoreError::Malformed("backup.length"),
        ),
    ];
    for (bytes, expected) in cases {
        let fence = bytes.len() as u64;
        let len = fence + 100;
        let mut padded = bytes.clone();
        padded.extend_from_slice(&[0u8; 100]);
        let stream = Guarded {
            inner: Cursor::new(padded),
            fence,
        };
        let mut reader = BackupReader::new(stream, len).unwrap();
        assert_eq!(
            reader.next_item().and_then(|_| reader.next_item()),
            Err(expected)
        );
    }
    // 묶음 16GiB + 1: 아무것도 읽지 않습니다.
    let stream = Guarded {
        inner: Cursor::new(v21()),
        fence: 0,
    };
    assert_eq!(
        BackupReader::new(stream, MAX_BACKUP_FILE + 1).err(),
        Some(CoreError::TooLarge {
            limit: MAX_BACKUP_FILE
        })
    );
}

/// 블롭 항목 40,001개는 `LimitExceeded(BackupBlobs)`입니다(40,000개는 받음).
#[test]
fn n27_too_many_blobs() {
    let mut raw = Raw::head(0).entry(b"vault.passvault", b"v");
    for n in 1..=MAX_BACKUP_BLOBS as u32 {
        raw = raw.entry(&Raw::blob_name(&id(n)), b"");
    }
    let ok = Raw(raw.0.clone()).end(MAX_BACKUP_BLOBS as u32 + 1).0;
    assert_eq!(read_all(&ok).unwrap().1.len(), MAX_BACKUP_BLOBS + 1);
    let bad = raw
        .entry(&Raw::blob_name(&id(MAX_BACKUP_BLOBS as u32 + 1)), b"")
        .end(MAX_BACKUP_BLOBS as u32 + 2)
        .0;
    assert_eq!(read_err(&bad), CoreError::LimitExceeded(Limit::BackupBlobs));
}

/// `fstat` 뒤에 길어진 파일의 바이트도 끝 뒤 바이트이고, 짧아진 파일은 잘린 묶음입니다.
#[test]
fn length_is_bounded_by_fstat_size() {
    let good = v21();
    let mut grown = good.clone();
    grown.extend_from_slice(b"more");
    let reader = BackupReader::new(Cursor::new(&grown), good.len() as u64);
    let mut reader = reader.unwrap();
    let mut result = Ok(Some(()));
    while let Ok(Some(())) = result {
        result = reader.next_item().map(|item| item.map(|_| ()));
    }
    assert_eq!(result, Err(CoreError::Malformed("backup.trailing")));
    // 크기를 실제보다 작게 받으면 그 안에서 끝나므로 잘린 묶음입니다.
    let mut reader = BackupReader::new(Cursor::new(&good), good.len() as u64 - 6).unwrap();
    reader.next_item().unwrap();
    reader.next_item().unwrap();
    assert_eq!(reader.next_item(), Err(CoreError::Malformed("backup.end")));
    // 크기를 실제보다 크게 받으면 데이터를 다 읽지 못한 곳에서 잘린 묶음입니다.
    let mut reader = BackupReader::new(Cursor::new(&good[..60]), good.len() as u64).unwrap();
    reader.next_item().unwrap();
    reader.read_data().unwrap();
    assert_eq!(
        reader.next_item(),
        Err(CoreError::Malformed("backup.length"))
    );
}

#[test]
fn read_data_out_of_order_is_rejected() {
    let good = v21();
    let mut reader = BackupReader::new(Cursor::new(&good), good.len() as u64).unwrap();
    assert_eq!(
        reader.read_data(),
        Err(CoreError::Malformed("backup.order"))
    );
    reader.next_item().unwrap();
    reader.read_data().unwrap();
    assert_eq!(
        reader.read_data(),
        Err(CoreError::Malformed("backup.order"))
    );
    // 데이터를 받지 않은 채 skip은 아무것도 하지 않습니다.
    assert_eq!(reader.skip_data(), Ok(()));
}
