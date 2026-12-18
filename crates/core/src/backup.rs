//! 백업 묶음 `.passvault-backup`의 틀.
//!
//! 키를 쓰지 않습니다. 볼트 폴더 파일의 바이트를 이름 규칙·순서·상한에 맞춰 한 스트림으로 쓰고
//! ([`BackupWriter`]), 같은 규칙으로 읽어 [`BackupEntry`]와 바이트로 돌려줄 뿐입니다([`BackupReader`]).
//! 볼트 항목은 [`crate::VaultFile::parse`], 블롭 항목은 [`crate::BlobFile::parse`]와
//! [`crate::VaultKeys::open_blob`]으로 확인하는 것은 호출한 쪽(앱)입니다.
//!
//! ```text
//! 머리
//!   magic       8바이트          50 56 42 41 43 4b 00 01   ("PVBACK", 0x00, 포맷 1)
//!   created_at  8바이트          u64be, 내보낸 시각(유닉스 초, 0 ~ 2^53 − 1). 표시용
//! 항목 (1개 이상: vault.passvault, 그 뒤 블롭을 ID 오름차순)
//!   name_len    2바이트          u16be, 1 ~ 64
//!   name        name_len바이트   "vault.passvault" 또는 "blobs/<소문자 hex 32>.enc"
//!   data_len    8바이트          u64be, 항목별 상한 이하
//!   data        data_len바이트   볼트 폴더의 파일 바이트 그대로
//! 끝
//!   end         2바이트          00 00 (name_len 0)
//!   count       4바이트          u32be, 항목 수(볼트 파일 포함)
//! ```
//!
//! # 오류
//!
//! 틀의 오류는 모두 **묶음 전체 거부**입니다.
//!
//! | 오류 | 뜻 |
//! |---|---|
//! | `TooLarge { limit: MAX_BACKUP_FILE }` | 묶음 크기(`fstat`)가 16GiB를 넘음. 내용을 읽기 전 |
//! | `Malformed("backup.magic")` | 8바이트보다 짧거나 magic 앞 7바이트가 다름 |
//! | `UnsupportedFormat { found }` | magic 앞 7바이트는 같고 버전 바이트가 1이 아님 |
//! | `Malformed("backup.header")` | 16바이트보다 짧거나 `created_at`이 `2^53 − 1`을 넘음 |
//! | `Malformed("backup.name")` | `name_len`이 64를 넘음(이름을 읽기 전) 또는 이름이 두 형식 밖 |
//! | `Malformed("backup.order")` | 첫 항목이 볼트 파일이 아님(끝 표시 포함), 볼트 파일이 둘, 블롭 ID가 엄격히 오르지 않음 |
//! | `TooLarge { limit }` | 볼트 항목 64MiB, 블롭 항목 20MiB + 72를 넘음(데이터를 읽기 전) |
//! | `LimitExceeded(BackupBlobs)` | 블롭 항목이 40,000개를 넘음 |
//! | `Malformed("backup.length")` | 이름, `data_len`, 데이터 중간에서 파일이 끝남. 데이터 길이가 남은 크기보다 크면 읽기 전 |
//! | `Malformed("backup.end")` | 항목 경계에서 끝 표시 없이 끝남, 끝 표시나 항목 수 중간에서 끝남 |
//! | `Malformed("backup.count")` | 항목 수가 읽은 항목 수와 다름 |
//! | `Malformed("backup.trailing")` | 항목 수 뒤에 바이트가 있음 |
//! | `Io(kind)` | 스트림 읽기·쓰기 오류(종류만) |
//!
//! # Security
//!
//! - 이름을 경로로 쓰지 않습니다. 받은 바이트를 그대로 두 형식과 비교하고(정규화, 대소문자 접기, 구분자 바꾸기
//!   없음) [`BackupEntry::Vault`]나 [`BackupEntry::Blob`]으로만 바꿉니다. 그래서 `..`, 절대 경로, `\`,
//!   드라이브 문자, `:`, 제어 문자, ASCII 밖 글자, 대문자, 끝의 점·공백은 모두 형식 밖입니다.
//! - 묶음 전체를 메모리에 두지 않습니다. 항목 데이터는 하나씩 읽고, 데이터를 담을 버퍼는 이름·순서·항목 상한·
//!   남은 크기를 모두 본 뒤에 잡습니다(볼트 64MiB, 블롭 20MiB + 72가 한 번에 하나).
//! - 머리와 틀은 인증하지 않습니다. `created_at`은 표시용이고, 끝 표시와 항목 수는 잘린 묶음을 알리는 장치입니다.
//!   무결성은 볼트 파일 인증과 블롭 AEAD가 맡습니다.
//! - 오류에는 위치 이름과 상한만 담고 이름·데이터 일부를 담지 않습니다.

use std::io::{self, Read, Seek, SeekFrom, Write};

use passvault_types::BlobId;
use passvault_types::limits::MAX_SAFE_INTEGER;

use crate::CoreError;
use crate::limits::{
    Limit, MAX_BACKUP_BLOBS, MAX_BACKUP_FILE, MAX_BACKUP_NAME, MAX_BLOB_FILE, MAX_VAULT_FILE,
};

/// 묶음 머리의 magic 앞 7바이트(`"PVBACK"`, `0x00`).
const MAGIC_PREFIX: [u8; 7] = *b"PVBACK\x00";
/// 이 앱이 읽고 쓰는 묶음 포맷 버전(magic 마지막 바이트).
const FORMAT: u8 = 1;
/// 머리 길이: magic 8 + `created_at` 8.
const HEADER_LEN: u64 = 16;
/// 끝 길이: 끝 표시 2 + 항목 수 4.
const END_LEN: u64 = 6;
/// 볼트 항목 이름.
const VAULT_NAME: &[u8] = b"vault.passvault";
/// 블롭 항목 이름의 앞부분.
const BLOB_PREFIX: &[u8] = b"blobs/";
/// 블롭 항목 이름의 끝부분.
const BLOB_SUFFIX: &[u8] = b".enc";
/// 블롭 항목 이름 길이: `blobs/` 6 + hex 32 + `.enc` 4.
const BLOB_NAME_LEN: usize = 42;

/// 묶음 항목의 종류. 이름은 이 둘로만 바뀌고 경로로 쓰이지 않습니다.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackupEntry {
    /// `vault.passvault`. 묶음의 첫 항목이고 하나뿐입니다.
    Vault,
    /// `blobs/<id>.enc`. 볼트 항목 뒤에 ID 오름차순으로 옵니다.
    Blob(BlobId),
}

impl BackupEntry {
    /// 항목 이름 바이트를 해석합니다. 두 형식 밖이면 `Malformed("backup.name")`입니다.
    fn parse(name: &[u8]) -> Result<Self, CoreError> {
        if name == VAULT_NAME {
            return Ok(Self::Vault);
        }
        if name.len() == BLOB_NAME_LEN
            && let Some(rest) = name.strip_prefix(BLOB_PREFIX)
            && let Some(hex) = rest.strip_suffix(BLOB_SUFFIX)
            && let Ok(hex) = std::str::from_utf8(hex)
            && let Ok(id) = BlobId::from_hex(hex)
        {
            return Ok(Self::Blob(id));
        }
        Err(CoreError::Malformed("backup.name"))
    }

    /// 이 항목 데이터의 상한(바이트).
    fn data_limit(self) -> u64 {
        match self {
            Self::Vault => MAX_VAULT_FILE as u64,
            Self::Blob(_) => MAX_BLOB_FILE as u64,
        }
    }
}

/// 항목 하나의 틀 길이: `name_len` 2 + 이름 + `data_len` 8 + 데이터.
fn entry_len(name_len: usize, data_len: u64) -> u64 {
    2 + name_len as u64 + 8 + data_len
}

/// 스트림 오류를 종류만 남긴 `CoreError`로 바꿉니다.
fn io_error(error: io::Error) -> CoreError {
    CoreError::Io(error.kind())
}

/// 묶음을 스트림에 씁니다. 순서는 [`BackupWriter::new`](머리와 볼트 항목) →
/// [`BackupWriter::blob`](ID 오름차순으로 여러 번) → [`BackupWriter::finish`](끝 표시와 항목 수)입니다.
///
/// 순서·상한을 어기는 호출은 쓰기 전에 거부합니다. 오류가 나면 그때까지 쓴 바이트는 완성된 묶음이 아니므로
/// 호출한 쪽은 임시 파일을 지웁니다(대상 파일을 쓰지 않음).
///
/// # Security
///
/// 받은 바이트를 그대로 씁니다. 볼트 파일과 블롭이 이미 봉인된 바이트이므로 키도 평문도 다루지 않습니다.
pub struct BackupWriter<W: Write> {
    out: W,
    /// 지금까지 쓴 바이트 수(끝 6바이트를 더하면 묶음 크기).
    written: u64,
    /// 쓴 블롭 항목 수.
    blobs: usize,
    /// 마지막으로 쓴 블롭 ID. 다음 ID는 이것보다 커야 합니다.
    last: Option<BlobId>,
}

impl<W: Write> BackupWriter<W> {
    /// 머리(`magic`, `created_at`)와 볼트 항목을 씁니다.
    ///
    /// # Errors
    ///
    /// `created_at`이 `2^53 − 1`을 넘으면 `Malformed("backup.header")`, 볼트 파일이 비었거나 64MiB를 넘으면
    /// `LimitExceeded(VaultFile)`, 스트림 오류는 `Io`입니다. 모두 쓰기 전에 봅니다(스트림 오류 제외).
    pub fn new(out: W, created_at: u64, vault: &[u8]) -> Result<Self, CoreError> {
        if created_at > MAX_SAFE_INTEGER {
            return Err(CoreError::Malformed("backup.header"));
        }
        if vault.is_empty() || vault.len() > MAX_VAULT_FILE {
            return Err(CoreError::LimitExceeded(Limit::VaultFile));
        }
        let mut writer = Self {
            out,
            written: 0,
            blobs: 0,
            last: None,
        };
        let mut head = [0u8; HEADER_LEN as usize];
        head[..7].copy_from_slice(&MAGIC_PREFIX);
        head[7] = FORMAT;
        head[8..].copy_from_slice(&created_at.to_be_bytes());
        writer.put(&head)?;
        writer.entry(VAULT_NAME, vault)?;
        Ok(writer)
    }

    /// 블롭 항목 하나를 씁니다. ID는 앞의 블롭보다 커야 합니다.
    ///
    /// # Errors
    ///
    /// ID가 오르지 않으면 `Malformed("backup.order")`, 블롭 항목이 40,000개를 넘으면
    /// `LimitExceeded(BackupBlobs)`, 블롭 파일 상한(20MiB + 72)을 넘으면 `LimitExceeded(BlobPlaintext)`, 끝까지 쓴
    /// 묶음이 16GiB를 넘게 되면 `LimitExceeded(BackupFile)`, 스트림 오류는 `Io`입니다. 스트림 오류 밖은 쓰기 전에
    /// 봅니다.
    ///
    /// `data`는 볼트 폴더의 블롭 파일 바이트입니다. 내보내기는 [`crate::BlobFile::parse`]와
    /// [`crate::VaultKeys::open_blob`]으로 열리는 것을 확인한 블롭만 넘깁니다.
    pub fn blob(&mut self, id: &BlobId, data: &[u8]) -> Result<(), CoreError> {
        if self.last.is_some_and(|last| *id <= last) {
            return Err(CoreError::Malformed("backup.order"));
        }
        if self.blobs >= MAX_BACKUP_BLOBS {
            return Err(CoreError::LimitExceeded(Limit::BackupBlobs));
        }
        if data.len() > MAX_BLOB_FILE {
            return Err(CoreError::LimitExceeded(Limit::BlobPlaintext));
        }
        if self.written + entry_len(BLOB_NAME_LEN, data.len() as u64) + END_LEN > MAX_BACKUP_FILE {
            return Err(CoreError::LimitExceeded(Limit::BackupFile));
        }
        let mut name = Vec::with_capacity(BLOB_NAME_LEN);
        name.extend_from_slice(BLOB_PREFIX);
        name.extend_from_slice(id.to_hex().as_bytes());
        name.extend_from_slice(BLOB_SUFFIX);
        self.entry(&name, data)?;
        self.blobs += 1;
        self.last = Some(*id);
        Ok(())
    }

    /// 끝 표시와 항목 수를 쓰고 스트림을 비운 뒤(`flush`) 스트림과 묶음 크기(바이트)를 돌려줍니다. 파일 동기화
    /// (`sync_all`)는 호출한 쪽이 합니다.
    ///
    /// # Errors
    ///
    /// 스트림 오류는 `Io`입니다.
    pub fn finish(mut self) -> Result<(W, u64), CoreError> {
        // 블롭 수는 40,000 이하이므로 u32에 들어갑니다.
        let count = u32::try_from(self.blobs + 1)
            .map_err(|_| CoreError::LimitExceeded(Limit::BackupBlobs))?;
        let mut end = [0u8; END_LEN as usize];
        end[2..].copy_from_slice(&count.to_be_bytes());
        self.put(&end)?;
        self.out.flush().map_err(io_error)?;
        Ok((self.out, self.written))
    }

    fn entry(&mut self, name: &[u8], data: &[u8]) -> Result<(), CoreError> {
        // 이름은 두 형식 중 하나라 64바이트 이하입니다.
        let name_len =
            u16::try_from(name.len()).map_err(|_| CoreError::Malformed("backup.name"))?;
        self.put(&name_len.to_be_bytes())?;
        self.put(name)?;
        self.put(&(data.len() as u64).to_be_bytes())?;
        self.put(data)
    }

    fn put(&mut self, bytes: &[u8]) -> Result<(), CoreError> {
        self.out.write_all(bytes).map_err(io_error)?;
        self.written += bytes.len() as u64;
        Ok(())
    }
}

/// 다음 항목의 머리: 종류와 데이터 길이. 데이터는 [`BackupReader::read_data`]나
/// [`BackupReader::skip_data`]로 받습니다.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackupItem {
    /// 항목 종류.
    pub entry: BackupEntry,
    /// 데이터 길이(바이트). 항목 상한과 남은 크기 안입니다.
    pub len: u64,
}

/// 읽기 차례.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    /// 첫 항목(볼트 파일)을 기다립니다.
    Vault,
    /// 블롭이나 끝 표시를 기다립니다.
    Blobs,
    /// 데이터를 아직 받지 않은 항목이 있습니다. 남은 데이터 길이입니다.
    Data(u64),
    /// 끝까지 읽었습니다.
    Done,
}

/// 묶음을 스트림에서 읽습니다(복원 전 검증의 틀 층).
///
/// [`BackupReader::new`]가 스트림을 처음으로 되감고 머리를 읽습니다. 복원의 두 번째 읽기는
/// [`BackupReader::into_inner`]로 받은 같은 핸들로 다시 `new`를 부릅니다(경로로 다시 열지 않음).
///
/// 항목은 [`BackupReader::next_item`]으로 하나씩 받고, 데이터는 [`BackupReader::read_data`]로 읽거나
/// [`BackupReader::skip_data`]로 건너뜁니다. 끝 표시를 만나면 항목 수와 파일 끝을 확인한 뒤 `None`입니다.
///
/// # Security
///
/// 읽는 범위는 `new`에 넘긴 크기(연 핸들의 `fstat`)로 묶습니다. 그 크기 밖은 끝 뒤 바이트 확인으로만 봅니다.
/// 데이터 버퍼는 이름·순서·상한·남은 크기를 모두 본 뒤에 잡습니다.
pub struct BackupReader<R: Read + Seek> {
    input: R,
    /// 묶음 크기(`fstat`).
    len: u64,
    /// 지금까지 읽은 위치.
    pos: u64,
    created_at: u64,
    stage: Stage,
    /// 읽은 항목 수(볼트 파일 포함).
    count: u32,
    /// 읽은 블롭 항목 수.
    blobs: usize,
    /// 마지막 블롭 ID.
    last: Option<BlobId>,
}

impl<R: Read + Seek> BackupReader<R> {
    /// 스트림을 처음으로 되감고 머리를 읽습니다. `len`은 연 핸들의 크기(`fstat`)입니다.
    ///
    /// # Errors
    ///
    /// `len`이 16GiB를 넘으면 읽기 전에 `TooLarge`, 그 밖은 모듈 문서의 머리 오류입니다.
    pub fn new(mut input: R, len: u64) -> Result<Self, CoreError> {
        if len > MAX_BACKUP_FILE {
            return Err(CoreError::TooLarge {
                limit: MAX_BACKUP_FILE,
            });
        }
        input.seek(SeekFrom::Start(0)).map_err(io_error)?;
        let mut reader = Self {
            input,
            len,
            pos: 0,
            created_at: 0,
            stage: Stage::Vault,
            count: 0,
            blobs: 0,
            last: None,
        };
        let mut magic = [0u8; 8];
        reader.take(&mut magic, "backup.magic")?;
        if magic[..7] != MAGIC_PREFIX {
            return Err(CoreError::Malformed("backup.magic"));
        }
        if magic[7] != FORMAT {
            return Err(CoreError::UnsupportedFormat {
                found: u64::from(magic[7]),
            });
        }
        let mut created = [0u8; 8];
        reader.take(&mut created, "backup.header")?;
        let created_at = u64::from_be_bytes(created);
        if created_at > MAX_SAFE_INTEGER {
            return Err(CoreError::Malformed("backup.header"));
        }
        reader.created_at = created_at;
        Ok(reader)
    }

    /// 머리의 `created_at`(유닉스 초). 인증하지 않은 표시용 값입니다.
    pub fn created_at(&self) -> u64 {
        self.created_at
    }

    /// 다음 항목의 머리입니다. 앞 항목의 데이터를 받지 않았으면 건너뜁니다. 끝 표시이면 항목 수와 파일 끝을
    /// 확인하고 `None`입니다(그 뒤에도 `None`).
    ///
    /// # Errors
    ///
    /// 모듈 문서의 항목·끝 오류입니다. 오류 뒤에는 이 읽기를 버립니다.
    pub fn next_item(&mut self) -> Result<Option<BackupItem>, CoreError> {
        if let Stage::Data(_) = self.stage {
            self.skip_data()?;
        }
        if self.stage == Stage::Done {
            return Ok(None);
        }
        let mut name_len = [0u8; 2];
        self.take(&mut name_len, "backup.end")?;
        let name_len = usize::from(u16::from_be_bytes(name_len));
        if name_len == 0 {
            if self.stage == Stage::Vault {
                return Err(CoreError::Malformed("backup.order"));
            }
            self.finish()?;
            return Ok(None);
        }
        if name_len > MAX_BACKUP_NAME {
            return Err(CoreError::Malformed("backup.name"));
        }
        let mut name = [0u8; MAX_BACKUP_NAME];
        self.take(&mut name[..name_len], "backup.length")?;
        let entry = BackupEntry::parse(&name[..name_len])?;
        match (self.stage, entry) {
            (Stage::Vault, BackupEntry::Vault) => {}
            (Stage::Blobs, BackupEntry::Blob(id)) if self.last.is_none_or(|last| id > last) => {
                if self.blobs >= MAX_BACKUP_BLOBS {
                    return Err(CoreError::LimitExceeded(Limit::BackupBlobs));
                }
            }
            _ => return Err(CoreError::Malformed("backup.order")),
        }
        let mut data_len = [0u8; 8];
        self.take(&mut data_len, "backup.length")?;
        let data_len = u64::from_be_bytes(data_len);
        let limit = entry.data_limit();
        if data_len > limit {
            return Err(CoreError::TooLarge { limit });
        }
        if data_len > self.len - self.pos {
            return Err(CoreError::Malformed("backup.length"));
        }
        if let BackupEntry::Blob(id) = entry {
            self.blobs += 1;
            self.last = Some(id);
        }
        self.count += 1;
        self.stage = Stage::Data(data_len);
        Ok(Some(BackupItem {
            entry,
            len: data_len,
        }))
    }

    /// 지금 항목의 데이터를 읽습니다. 받을 데이터가 없으면(`next_item` 전, 이미 받음) `Malformed("backup.order")`
    /// 입니다.
    ///
    /// # Errors
    ///
    /// 데이터 중간에서 파일이 끝나면 `Malformed("backup.length")`, 스트림 오류는 `Io`입니다.
    pub fn read_data(&mut self) -> Result<Vec<u8>, CoreError> {
        let Stage::Data(len) = self.stage else {
            return Err(CoreError::Malformed("backup.order"));
        };
        // next_item이 항목 상한(64MiB) 안이고 남은 크기 안인지 본 길이입니다.
        let len = usize::try_from(len).map_err(|_| CoreError::Malformed("backup.length"))?;
        let mut data = vec![0u8; len];
        self.take(&mut data, "backup.length")?;
        self.stage = Stage::Blobs;
        Ok(data)
    }

    /// 지금 항목의 데이터를 읽지 않고 건너뜁니다(`seek`). 받을 데이터가 없으면 아무것도 하지 않습니다.
    ///
    /// # Errors
    ///
    /// 스트림 오류는 `Io`입니다. 길이는 `next_item`이 남은 크기 안인지 봤습니다.
    pub fn skip_data(&mut self) -> Result<(), CoreError> {
        let Stage::Data(len) = self.stage else {
            return Ok(());
        };
        let to = self.pos + len;
        self.input.seek(SeekFrom::Start(to)).map_err(io_error)?;
        self.pos = to;
        self.stage = Stage::Blobs;
        Ok(())
    }

    /// 스트림을 돌려줍니다. 두 번째 읽기는 이 핸들로 [`BackupReader::new`]를 다시 부릅니다.
    pub fn into_inner(self) -> R {
        self.input
    }

    /// 끝 표시 뒤의 항목 수와 파일 끝을 확인합니다.
    fn finish(&mut self) -> Result<(), CoreError> {
        let mut count = [0u8; 4];
        self.take(&mut count, "backup.end")?;
        if u32::from_be_bytes(count) != self.count {
            return Err(CoreError::Malformed("backup.count"));
        }
        if self.pos != self.len {
            return Err(CoreError::Malformed("backup.trailing"));
        }
        // fstat 뒤에 파일이 길어졌으면 그 바이트도 끝 뒤 바이트입니다.
        let mut more = [0u8; 1];
        loop {
            match self.input.read(&mut more) {
                Ok(0) => break,
                Ok(_) => return Err(CoreError::Malformed("backup.trailing")),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(io_error(e)),
            }
        }
        self.stage = Stage::Done;
        Ok(())
    }

    /// `buf`를 채웁니다. 크기(`len`) 안에서 다 채우지 못하면 `Malformed(short)`입니다.
    fn take(&mut self, buf: &mut [u8], short: &'static str) -> Result<(), CoreError> {
        let want = buf.len() as u64;
        if want > self.len - self.pos {
            return Err(CoreError::Malformed(short));
        }
        match self.input.read_exact(buf) {
            Ok(()) => {
                self.pos += want;
                Ok(())
            }
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Err(CoreError::Malformed(short)),
            Err(e) => Err(io_error(e)),
        }
    }
}

/// 블롭 ID들과 블롭 파일 크기로 만들 묶음의 크기입니다. 내보내기가 쓰기 전에 상한을 볼 때 씁니다.
///
/// # Errors
///
/// 블롭이 40,000개를 넘으면 `LimitExceeded(BackupBlobs)`, 16GiB를 넘으면 `LimitExceeded(BackupFile)`입니다.
pub fn backup_size(vault_len: u64, blob_lens: &[u64]) -> Result<u64, CoreError> {
    if blob_lens.len() > MAX_BACKUP_BLOBS {
        return Err(CoreError::LimitExceeded(Limit::BackupBlobs));
    }
    let size = blob_lens.iter().fold(
        HEADER_LEN + entry_len(VAULT_NAME.len(), vault_len) + END_LEN,
        |size, len| size.saturating_add(entry_len(BLOB_NAME_LEN, *len)),
    );
    if size > MAX_BACKUP_FILE {
        return Err(CoreError::LimitExceeded(Limit::BackupFile));
    }
    Ok(size)
}

#[cfg(test)]
mod tests;
