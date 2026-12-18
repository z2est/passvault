//! 식별자와 세대.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::TypesError;
use crate::encoding::{deserialize_counter, deserialize_str, hex_decode_exact};
use crate::limits::check_counter;

macro_rules! id_type {
    ($(#[$doc:meta])* $name:ident, $loc:literal) => {
        $(#[$doc])*
        ///
        /// 16바이트이고 JSON에서는 소문자 hex 32자입니다. 비밀이 아니므로
        /// `Debug`, `Display`, `Serialize`가 hex를 그대로 보여 줍니다.
        ///
        /// # Security
        ///
        /// `serde`로 직접 역직렬화할 때 나는 오류의 문구에는 입력 일부(받은 숫자 등)가 들어갈 수
        /// 있습니다. 호출한 쪽은 그 문구를 밖으로 내보내지 말고 고정 위치 이름으로 바꿉니다.
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name([u8; 16]);

        impl $name {
            /// OS 난수(`getrandom`)로 새 ID를 만듭니다.
            pub fn random() -> Result<Self, TypesError> {
                let mut bytes = [0u8; 16];
                getrandom::fill(&mut bytes).map_err(|_| TypesError::Rng)?;
                Ok(Self(bytes))
            }

            /// 바이트에서 만듭니다.
            pub const fn from_bytes(bytes: [u8; 16]) -> Self {
                Self(bytes)
            }

            /// 소문자 hex 32자만 받습니다. 대문자, 접두 `0x`, 길이가 다른 값을 거부합니다.
            pub fn from_hex(s: &str) -> Result<Self, TypesError> {
                hex_decode_exact(s).map(Self).ok_or(TypesError::Malformed($loc))
            }

            /// 소문자 hex 32자로 씁니다.
            pub fn to_hex(&self) -> String {
                hex::encode(self.0)
            }

            /// 바이트를 빌려 줍니다.
            pub const fn as_bytes(&self) -> &[u8; 16] {
                &self.0
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, concat!(stringify!($name), "({})"), self.to_hex())
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.to_hex())
            }
        }

        impl FromStr for $name {
            type Err = TypesError;
            fn from_str(s: &str) -> Result<Self, TypesError> {
                Self::from_hex(s)
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                s.serialize_str(&self.to_hex())
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                deserialize_str(d, $loc, |s| Self::from_hex(s).ok())
            }
        }
    };
}

id_type!(
    /// 볼트 ID. 볼트를 만들 때 무작위로 정합니다.
    VaultId,
    "vault_id"
);
id_type!(
    /// 키 ID. 볼트 키를 만들 때마다(생성, 키 교체) 무작위로 정합니다. 같은 `epoch`의 서로 다른 볼트 키를 가립니다.
    KeyId,
    "key_id"
);
id_type!(
    /// 설치 ID. 앱 설치마다 처음 실행할 때 무작위로 정합니다. 복제될 수 있으므로 도트 해시로 감지합니다.
    InstallId,
    "install_id"
);
id_type!(
    /// 항목 ID. 항목을 만들 때 무작위로 정합니다.
    EntryId,
    "entry_id"
);
id_type!(
    /// 블롭 ID. 첨부를 저장할 때 무작위로 정합니다.
    ///
    /// # Security
    ///
    /// 블롭 파일 이름이 되는 값입니다. [`BlobId::from_hex`]는 `^[0-9a-f]{32}$`만 받으므로
    /// `../` 같은 경로 조각이 들어올 수 없습니다.
    BlobId,
    "blob_id"
);

macro_rules! generation_type {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        ///
        /// 1 ~ `2^53 - 1`만 받습니다.
        ///
        /// # Security
        ///
        /// `serde`로 직접 역직렬화할 때 나는 오류의 문구에는 입력 일부(받은 문자열 등)가 들어갈 수
        /// 있습니다. 호출한 쪽은 그 문구를 밖으로 내보내지 말고 고정 위치 이름으로 바꿉니다.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
        #[serde(transparent)]
        pub struct $name(u64);

        impl $name {
            /// 처음 값 1.
            pub const FIRST: Self = Self(1);

            /// 범위를 확인하고 만듭니다.
            pub fn new(n: u64) -> Result<Self, TypesError> {
                check_counter(n).map(Self)
            }

            /// 값을 돌려줍니다.
            pub const fn get(self) -> u64 {
                self.0
            }

            /// 1 올린 값. `2^53 - 1`을 넘으면 거부합니다.
            pub fn next(self) -> Result<Self, TypesError> {
                Self::new(self.0.saturating_add(1))
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                deserialize_counter(d).map(Self)
            }
        }
    };
}

generation_type!(
    /// 볼트 키 세대 번호. 볼트 키를 교체할 때 올립니다.
    Epoch
);
generation_type!(
    /// 키 헤더 세대 번호. 키 헤더를 다시 쓸 때 올립니다.
    Generation
);

/// 볼트 키 하나를 가리키는 키 세대 `(epoch, key_id)`.
///
/// 두 기기가 동시에 키를 교체하면 같은 `epoch`에 서로 다른 키가 생기므로 언제나 쌍으로 가리킵니다.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KeyRef {
    /// 키 세대 번호.
    pub epoch: Epoch,
    /// 키 ID.
    pub key_id: KeyId,
}
