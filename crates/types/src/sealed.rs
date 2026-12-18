//! 봉인된 바이트와 해시 값.

use std::borrow::Cow;
use std::fmt;

use serde::ser::SerializeStruct;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::TypesError;
use crate::encoding::{
    b64_decode_exact, b64_decode_max, b64_encode, deserialize_str, serialize_b64,
};
use crate::limits::{HASH_LEN, Limit, MAX_SECRET_FIELD_PLAINTEXT, NONCE_LEN, TAG_LEN};

/// 봉인된 비밀 칸 값: XChaCha20-Poly1305의 nonce와 암호문 ‖ 태그.
///
/// JSON에서는 `{ "nonce": base64, "ct": base64 }`입니다.
///
/// # Security
///
/// 봉인된 값은 비밀이 아니므로 `Clone`, `Serialize`, `Eq`를 구현합니다. 여는 메서드가
/// 없습니다. 여는 것은 키를 가진 `core`만 합니다. 이 크레이트는 길이만 확인하며 인증은
/// 열 때 AEAD가 합니다.
///
/// `serde`로 직접 역직렬화할 때 나는 오류의 문구에는 입력 일부(모르는 필드 이름 등)가 들어갈 수
/// 있습니다. 호출한 쪽은 그 문구를 밖으로 내보내지 말고 고정 위치 이름으로 바꿉니다.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Sealed {
    nonce: [u8; NONCE_LEN],
    ct: Box<[u8]>,
}

impl Sealed {
    /// nonce와 암호문으로 만듭니다.
    ///
    /// 암호문은 태그 16바이트 이상, 비밀 칸 평문 상한(1MiB) + 16바이트 이하여야 합니다.
    pub fn from_parts(nonce: [u8; NONCE_LEN], ct: Vec<u8>) -> Result<Self, TypesError> {
        if !(TAG_LEN..=MAX_SECRET_FIELD_PLAINTEXT + TAG_LEN).contains(&ct.len()) {
            return Err(TypesError::LimitExceeded(Limit::SealedCiphertext));
        }
        Ok(Self {
            nonce,
            ct: ct.into_boxed_slice(),
        })
    }

    /// nonce 24바이트.
    pub fn nonce(&self) -> &[u8; NONCE_LEN] {
        &self.nonce
    }

    /// 암호문 ‖ 태그.
    pub fn ciphertext(&self) -> &[u8] {
        &self.ct
    }
}

impl fmt::Debug for Sealed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Sealed(ct_len={})", self.ct.len())
    }
}

impl Serialize for Sealed {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("Sealed", 2)?;
        st.serialize_field("nonce", &b64_encode(&self.nonce))?;
        st.serialize_field("ct", &b64_encode(&self.ct))?;
        st.end()
    }
}

/// 읽을 때의 JSON 모양. 이스케이프가 없으면 base64 문자열을 복사하지 않고 빌립니다.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SealedJson<'a> {
    #[serde(borrow)]
    nonce: Cow<'a, str>,
    #[serde(borrow)]
    ct: Cow<'a, str>,
}

impl<'de> Deserialize<'de> for Sealed {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        use serde::de::Error;
        let json = SealedJson::deserialize(d)?;
        let nonce =
            b64_decode_exact(&json.nonce).ok_or_else(|| D::Error::custom("sealed.nonce"))?;
        let ct = b64_decode_max(&json.ct, MAX_SECRET_FIELD_PLAINTEXT + TAG_LEN)
            .ok_or_else(|| D::Error::custom("sealed.ct"))?;
        Self::from_parts(nonce, ct).map_err(|_| D::Error::custom("sealed.ct"))
    }
}

macro_rules! hash_type {
    ($(#[$doc:meta])* $name:ident, $loc:literal) => {
        $(#[$doc])*
        ///
        /// HMAC-SHA256 출력 32바이트이고 JSON에서는 base64입니다. 비밀이 아니므로 일반 비교로 충분합니다.
        ///
        /// # Security
        ///
        /// `serde`로 직접 역직렬화할 때 나는 오류의 문구에는 입력 일부가 들어갈 수 있습니다.
        /// 호출한 쪽은 그 문구를 밖으로 내보내지 말고 고정 위치 이름으로 바꿉니다.
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name([u8; HASH_LEN]);

        impl $name {
            /// 바이트에서 만듭니다.
            pub const fn from_bytes(bytes: [u8; HASH_LEN]) -> Self {
                Self(bytes)
            }

            /// 바이트를 빌려 줍니다.
            pub const fn as_bytes(&self) -> &[u8; HASH_LEN] {
                &self.0
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, concat!(stringify!($name), "({})"), hex::encode(self.0))
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                serialize_b64(&self.0, s)
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                deserialize_str(d, $loc, |s| b64_decode_exact(s).map(Self))
            }
        }
    };
}

hash_type!(
    /// 도트의 내용 해시.
    ContentHash,
    "content_hash"
);
hash_type!(
    /// 상태 해시.
    StateHash,
    "state_hash"
);
