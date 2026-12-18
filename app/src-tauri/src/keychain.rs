//! 무거운 KDF 확인의 기준값 `last_kdf`를 OS 보호 저장소에 둡니다.
//!
//! 이 기기가 이 볼트에서 마지막으로 검증에 성공한 KDF 비용입니다. 잠금 해제 전에 읽어
//! `KdfGate::Baseline`으로 넘기고, 성공하면 검증된 헤더의 비용으로 바꿉니다. 비밀이 아니지만 볼트 폴더와
//! 다른 곳에 두어야 같은 폴더를 바꿀 수 있는 쪽이 볼트의 KDF와 기준값을 함께 올리지 못합니다.
//!
//! - **macOS**: 데이터 보호 키체인(`kSecUseDataProtectionKeychain`)의 일반 암호 항목입니다. 접근 등급은
//!   `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`(이 기기에서만, 백업으로 다른 기기에 가지 않음),
//!   `kSecAttrSynchronizable`은 거짓(iCloud 키체인에 올리지 않음)입니다. 데이터 보호 키체인의 항목은 앱
//!   서명의 키체인 접근 그룹(팀 ID)으로만 열리므로 앱 서명에 묶입니다. 서명하지 않은 개발 빌드와 테스트는
//!   권한(`errSecMissingEntitlement`)이 없어 읽고 쓰지 못하고, 그때는 기준값이 없는 것으로 다룹니다.
//! - **그 밖**: 아직 저장소가 없습니다. 읽으면 `None`, 쓰면 아무 일도 하지 않습니다. Windows DPAPI는 나중에
//!   만듭니다.
//!
//! 항목 이름(`service`)은 [`LAST_KDF_SERVICE`], 계정(`account`)은 볼트 ID(16진 32자)입니다. 값은
//! `"<m_kib> <t> <p>"` ASCII입니다. 읽은 값은 신뢰하지 않는 입력으로 보고 형식과 범위를 확인합니다.
//!
//! # Security
//!
//! 저장소 오류는 잠금 해제를 막지 않습니다. 호출한 쪽은 오류를 `None`(기본값과 비교)으로 다룹니다. 키체인에는
//! `last_kdf`만 두고 비밀번호, 복구 키, 키를 두지 않습니다.

use passvault_core::{KdfCost, VaultId};

/// 앱의 `last_kdf` 항목 이름입니다. 번들 식별자(`tauri.conf.json`의 `identifier`) 뒤에 용도를 붙였습니다.
pub(crate) const LAST_KDF_SERVICE: &str = "com.passvault.passvault.last-kdf";

/// 키체인 값의 최대 길이입니다. `"1048576 10 8"`(12바이트)보다 길면 거부합니다.
const MAX_VALUE_LEN: usize = 32;

/// 키체인 연산이 실패했습니다. OS 상태 코드만 담습니다.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(crate) enum KeychainError {
    /// OS가 돌려준 상태 코드(macOS `OSStatus`).
    #[cfg_attr(
        all(not(target_os = "macos"), not(test)),
        expect(dead_code, reason = "저장소가 없는 플랫폼은 오류를 내지 않습니다")
    )]
    #[error("keychain status {0}")]
    Status(i32),
    /// 항목은 있지만 값이 이 앱의 형식이 아닙니다.
    #[error("keychain value malformed")]
    Malformed,
}

/// `last_kdf` 저장소 하나. 서비스 이름만 다르게 두어 테스트가 앱의 실제 항목을 건드리지 않습니다.
#[derive(Debug, Clone, Copy)]
pub(crate) struct KdfStore {
    service: &'static str,
    /// 데이터 보호 키체인을 씁니다. 거짓은 테스트에서만 씁니다(`file_keychain_for_tests`).
    protected: bool,
}

impl KdfStore {
    /// 앱이 쓰는 저장소입니다.
    pub(crate) const APP: Self = Self {
        service: LAST_KDF_SERVICE,
        protected: true,
    };

    /// `service` 이름으로 저장소를 엽니다. 테스트는 테스트 전용 이름을 씁니다.
    #[cfg(test)]
    pub(crate) const fn with_service(service: &'static str) -> Self {
        Self {
            service,
            protected: true,
        }
    }

    /// 테스트 전용: 데이터 보호 키체인 대신 로그인(파일) 키체인을 씁니다. 서명하지 않은 테스트 바이너리는 데이터
    /// 보호 키체인 권한이 없어(`errSecMissingEntitlement`) 왕복을 볼 수 없으므로, 같은 `SecItem` 코드를 이
    /// 키체인으로 돌려 봅니다. 앱은 쓰지 않습니다.
    #[cfg(all(test, target_os = "macos"))]
    pub(crate) const fn file_keychain_for_tests(service: &'static str) -> Self {
        Self {
            service,
            protected: false,
        }
    }

    /// 볼트 `vault`의 기준값을 읽습니다. 항목이 없으면 `Ok(None)`입니다.
    ///
    /// # Errors
    ///
    /// 키체인을 읽지 못하면(권한 없음, 키체인 잠김) `Status`, 값의 형식이나 범위가 맞지 않으면 `Malformed`입니다.
    pub(crate) fn load(&self, vault: &VaultId) -> Result<Option<KdfCost>, KeychainError> {
        match platform::read(self.target(vault))? {
            Some(bytes) => decode(&bytes).map(Some),
            None => Ok(None),
        }
    }

    /// 볼트 `vault`의 기준값을 `cost`로 둡니다. 있으면 바꿉니다.
    ///
    /// # Errors
    ///
    /// 키체인에 쓰지 못하면 `Status`입니다.
    pub(crate) fn save(&self, vault: &VaultId, cost: KdfCost) -> Result<(), KeychainError> {
        platform::write(self.target(vault), encode(cost).as_bytes())
    }

    /// 볼트 `vault`의 항목을 지웁니다. 없어도 성공입니다. 테스트가 만든 항목을 지울 때 씁니다.
    #[cfg(test)]
    pub(crate) fn remove(&self, vault: &VaultId) -> Result<(), KeychainError> {
        platform::remove(self.target(vault))
    }
}

/// 키체인 항목 하나의 자리입니다.
#[cfg_attr(
    not(target_os = "macos"),
    expect(dead_code, reason = "저장소가 없는 플랫폼은 자리를 쓰지 않습니다")
)]
struct Target {
    service: &'static str,
    account: String,
    protected: bool,
}

impl KdfStore {
    fn target(&self, vault: &VaultId) -> Target {
        Target {
            service: self.service,
            account: vault.to_hex(),
            protected: self.protected,
        }
    }
}

fn encode(cost: KdfCost) -> String {
    format!("{} {} {}", cost.m_kib, cost.t, cost.p)
}

/// `"<m_kib> <t> <p>"`(10진수, 앞자리 0 없음, 공백 하나)를 읽고 범위를 확인합니다.
fn decode(bytes: &[u8]) -> Result<KdfCost, KeychainError> {
    if bytes.len() > MAX_VALUE_LEN {
        return Err(KeychainError::Malformed);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| KeychainError::Malformed)?;
    let mut parts = text.split(' ').map(number);
    let (Some(Ok(m_kib)), Some(Ok(t)), Some(Ok(p)), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(KeychainError::Malformed);
    };
    let cost = KdfCost { m_kib, t, p };
    cost.validate().map_err(|_| KeychainError::Malformed)?;
    Ok(cost)
}

fn number(part: &str) -> Result<u32, KeychainError> {
    let canonical = !part.is_empty()
        && part.bytes().all(|b| b.is_ascii_digit())
        && (part == "0" || !part.starts_with('0'));
    if !canonical {
        return Err(KeychainError::Malformed);
    }
    part.parse().map_err(|_| KeychainError::Malformed)
}

#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
mod platform {
    //! macOS 데이터 보호 키체인의 일반 암호 항목(`SecItem*`). OS 호출 모듈이라 `unsafe`를 둡니다.

    use std::ptr::{self, NonNull};

    use objc2_core_foundation::{CFBoolean, CFData, CFDictionary, CFRetained, CFString, CFType};
    #[cfg(test)]
    use objc2_security::SecItemDelete;
    use objc2_security::{
        SecItemAdd, SecItemCopyMatching, SecItemUpdate, errSecItemNotFound, errSecSuccess,
        kSecAttrAccessible, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, kSecAttrAccount,
        kSecAttrService, kSecAttrSynchronizable, kSecClass, kSecClassGenericPassword,
        kSecMatchLimit, kSecMatchLimitOne, kSecReturnData, kSecUseDataProtectionKeychain,
        kSecValueData,
    };

    use super::{KeychainError, MAX_VALUE_LEN, Target};

    type Pair<'a> = (&'a CFString, &'a CFType);

    fn check(status: i32) -> Result<(), KeychainError> {
        if status == errSecSuccess {
            Ok(())
        } else {
            Err(KeychainError::Status(status))
        }
    }

    /// 항목 하나를 가리키는 질의에 `extra`를 더한 사전입니다. 데이터 보호 키체인의 동기화하지 않는 항목만 봅니다.
    fn query(target: &Target, extra: &[Pair<'_>]) -> CFRetained<CFDictionary<CFString, CFType>> {
        let service = CFString::from_str(target.service);
        let account = CFString::from_str(&target.account);
        let protected: &CFType = CFBoolean::new(target.protected);
        let no: &CFType = CFBoolean::new(false);
        // SAFETY: Security 프레임워크가 내보내는 상수 CFString입니다. 링크된 프레임워크가 프로세스가 끝날
        // 때까지 살려 두므로 'static 참조로 읽어도 됩니다.
        let base: [Pair<'_>; 5] = unsafe {
            [
                (kSecClass, kSecClassGenericPassword.as_ref()),
                (kSecAttrService, service.as_ref()),
                (kSecAttrAccount, account.as_ref()),
                (kSecUseDataProtectionKeychain, protected),
                (kSecAttrSynchronizable, no),
            ]
        };
        let (keys, values): (Vec<&CFString>, Vec<&CFType>) =
            base.iter().chain(extra).copied().unzip();
        CFDictionary::from_slices(&keys, &values)
    }

    pub(super) fn read(target: Target) -> Result<Option<Vec<u8>>, KeychainError> {
        let yes: &CFType = CFBoolean::new(true);
        // SAFETY: 위 query와 같은 Security 프레임워크 상수입니다.
        let extra: [Pair<'_>; 2] = unsafe {
            [
                (kSecReturnData, yes),
                (kSecMatchLimit, kSecMatchLimitOne.as_ref()),
            ]
        };
        let query = query(&target, &extra);
        let mut out: *const CFType = ptr::null();
        // SAFETY: query는 살아 있는 CFDictionary이고 out은 결과를 받을 지역 포인터입니다. 성공하면
        // SecItemCopyMatching이 +1 참조를 out에 넣습니다(Copy 규칙).
        let status = unsafe { SecItemCopyMatching(query.as_ref(), &raw mut out) };
        if status == errSecItemNotFound {
            return Ok(None);
        }
        check(status)?;
        let Some(out) = NonNull::new(out.cast_mut()) else {
            return Err(KeychainError::Malformed);
        };
        // SAFETY: 위 호출이 넘긴 +1 참조를 한 번만 넘겨받습니다. CFRetained가 버릴 때 놓습니다.
        let value = unsafe { CFRetained::from_raw(out) };
        let data = value
            .downcast::<CFData>()
            .map_err(|_| KeychainError::Malformed)?;
        if data.len() > MAX_VALUE_LEN {
            return Err(KeychainError::Malformed);
        }
        Ok(Some(data.to_vec()))
    }

    pub(super) fn write(target: Target, value: &[u8]) -> Result<(), KeychainError> {
        let data = CFData::from_bytes(value);
        // SAFETY: 위 query와 같은 Security 프레임워크 상수입니다.
        let fields: [Pair<'_>; 2] = unsafe {
            [
                (kSecValueData, data.as_ref()),
                (
                    kSecAttrAccessible,
                    kSecAttrAccessibleWhenUnlockedThisDeviceOnly.as_ref(),
                ),
            ]
        };
        let (keys, values): (Vec<&CFString>, Vec<&CFType>) = fields.iter().copied().unzip();
        let changes = CFDictionary::from_slices(&keys, &values);
        let existing = query(&target, &[]);
        // SAFETY: 두 사전 모두 살아 있는 CFDictionary입니다.
        let status = unsafe { SecItemUpdate(existing.as_ref(), changes.as_ref()) };
        if status != errSecItemNotFound {
            return check(status);
        }
        let attributes = query(&target, &fields);
        // SAFETY: attributes는 살아 있는 CFDictionary이고 결과를 받지 않습니다(null).
        check(unsafe { SecItemAdd(attributes.as_ref(), ptr::null_mut()) })
    }

    #[cfg(test)]
    pub(super) fn remove(target: Target) -> Result<(), KeychainError> {
        let query = query(&target, &[]);
        // SAFETY: query는 살아 있는 CFDictionary입니다.
        let status = unsafe { SecItemDelete(query.as_ref()) };
        if status == errSecItemNotFound {
            Ok(())
        } else {
            check(status)
        }
    }
}

#[cfg(not(target_os = "macos"))]
mod platform {
    //! 아직 OS 보호 저장소가 없는 플랫폼입니다(Windows DPAPI는 아직 만들지 않음). 기준값이 없는 것으로 다룹니다.

    use super::{KeychainError, Target};

    #[expect(clippy::unnecessary_wraps, reason = "macOS 구현과 모양을 맞춥니다")]
    pub(super) fn read(_target: Target) -> Result<Option<Vec<u8>>, KeychainError> {
        Ok(None)
    }

    #[expect(clippy::unnecessary_wraps, reason = "macOS 구현과 모양을 맞춥니다")]
    pub(super) fn write(_target: Target, _value: &[u8]) -> Result<(), KeychainError> {
        Ok(())
    }

    #[cfg(test)]
    #[expect(clippy::unnecessary_wraps, reason = "macOS 구현과 모양을 맞춥니다")]
    pub(super) fn remove(_target: Target) -> Result<(), KeychainError> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn value_round_trip_and_rejects_bad_text() {
        let cost = KdfCost::DEFAULT;
        assert_eq!(decode(encode(cost).as_bytes()), Ok(cost));
        let max = KdfCost {
            m_kib: 1_048_576,
            t: 10,
            p: 8,
        };
        assert_eq!(decode(encode(max).as_bytes()), Ok(max));
        for bad in [
            "",
            "262144 3",
            "262144 3 4 1",
            "262144  3 4",
            " 262144 3 4",
            "0262144 3 4",
            "+262144 3 4",
            "262144 3 x",
            "262144 3 4\n",
            // 범위 밖
            "8 1 1",
            "262144 11 4",
            "262144 3 9",
            "99999999999 3 4",
        ] {
            assert_eq!(
                decode(bad.as_bytes()),
                Err(KeychainError::Malformed),
                "{bad:?}"
            );
        }
        assert_eq!(
            decode(&[b'1'; MAX_VALUE_LEN + 1]),
            Err(KeychainError::Malformed)
        );
    }

    /// 저장·읽기·바꾸기·지우기를 한 저장소에서 돌립니다.
    fn round_trip(store: KdfStore) -> Result<(), KeychainError> {
        let vault = VaultId::random().unwrap();
        let cost = KdfCost {
            m_kib: 524_288,
            t: 4,
            p: 4,
        };
        assert_eq!(store.load(&vault), Ok(None));
        store.save(&vault, cost)?;
        let result = (|| {
            assert_eq!(store.load(&vault), Ok(Some(cost)));
            // 있으면 바꿉니다.
            store.save(&vault, KdfCost::DEFAULT)?;
            assert_eq!(store.load(&vault), Ok(Some(KdfCost::DEFAULT)));
            Ok(())
        })();
        // 테스트가 만든 항목은 지웁니다.
        store.remove(&vault)?;
        assert_eq!(store.load(&vault), Ok(None));
        // 없는 항목을 지워도 성공입니다.
        store.remove(&vault)?;
        result
    }

    /// 앱과 같은 데이터 보호 키체인을 테스트 전용 서비스 이름으로 씁니다.
    /// 서명하지 않은 테스트 바이너리는 권한이 없어 쓰기가 `errSecMissingEntitlement`(-34018)이고 읽기는 항목
    /// 없음입니다. 앱은 이 오류를 기준값 없음으로 다룹니다. 서명한 빌드에서는 왕복합니다.
    #[test]
    fn data_protection_keychain_round_trip_or_missing_entitlement() {
        let store = KdfStore::with_service("com.passvault.passvault.test.last-kdf");
        if let Err(error) = round_trip(store) {
            assert_eq!(
                error,
                KeychainError::Status(-34018),
                "서명하지 않은 바이너리의 예상 오류"
            );
        }
    }

    /// 같은 `SecItem` 코드를 로그인(파일) 키체인으로 돌려 저장·읽기·바꾸기·지우기를 확인합니다. 테스트 전용 서비스
    /// 이름이고 만든 항목을 지웁니다.
    #[cfg(target_os = "macos")]
    #[test]
    fn file_keychain_round_trip_with_test_service() {
        let store = KdfStore::file_keychain_for_tests("com.passvault.passvault.test.last-kdf-file");
        round_trip(store).unwrap();
    }
}
