//! KDF 설정과 비밀번호 KEK.

use argon2::{Algorithm, Argon2, Block, Params, Version};
use passvault_types::canon::Value;
// argon2 안의 Blake2b에 zeroize 기능을 켜려고 의존합니다. 직접 부르지 않습니다.
use blake2 as _;
use zeroize::Zeroizing;

use crate::limits::{
    KDF_ALG, KDF_M_KIB_MAX, KDF_M_KIB_MIN, KDF_P_MAX, KDF_P_MIN, KDF_T_MAX, KDF_T_MIN, KEY_LEN,
    SALT_LEN,
};
use crate::{CoreError, MasterPassword, SecretBytes};

/// Argon2 변형. Argon2id만 씁니다.
pub(crate) const ARGON2_ALGORITHM: Algorithm = Algorithm::Argon2id;
/// Argon2 버전 0x13(RFC 9106). 0x10을 쓰면 V0·V5 벡터가 깨집니다.
pub(crate) const ARGON2_VERSION: Version = Version::V0x13;

/// 호출한 쪽이 고르는 Argon2id 비용. salt는 `core`가 만듭니다.
///
/// 비밀이 아니므로 `Debug`, `Clone`, `Copy`, `Eq`를 구현합니다.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct KdfCost {
    /// 메모리(KiB).
    pub m_kib: u32,
    /// 반복 횟수.
    pub t: u32,
    /// 병렬도.
    pub p: u32,
}

impl KdfCost {
    /// 기본값 256MiB, 3회, 병렬 4.
    pub const DEFAULT: Self = Self {
        m_kib: 262_144,
        t: 3,
        p: 4,
    };

    /// 허용 범위(`m_kib` 65536 ~ 1048576, `t` 1 ~ 10, `p` 1 ~ 8)인지 확인합니다.
    /// 밖이면 `KdfOutOfRange`입니다.
    pub fn validate(&self) -> Result<(), CoreError> {
        let ok = (KDF_M_KIB_MIN..=KDF_M_KIB_MAX).contains(&self.m_kib)
            && (KDF_T_MIN..=KDF_T_MAX).contains(&self.t)
            && (KDF_P_MIN..=KDF_P_MAX).contains(&self.p);
        if ok {
            Ok(())
        } else {
            Err(CoreError::KdfOutOfRange)
        }
    }
}

/// 키 헤더에 기록되는 KDF 설정.
///
/// 만드는 길은 [`KdfParams::from_file_values`](파일 해석), 크레이트 안의 `fresh`(새 salt),
/// `test-params` 기능의 `KdfParams::insecure_for_tests`뿐입니다. 앞의 둘은 언제나 허용 범위를
/// 검사합니다.
///
/// # Security
///
/// salt와 비용은 파일에 평문으로 있는 값이라 비밀이 아닙니다. 새 설정은 언제나 `core`가 새
/// salt로 만들고, 옛 salt를 다시 쓰는 경로가 없습니다.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KdfParams {
    cost: KdfCost,
    salt: [u8; SALT_LEN],
}

impl KdfParams {
    /// `insecure_for_tests`의 비용(`m_kib` 8, `t` 1, `p` 1). `test-params` 기능에서만 있습니다.
    #[cfg(any(test, feature = "test-params"))]
    pub const INSECURE_TEST_COST: KdfCost = KdfCost {
        m_kib: 8,
        t: 1,
        p: 1,
    };

    /// 비용을 검사하고 OS 난수로 새 salt를 만듭니다. 볼트 생성, 비밀번호 변경,
    /// 복구 키로 재설정, 키 교체가 Argon2를 돌리기 전에 부릅니다.
    ///
    /// 허용 범위 밖이면 `KdfOutOfRange`입니다. `test-params` 기능에서는
    /// `KdfParams::INSECURE_TEST_COST`와 정확히 같은 비용도 받습니다([`KdfParams::validate`]와 같은
    /// 규칙). 그 비용은 이 기능에서만 있는 상수라 앱에서는 만들 수 없습니다.
    pub(crate) fn fresh(cost: KdfCost) -> Result<Self, CoreError> {
        Self::new_unchecked(cost, [0; SALT_LEN]).validate()?;
        Ok(Self::new_unchecked(cost, crate::crypto::random_bytes()?))
    }

    /// 파일에서 읽은 `kdf` 값을 검사해 만듭니다.
    ///
    /// `alg`가 `"argon2id"`가 아니거나, 비용이 허용 범위 밖이거나, salt가 정확히 32바이트가 아니면
    /// `KdfOutOfRange`입니다. JSON 정수를 그대로 넘길 수 있게 비용은 `u64`로 받습니다.
    ///
    /// # Security
    ///
    /// 파일 값은 신뢰하지 않는 입력입니다. `test-params` 기능이 켜져 있어도 언제나 허용 범위를
    /// 적용합니다.
    pub fn from_file_values(
        alg: &str,
        m_kib: u64,
        t: u64,
        p: u64,
        salt: &[u8],
    ) -> Result<Self, CoreError> {
        let params = Self::from_file_unchecked(alg, m_kib, t, p, salt)?;
        params.cost.validate()?;
        Ok(params)
    }

    /// `alg`, 정수 폭, salt 길이만 확인합니다(`KdfOutOfRange`). 비용 범위는 호출한 쪽이 봅니다:
    /// 앱 경로는 [`KdfCost::validate`], 테스트 비용을 받는 해석(`VaultFile::parse_stored`의 문서)만
    /// [`KdfParams::validate`].
    pub(crate) fn from_file_unchecked(
        alg: &str,
        m_kib: u64,
        t: u64,
        p: u64,
        salt: &[u8],
    ) -> Result<Self, CoreError> {
        if alg != KDF_ALG {
            return Err(CoreError::KdfOutOfRange);
        }
        let narrow = |v: u64| u32::try_from(v).map_err(|_| CoreError::KdfOutOfRange);
        let cost = KdfCost {
            m_kib: narrow(m_kib)?,
            t: narrow(t)?,
            p: narrow(p)?,
        };
        let salt = <[u8; SALT_LEN]>::try_from(salt).map_err(|_| CoreError::KdfOutOfRange)?;
        Ok(Self::new_unchecked(cost, salt))
    }

    /// 허용 범위인지 다시 확인합니다. `test-params` 기능에서는 `KdfParams::INSECURE_TEST_COST`와
    /// 정확히 같은 비용도 통과합니다.
    pub fn validate(&self) -> Result<(), CoreError> {
        #[cfg(any(test, feature = "test-params"))]
        if self.cost == Self::INSECURE_TEST_COST {
            return Ok(());
        }
        self.cost.validate()
    }

    /// 비용(`m_kib`, `t`, `p`).
    pub fn cost(&self) -> KdfCost {
        self.cost
    }

    /// salt 32바이트.
    pub fn salt(&self) -> &[u8; SALT_LEN] {
        &self.salt
    }

    /// `m_kib`, `t`, `p` 중 하나라도 `other`보다 크면 참입니다.
    pub fn heavier_than(&self, other: &KdfCost) -> bool {
        self.cost.m_kib > other.m_kib || self.cost.t > other.t || self.cost.p > other.p
    }

    /// 헤더 MAC 입력과 `wrap-password` AAD의 `MAP kdf`.
    ///
    /// `MAP{"alg": TEXT "argon2id", "m_kib": UINT, "p": UINT, "salt": BYTES(32), "t": UINT}`.
    pub(crate) fn to_canon(&self) -> Value<'_> {
        Value::Map(vec![
            ("alg", Value::Text(KDF_ALG)),
            ("m_kib", Value::Uint(self.cost.m_kib.into())),
            ("p", Value::Uint(self.cost.p.into())),
            ("salt", Value::Bytes(&self.salt)),
            ("t", Value::Uint(self.cost.t.into())),
        ])
    }

    /// 테스트 전용 낮은 설정(`m_kib` 8, `t` 1, `p` 1). `test-params` 기능에서만 있습니다.
    ///
    /// # Security
    ///
    /// 앱과 다른 크레이트의 일반 의존에서 이 기능을 켜지 않습니다. `scripts/check.sh`가 앱
    /// 빌드에서 꺼져 있는지 확인합니다. 파일에서 읽은 값은 이 설정이 될 수
    /// 없습니다([`KdfParams::from_file_values`]).
    #[cfg(any(test, feature = "test-params"))]
    pub fn insecure_for_tests(salt: [u8; SALT_LEN]) -> Self {
        Self::new_unchecked(Self::INSECURE_TEST_COST, salt)
    }

    /// 테스트 전용: 범위 검사를 건너뛴 설정(password_kek의 재검사를 확인).
    #[cfg(test)]
    pub(crate) fn unchecked_for_tests(cost: KdfCost, salt: [u8; SALT_LEN]) -> Self {
        Self::new_unchecked(cost, salt)
    }

    fn new_unchecked(cost: KdfCost, salt: [u8; SALT_LEN]) -> Self {
        Self { cost, salt }
    }
}

/// 비밀번호 KEK = Argon2id(NFKC 비밀번호, kdf.salt, m, t, p, 0x13, 출력 32바이트).
///
/// KDF 값을 Argon2를 돌리기 전에 허용 범위로 다시 검사합니다(`KdfOutOfRange`). 메모리를 잡지
/// 못하면 `OutOfMemory`입니다.
///
/// # Security
///
/// `argon2`의 `hash_password_into`는 메모리 블록을 지우지 않고 해제하므로 쓰지 않습니다.
/// 이 함수가 블록 버퍼를 `Zeroizing`으로 잡아 `hash_password_into_with_memory`에 넘기고, 끝나면
/// 성공·실패와 관계없이 버퍼 전체를 지웁니다. 블록에서 KEK를 다시 계산할 수 있기 때문입니다.
/// 같은 이유로 초기 해시 H0(64바이트, salt·비용과 함께 있으면 비밀번호 없이 KEK를 다시 계산함)가
/// 남는 Blake2b 체이닝 상태도 지웁니다. `argon2`의 `zeroize` 기능은 이것을 켜지 않으므로 `blake2`에
/// 직접 `zeroize` 기능을 켭니다(`Blake2bVarCore`의 `Drop`이 상태를 지움). `argon2`는 자신이
/// 돌려받은 H0 사본과 블록 해시를 스스로 지웁니다.
///
/// 그래도 Blake2b 마무리 단계의 사본은 남습니다(의존 크레이트 안이라 지울 수 없음).
/// `digest` 0.11.3 `CtOutWrapper::finalize_fixed_core`의 지역
/// `full_res`에 H0 전체가, `blake2` 0.11.0 `finalize_variable_core`의 `pad_with_zeros` 마지막 입력
/// 블록과 `compress`의 메시지 워드 `m`에 마지막 128바이트 입력이 남습니다. H0의 입력은 비밀번호
/// 길이 + 72바이트라 NFKC 비밀번호가 56바이트 이하이면 그 블록에 비밀번호 전체와 salt가 들어
/// 있습니다.
pub(crate) fn password_kek(pw: &MasterPassword, kdf: &KdfParams) -> Result<SecretBytes, CoreError> {
    kdf.validate()?;
    let KdfCost { m_kib, t, p } = kdf.cost;
    let params = Params::new(m_kib, t, p, Some(KEY_LEN)).map_err(|_| CoreError::KdfOutOfRange)?;
    let n = params.block_count();
    let argon2 = Argon2::new(ARGON2_ALGORITHM, ARGON2_VERSION, params);

    // 성공·실패·패닉과 관계없이 Drop에서 블록 전체를 지웁니다.
    let mut blocks = Zeroizing::new(Vec::<Block>::new());
    blocks
        .try_reserve_exact(n)
        .map_err(|_| CoreError::OutOfMemory)?;
    blocks.resize(n, Block::default());

    #[cfg(test)]
    hook::record_argon2_call();
    let mut kek = SecretBytes::zeroed(KEY_LEN);
    let result = pw.expose(|pw| {
        kek.expose_mut(|out| {
            argon2.hash_password_into_with_memory(pw, &kdf.salt, out, &mut blocks[..])
        })
    });
    drop(blocks);
    result.map_err(|_| CoreError::KdfOutOfRange)?;
    Ok(kek)
}

/// 테스트 훅: 이 스레드에서 Argon2를 부른 횟수.
#[cfg(test)]
pub(crate) mod hook {
    use std::cell::Cell;

    thread_local! {
        static ARGON2_CALLS: Cell<u64> = const { Cell::new(0) };
    }

    pub(crate) fn record_argon2_call() {
        ARGON2_CALLS.with(|c| c.set(c.get() + 1));
    }

    /// 이 스레드에서 Argon2를 부른 횟수.
    pub(crate) fn argon2_calls() -> u64 {
        ARGON2_CALLS.with(Cell::get)
    }
}
