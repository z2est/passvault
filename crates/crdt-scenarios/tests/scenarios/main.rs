//! core와 crdt를 함께 쓰는 시나리오 테스트.
//!
//! `passvault-core`(dev 의존, `test-params`)의 실제 키로 봉인하고 해시합니다. 그래서 `passvault-crdt`
//! 밖의 테스트 전용 크레이트에 둡니다. `passvault-crdt`의 의존 그래프에는 core가 없습니다.
//! 이 크레이트도 루트 `clippy.toml`(소켓·DNS 조회·외부 프로그램 금지)과 워크스페이스 린트를 받습니다.
//!
//! | 모듈 | 고정하는 것 |
//! |---|---|
//! | [`install_clone`] | 설치 ID 복제: 감지와 거부, 원래 파일 보존, 알려진 한계, 설치 ID 재발급 |
//! | [`old_backup`] | 정리 기준선 이전 사본의 거부와 안내 경로, 정리 뒤 되살아남 없음 |
//! | [`solo_collect`] | 혼자 쓰는 볼트의 정리(`collect_solo`), 정리 전 백업 거부와 `.bak` 병합, 4단계 첫 동기화 |
//! | [`solo_retire`] | 혼자 쓰는 볼트의 옛 키 버리기(`retire_legacy_solo`): `.bak` 병합, 버리기 전 사본 거부, 다섯 번째 교체, 블롭이 남았을 때 `LegacyKeyInUse`, `device.json` |
//! | [`install_record`] | 설치 기록 → 저장 → `device.json` 순서, 중간에 꺼진 경우의 되돌리기 거부와 회복 |
//! | [`rotation_offline`] | 키 교체 중 오프라인 수정(동기화·파일 경로), 동시 키 교체에서 진 기기의 옛 키 |
//! | [`version`] | 최소 앱 버전 불일치: 열기·다시 읽기·저장·병합 |
//! | [`external_change`] | 저장 전 외부 변경 확인과 병합 저장 |
//! | [`env_name`] | 환경변수 이름 규칙이 core와 crdt에서 같은 결과인지 |
//! | [`v15`] | V15 상태 해시를 core 실제 키로 계산한 최종 값(core·crdt·독립 계산) |
//!
//! 비밀값 규칙: 봉인과 열기는 core 비밀 타입(`SecretString`, `FieldValue`)으로 합니다.
//! 비교를 위해서만 연 테스트 값(`test-secret-…`)을 `String`으로 꺼냅니다. 앱 흐름(예: "항목을 골라서
//! 가져오기")은 연 값을 `String`으로 옮기지 않고 `SecretString`·`FieldValue` 그대로 다시 봉인합니다.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "테스트 코드"
)]

mod support;

mod env_name;
mod external_change;
mod install_clone;
mod install_record;
mod old_backup;
mod rotation_offline;
mod solo_collect;
mod solo_retire;
mod v15;
mod version;
