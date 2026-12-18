//! 정규 직렬화.
//!
//! 해시, HMAC, AAD, HKDF `info`의 입력은 모두 이 인코딩으로 만듭니다. 모든 값에 타입
//! 바이트와 길이가 붙으므로 두 값을 이어 붙여도 경계가 모호해지지 않습니다.
//!
//! [`Value`]는 바이트와 문자열을 빌려 씁니다. 인코딩할 때 원래 데이터를 복사해 두지 않고,
//! 디코딩 결과도 입력 버퍼를 가리키므로 호출한 쪽(core)이 비밀 평문을 자기 비밀 타입
//! 안에서만 다룰 수 있습니다.

use std::fmt;

use crate::TypesError;
use crate::limits::{Limit, MAX_CANON_DEPTH};

const TAG_UINT: u8 = 0x01;
const TAG_BYTES: u8 = 0x02;
const TAG_TEXT: u8 = 0x03;
const TAG_LIST: u8 = 0x04;
const TAG_MAP: u8 = 0x05;
const TAG_BOOL: u8 = 0x06;
const TAG_SET: u8 = 0x07;

/// `canon` 값 하나.
///
/// - `Map`은 (키, 값) 목록입니다. 인코딩할 때 키의 UTF-8 바이트 순서로 정렬하고, 같은 키가
///   둘이면 거부합니다. 주어진 순서는 결과에 영향을 주지 않습니다.
/// - `Set`은 원소 목록입니다. 인코딩할 때 각 원소의 인코딩 바이트 순서로 정렬하고, 같은
///   바이트가 둘이면 거부합니다.
/// - `List`는 주어진 순서 그대로입니다.
///
/// # Security
///
/// `Debug`는 구조와 길이만 보여 주고 바이트·문자열 내용을 출력하지 않습니다. 디코딩한
/// 비밀 칸 평문이 로그나 패닉 메시지로 새지 않게 하기 위해서입니다.
#[derive(Clone, PartialEq, Eq)]
pub enum Value<'a> {
    /// 부호 없는 64비트 정수. 더 작은 정수도 이것으로 씁니다.
    Uint(u64),
    /// 바이트열.
    Bytes(&'a [u8]),
    /// UTF-8 문자열. 정규화하지 않고 받은 바이트 그대로 씁니다.
    Text(&'a str),
    /// 순서가 뜻을 가지는 목록.
    List(Vec<Value<'a>>),
    /// TEXT 키 맵.
    Map(Vec<(&'a str, Value<'a>)>),
    /// 참·거짓.
    Bool(bool),
    /// 집합.
    Set(Vec<Value<'a>>),
}

impl fmt::Debug for Value<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Uint(_) => f.write_str("Uint(..)"),
            Self::Bytes(b) => write!(f, "Bytes(len={})", b.len()),
            Self::Text(s) => write!(f, "Text(len={})", s.len()),
            Self::List(items) => f.debug_tuple("List").field(items).finish(),
            Self::Map(entries) => {
                let values: Vec<&Value<'_>> = entries.iter().map(|(_, v)| v).collect();
                f.debug_tuple("Map").field(&values).finish()
            }
            Self::Bool(_) => f.write_str("Bool(..)"),
            Self::Set(items) => f.debug_tuple("Set").field(items).finish(),
        }
    }
}

impl Value<'_> {
    /// 인코딩한 길이를 계산합니다. 길이·개수가 `2^32 - 1`을 넘으면 거부합니다.
    pub fn encoded_len(&self) -> Result<usize, TypesError> {
        match self {
            Self::Uint(_) => Ok(9),
            Self::Bytes(b) => prefixed_len(b.len()),
            Self::Text(s) => prefixed_len(s.len()),
            Self::Bool(_) => Ok(2),
            Self::List(items) | Self::Set(items) => {
                check_u32(items.len())?;
                header_plus(items.iter().map(Value::encoded_len))
            }
            Self::Map(entries) => {
                check_u32(entries.len())?;
                header_plus(entries.iter().map(|(k, v)| {
                    prefixed_len(k.len())?
                        .checked_add(v.encoded_len()?)
                        .ok_or(TypesError::LimitExceeded(Limit::CanonLength))
                }))
            }
        }
    }

    /// 정규 인코딩 바이트를 만듭니다.
    ///
    /// MAP 키나 SET 원소가 중복되면 `Malformed`, 길이가 `2^32 - 1`을 넘으면 `LimitExceeded`입니다.
    ///
    /// # Security
    ///
    /// 결과 버퍼는 [`Value::encoded_len`]만큼 한 번만 할당하므로 재할당으로 남는 옛 버퍼가
    /// 없습니다. 비밀 평문을 인코딩했다면 호출한 쪽이 결과를 곧바로 비밀 타입으로 옮기고
    /// 지웁니다. SET 원소는 정렬하려고 임시 버퍼에 한 번 더 인코딩하고 그 버퍼를 지우지
    /// 않으므로, 비밀 값을 SET에 넣지 않습니다(비밀 칸 평문의 모양에는 SET이 없습니다).
    pub fn encode(&self) -> Result<Vec<u8>, TypesError> {
        let mut out = Vec::with_capacity(self.encoded_len()?);
        self.encode_to(&mut out)?;
        Ok(out)
    }

    fn encode_to(&self, sink: &mut impl Sink) -> Result<(), TypesError> {
        match self {
            Self::Uint(n) => {
                sink.put(&[TAG_UINT])?;
                sink.put(&n.to_be_bytes())
            }
            Self::Bytes(b) => put_prefixed(sink, TAG_BYTES, b),
            Self::Text(s) => put_prefixed(sink, TAG_TEXT, s.as_bytes()),
            Self::Bool(b) => sink.put(&[TAG_BOOL, u8::from(*b)]),
            Self::List(items) => {
                put_prefixed_header(sink, TAG_LIST, items.len())?;
                items.iter().try_for_each(|v| v.encode_to(sink))
            }
            Self::Map(entries) => {
                let mut sorted: Vec<&(&str, Value<'_>)> = entries.iter().collect();
                // str의 순서는 UTF-8 바이트 사전순입니다.
                sorted.sort_unstable_by(|a, b| a.0.cmp(b.0));
                if sorted.windows(2).any(|w| w[0].0 == w[1].0) {
                    return Err(TypesError::Malformed("canon.map_duplicate"));
                }
                put_prefixed_header(sink, TAG_MAP, sorted.len())?;
                sorted.iter().try_for_each(|(k, v)| {
                    put_prefixed(sink, TAG_TEXT, k.as_bytes())?;
                    v.encode_to(sink)
                })
            }
            Self::Set(items) => {
                // 원소를 한 임시 버퍼에 이어 쓰고, 각 원소의 범위를 그 바이트 순서로 정렬합니다.
                let mut scratch = Vec::new();
                let mut spans = Vec::with_capacity(items.len());
                for item in items {
                    let start = scratch.len();
                    item.encode_to(&mut scratch)?;
                    spans.push(start..scratch.len());
                }
                spans.sort_unstable_by(|a, b| scratch[a.clone()].cmp(&scratch[b.clone()]));
                if spans
                    .windows(2)
                    .any(|w| scratch[w[0].clone()] == scratch[w[1].clone()])
                {
                    return Err(TypesError::Malformed("canon.set_duplicate"));
                }
                put_prefixed_header(sink, TAG_SET, spans.len())?;
                spans.into_iter().try_for_each(|r| sink.put(&scratch[r]))
            }
        }
    }
}

/// 엄격 디코더. 비밀 칸 봉인 평문을 해석할 때만 씁니다.
///
/// 모르는 태그, BOOL의 `0x00`·`0x01` 밖 값, 남은 바이트보다 큰 길이·개수, 끝에 남는 바이트,
/// 잘못된 UTF-8, TEXT가 아닌 MAP 키, 정렬되지 않았거나 중복된 MAP 키·SET 원소, 중첩 깊이
/// [`MAX_CANON_DEPTH`] 초과를 거부합니다. 마지막으로 해석한 값을 다시 인코딩한 바이트가
/// 입력과 같은지 확인합니다.
///
/// # Security
///
/// 결과는 `input`을 빌려 가리키며 평문을 복사하지 않습니다. 다시 인코딩 확인도 새 버퍼를
/// 만들지 않고 입력과 바로 비교합니다(SET 원소의 정렬용 임시 버퍼는 예외, [`Value::encode`]).
/// 입력 길이를 넘는 개수로 미리 메모리를 잡지 않습니다.
pub fn decode(input: &[u8]) -> Result<Value<'_>, TypesError> {
    let mut reader = Reader { rest: input };
    let value = reader.value(0)?;
    if !reader.rest.is_empty() {
        return Err(TypesError::Malformed("canon.trailing"));
    }
    let mut expect = Expect { rest: input };
    value.encode_to(&mut expect)?;
    if !expect.rest.is_empty() {
        return Err(TypesError::Malformed("canon.reencode"));
    }
    Ok(value)
}

fn check_u32(n: usize) -> Result<u32, TypesError> {
    u32::try_from(n).map_err(|_| TypesError::LimitExceeded(Limit::CanonLength))
}

/// 머리(태그 1 + 개수 4바이트)와 원소 길이들의 합.
fn header_plus(
    mut lens: impl Iterator<Item = Result<usize, TypesError>>,
) -> Result<usize, TypesError> {
    lens.try_fold(5usize, |acc, n| {
        acc.checked_add(n?)
            .ok_or(TypesError::LimitExceeded(Limit::CanonLength))
    })
}

fn prefixed_len(n: usize) -> Result<usize, TypesError> {
    check_u32(n)?;
    n.checked_add(5)
        .ok_or(TypesError::LimitExceeded(Limit::CanonLength))
}

fn put_prefixed_header(sink: &mut impl Sink, tag: u8, n: usize) -> Result<(), TypesError> {
    sink.put(&[tag])?;
    sink.put(&check_u32(n)?.to_be_bytes())
}

fn put_prefixed(sink: &mut impl Sink, tag: u8, bytes: &[u8]) -> Result<(), TypesError> {
    put_prefixed_header(sink, tag, bytes.len())?;
    sink.put(bytes)
}

/// 인코딩 결과를 받는 곳: 버퍼에 쓰거나(인코딩) 입력과 비교합니다(다시 인코딩 확인).
trait Sink {
    fn put(&mut self, bytes: &[u8]) -> Result<(), TypesError>;
}

impl Sink for Vec<u8> {
    fn put(&mut self, bytes: &[u8]) -> Result<(), TypesError> {
        self.extend_from_slice(bytes);
        Ok(())
    }
}

struct Expect<'i> {
    rest: &'i [u8],
}

impl Sink for Expect<'_> {
    fn put(&mut self, bytes: &[u8]) -> Result<(), TypesError> {
        match self.rest.strip_prefix(bytes) {
            Some(rest) => {
                self.rest = rest;
                Ok(())
            }
            None => Err(TypesError::Malformed("canon.reencode")),
        }
    }
}

struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], TypesError> {
        if n > self.rest.len() {
            return Err(TypesError::Malformed("canon.length"));
        }
        let (head, tail) = self.rest.split_at(n);
        self.rest = tail;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], TypesError> {
        let (head, tail) = self
            .rest
            .split_first_chunk::<N>()
            .ok_or(TypesError::Malformed("canon.length"))?;
        self.rest = tail;
        Ok(*head)
    }

    fn byte(&mut self) -> Result<u8, TypesError> {
        Ok(self.array::<1>()?[0])
    }

    /// 길이·개수를 읽고 남은 바이트보다 크면 거부합니다.
    fn count(&mut self) -> Result<usize, TypesError> {
        let n = u32::from_be_bytes(self.array()?) as usize;
        if n > self.rest.len() {
            return Err(TypesError::Malformed("canon.length"));
        }
        Ok(n)
    }

    fn text(&mut self) -> Result<&'a str, TypesError> {
        let n = self.count()?;
        std::str::from_utf8(self.take(n)?).map_err(|_| TypesError::Malformed("canon.utf8"))
    }

    fn value(&mut self, depth: usize) -> Result<Value<'a>, TypesError> {
        if depth >= MAX_CANON_DEPTH {
            return Err(TypesError::LimitExceeded(Limit::CanonDepth));
        }
        match self.byte()? {
            TAG_UINT => Ok(Value::Uint(u64::from_be_bytes(self.array()?))),
            TAG_BYTES => {
                let n = self.count()?;
                Ok(Value::Bytes(self.take(n)?))
            }
            TAG_TEXT => Ok(Value::Text(self.text()?)),
            TAG_BOOL => match self.byte()? {
                0 => Ok(Value::Bool(false)),
                1 => Ok(Value::Bool(true)),
                _ => Err(TypesError::Malformed("canon.bool")),
            },
            TAG_LIST => {
                let n = self.count()?;
                let mut items = Vec::new();
                for _ in 0..n {
                    items.push(self.value(depth + 1)?);
                }
                Ok(Value::List(items))
            }
            TAG_MAP => {
                let n = self.count()?;
                let mut entries: Vec<(&'a str, Value<'a>)> = Vec::new();
                for _ in 0..n {
                    if self.byte()? != TAG_TEXT {
                        return Err(TypesError::Malformed("canon.map_key"));
                    }
                    let key = self.text()?;
                    if let Some((prev, _)) = entries.last()
                        && *prev >= key
                    {
                        return Err(TypesError::Malformed("canon.map_order"));
                    }
                    let value = self.value(depth + 1)?;
                    entries.push((key, value));
                }
                Ok(Value::Map(entries))
            }
            TAG_SET => {
                let n = self.count()?;
                let mut items = Vec::new();
                let mut prev: Option<&'a [u8]> = None;
                for _ in 0..n {
                    let start = self.rest;
                    items.push(self.value(depth + 1)?);
                    let span = &start[..start.len() - self.rest.len()];
                    if prev.is_some_and(|p| p >= span) {
                        return Err(TypesError::Malformed("canon.set_order"));
                    }
                    prev = Some(span);
                }
                Ok(Value::Set(items))
            }
            _ => Err(TypesError::Malformed("canon.tag")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_hides_contents() {
        let v = Value::List(vec![
            Value::Text("test-secret-0001"),
            Value::Bytes(b"\x01\x02"),
            Value::Map(vec![("key", Value::Uint(7))]),
        ]);
        let shown = format!("{v:?}");
        assert!(!shown.contains("test-secret"));
        assert!(!shown.contains("key"));
        assert!(!shown.contains('7'));
    }

    #[test]
    fn depth_limit() {
        let mut bytes = Vec::new();
        for _ in 0..MAX_CANON_DEPTH {
            bytes.extend_from_slice(&[TAG_LIST, 0, 0, 0, 1]);
        }
        bytes.extend_from_slice(&[TAG_BOOL, 1]);
        assert_eq!(
            decode(&bytes),
            Err(TypesError::LimitExceeded(Limit::CanonDepth))
        );
        assert!(decode(&bytes[5..]).is_ok());
    }
}
