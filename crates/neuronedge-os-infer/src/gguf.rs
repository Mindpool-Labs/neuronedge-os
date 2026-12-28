//! Little-endian GGUF index. All tensor ranges are absolute after parsing.
use crate::InferError::{self, *};
use alloc::{collections::BTreeMap, string::String, vec::Vec};
use core::ops::Range;
type Result<T> = core::result::Result<T, InferError>;
/// Combined decoded value storage and string payload limit.
pub const MAX_METADATA_BYTES: usize = 32 << 20;
/// Limit on tensors.
pub const MAX_TENSORS: usize = 4096;
/// Limit on kv pairs.
pub const MAX_KV_PAIRS: usize = 4096;
/// Limit on string len.
pub const MAX_STRING_LEN: usize = 1 << 20;
/// Limit on array len.
pub const MAX_ARRAY_LEN: usize = 1_000_000;
/// Limit on dims.
pub const MAX_DIMS: usize = 4;
/// Limit on nesting depth.
pub const MAX_NESTING_DEPTH: usize = 4;
/// GGUF metadata, preserving scalar widths.
#[derive(Debug, Clone)]
pub enum Value {
    /// U8 metadata.
    U8(u8),
    /// I8 metadata.
    I8(i8),
    /// U16 metadata.
    U16(u16),
    /// I16 metadata.
    I16(i16),
    /// U32 metadata.
    U32(u32),
    /// I32 metadata.
    I32(i32),
    /// F32 metadata.
    F32(f32),
    /// Bool metadata.
    Bool(bool),
    /// String metadata.
    String(String),
    /// Array metadata.
    Array(Vec<Value>),
    /// U64 metadata.
    U64(u64),
    /// I64 metadata.
    I64(i64),
    /// F64 metadata.
    F64(f64),
}
/// Supported GGML encodings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum GgmlType {
    /// Single precision.
    F32 = 0,
    /// Half precision.
    F16 = 1,
    /// Signed packed four-bit blocks.
    Q4_0 = 2,
    /// Signed eight-bit blocks.
    Q8_0 = 8,
}
impl GgmlType {
    pub(crate) fn layout(self) -> (usize, usize) {
        match self {
            Self::F32 => (1, 4),
            Self::F16 => (1, 2),
            Self::Q4_0 => (32, 18),
            Self::Q8_0 => (32, 34),
        }
    }
    pub(crate) fn row_bytes(self, n: usize) -> Result<usize> {
        let (block, size) = self.layout();
        if n == 0 || !n.is_multiple_of(block) {
            return Err(InvalidGguf);
        }
        (n / block).checked_mul(size).ok_or(BoundsExceeded)
    }
}
/// A validated tensor descriptor.
#[derive(Debug, Clone)]
pub struct Tensor {
    /// Innermost dimension first.
    pub dims: Vec<usize>,
    /// Storage encoding.
    pub kind: GgmlType,
    /// Absolute byte range.
    pub range: Range<usize>,
}
/// Parsed header and validated index.
#[derive(Debug, Clone)]
pub struct GgufFile {
    /// GGUF version.
    pub version: u32,
    /// Typed metadata.
    pub metadata: BTreeMap<String, Value>,
    /// Tensor descriptors by unique name.
    pub tensors: BTreeMap<String, Tensor>,
    /// Aligned payload start.
    pub data_offset: usize,
}
struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
    budget: usize,
}
impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.pos.checked_add(n).ok_or(BoundsExceeded)?;
        let data = self.bytes.get(self.pos..end).ok_or(BoundsExceeded)?;
        self.pos = end;
        Ok(data)
    }
    fn read<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.take(N)?.try_into().map_err(|_| InvalidGguf)
    }
    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.read()?))
    }
    fn count(&mut self, max: usize) -> Result<usize> {
        usize::try_from(u64::from_le_bytes(self.read()?))
            .ok()
            .filter(|&n| n <= max)
            .ok_or(BoundsExceeded)
    }
    fn charge(&mut self, bytes: usize) -> Result<()> {
        self.budget = self.budget.checked_sub(bytes).ok_or(BoundsExceeded)?;
        Ok(())
    }
    fn string(&mut self) -> Result<String> {
        let n = self.count(MAX_STRING_LEN)?;
        self.charge(n)?;
        let text = core::str::from_utf8(self.take(n)?).map_err(|_| InvalidGguf)?;
        let mut s = String::new();
        s.try_reserve_exact(n).map_err(|_| BoundsExceeded)?;
        s.push_str(text);
        Ok(s)
    }
    fn value(&mut self, t: u32, depth: usize) -> Result<Value> {
        Ok(match t {
            0 => Value::U8(u8::from_le_bytes(self.read()?)),
            1 => Value::I8(i8::from_le_bytes(self.read()?)),
            2 => Value::U16(u16::from_le_bytes(self.read()?)),
            3 => Value::I16(i16::from_le_bytes(self.read()?)),
            4 => Value::U32(u32::from_le_bytes(self.read()?)),
            5 => Value::I32(i32::from_le_bytes(self.read()?)),
            6 => Value::F32(f32::from_le_bytes(self.read()?)),
            7 => Value::Bool(match self.read()? {
                [0] => false,
                [1] => true,
                _ => return Err(InvalidGguf),
            }),
            8 => Value::String(self.string()?),
            9 => Value::Array({
                if depth >= MAX_NESTING_DEPTH {
                    return Err(BoundsExceeded);
                }
                let tag = self.u32()?;
                if tag > 12 {
                    return Err(InvalidGguf);
                }
                let count = self.count(MAX_ARRAY_LEN)?;
                if count > self.bytes.len() - self.pos {
                    return Err(BoundsExceeded);
                }
                self.charge(
                    count
                        .checked_mul(size_of::<Value>())
                        .ok_or(BoundsExceeded)?,
                )?;
                let mut values = Vec::new();
                values
                    .try_reserve_exact(count)
                    .map_err(|_| BoundsExceeded)?;
                for _ in 0..count {
                    values.push(self.value(tag, depth + 1)?);
                }
                values
            }),
            10 => Value::U64(u64::from_le_bytes(self.read()?)),
            11 => Value::I64(i64::from_le_bytes(self.read()?)),
            12 => Value::F64(f64::from_le_bytes(self.read()?)),
            _ => return Err(InvalidGguf),
        })
    }
}
impl GgufFile {
    /// Validate all descriptors and every floating value or block scale.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader {
            bytes,
            pos: 0,
            budget: MAX_METADATA_BYTES,
        };
        if r.take(4)? != b"GGUF" {
            return Err(InvalidGguf);
        }
        let version = r.u32()?;
        if !matches!(version, 2 | 3) {
            return Err(UnsupportedVersion);
        }
        let nt = r.count(MAX_TENSORS)?;
        let nk = r.count(MAX_KV_PAIRS)?;
        r.charge(nk * size_of::<(String, Value)>())?;
        let mut metadata = BTreeMap::new();
        for _ in 0..nk {
            let key = r.string()?;
            let t = r.u32()?;
            if metadata.insert(key, r.value(t, 0)?).is_some() {
                return Err(InvalidGguf);
            }
        }
        let align = match metadata.get("general.alignment") {
            None => 32,
            Some(Value::U32(n)) if n.is_power_of_two() && *n <= 4096 => *n as usize,
            _ => return Err(InvalidGguf),
        };
        let mut tensors = BTreeMap::new();
        for _ in 0..nt {
            let name = r.string()?;
            let rank = r.u32()? as usize;
            if !(1..=MAX_DIMS).contains(&rank) {
                return Err(BoundsExceeded);
            }
            let mut dims = Vec::new();
            for _ in 0..rank {
                let d = r.count(usize::MAX)?;
                if d == 0 {
                    return Err(InvalidGguf);
                }
                dims.push(d);
            }
            let kind = match r.u32()? {
                0 => GgmlType::F32,
                1 => GgmlType::F16,
                2 => GgmlType::Q4_0,
                8 => GgmlType::Q8_0,
                _ => return Err(UnsupportedQuantType),
            };
            let len = dims[1..]
                .iter()
                .try_fold(kind.row_bytes(dims[0])?, |n, d| {
                    n.checked_mul(*d).ok_or(BoundsExceeded)
                })?;
            let start = r.count(usize::MAX)?;
            if start % align != 0 {
                return Err(InvalidGguf);
            }
            let range = start..start.checked_add(len).ok_or(BoundsExceeded)?;
            if tensors.insert(name, Tensor { dims, kind, range }).is_some() {
                return Err(InvalidGguf);
            }
        }
        let data_offset = r.pos.checked_add(align - 1).ok_or(BoundsExceeded)? & !(align - 1);
        let mut ranges = Vec::new();
        for t in tensors.values_mut() {
            let abs = |n: usize| {
                data_offset
                    .checked_add(n)
                    .filter(|&n| n <= bytes.len())
                    .ok_or(BoundsExceeded)
            };
            t.range = abs(t.range.start)?..abs(t.range.end)?;
            ranges.push(t.range.clone());
        }
        ranges.sort_unstable_by_key(|r| r.start);
        if ranges.windows(2).any(|w| w[0].end > w[1].start) {
            return Err(OverlappingTensors);
        }
        for t in tensors.values() {
            for b in bytes[t.range.clone()].chunks_exact(t.kind.layout().1) {
                let finite = if t.kind == GgmlType::F32 {
                    f32::from_le_bytes(b.try_into().map_err(|_| InvalidGguf)?).is_finite()
                } else {
                    u16::from_le_bytes([b[0], b[1]]) & 0x7c00 != 0x7c00
                };
                if !finite {
                    return Err(NonFiniteWeight);
                }
            }
        }
        Ok(Self {
            version,
            metadata,
            tensors,
            data_offset,
        })
    }
    pub(crate) fn number(&self, key: &str, default: Option<u32>) -> Result<usize> {
        match self.metadata.get(key) {
            Some(Value::U32(n)) => Ok(*n as usize),
            None => default.map(|x| x as usize).ok_or(InvalidModelConfig),
            _ => Err(InvalidModelConfig),
        }
    }
}
