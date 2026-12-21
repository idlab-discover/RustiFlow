use crate::flow_key::{write_address, FlowKey};
use chrono::{DateTime, Utc};
use std::{fmt::Write, net::IpAddr};

/// A borrowed field in the exporter's established column order.
pub enum Value<'a> {
    Integer(i64),
    Float(f64),
    Text(&'a str),
    FlowKey(&'a FlowKey),
    Address(IpAddr),
    Timestamp(DateTime<Utc>),
}

macro_rules! integer_values {
    ($($ty:ty),+) => { $(
        impl From<$ty> for Value<'_> {
            fn from(value: $ty) -> Self { Self::Integer(value.into()) }
        }
    )+ };
}
integer_values!(i8, u8, i16, u16, i32, u32, i64);

impl From<f64> for Value<'_> {
    fn from(value: f64) -> Self {
        Self::Float(value)
    }
}
impl<'a> From<&'a str> for Value<'a> {
    fn from(value: &'a str) -> Self {
        Self::Text(value)
    }
}
impl<'a> From<&'a FlowKey> for Value<'a> {
    fn from(key: &'a FlowKey) -> Self {
        Self::FlowKey(key)
    }
}
impl From<IpAddr> for Value<'_> {
    fn from(value: IpAddr) -> Self {
        Self::Address(value)
    }
}
impl From<DateTime<Utc>> for Value<'_> {
    fn from(value: DateTime<Utc>) -> Self {
        Self::Timestamp(value)
    }
}

pub trait Record {
    fn append(&mut self, value: Value<'_>);
    fn field<'a>(&mut self, value: impl Into<Value<'a>>) {
        self.append(value.into());
    }
}

/// Append directly to the encoder's chunk, tracking separators per record.
pub struct CsvRow<'a> {
    chunk: &'a mut String,
    first: bool,
}
impl<'a> CsvRow<'a> {
    pub fn new(chunk: &'a mut String) -> Self {
        Self { chunk, first: true }
    }
}
impl Record for CsvRow<'_> {
    // At a field call the Value variant is known. Fold away the dispatch
    // just as the typed Parquet projection does.
    #[inline(always)]
    fn append(&mut self, value: Value<'_>) {
        if !self.first {
            self.chunk.push(',');
        }
        self.first = false;
        match value {
            Value::Integer(n) => push_i64_digits(self.chunk, n),
            Value::Float(n) => append_float(self.chunk, n),
            Value::Text(s) => self.chunk.push_str(s),
            Value::FlowKey(key) => key.write_to(self.chunk).expect("writing to String"),
            Value::Address(ip) => write_address(self.chunk, ip).expect("writing to String"),
            Value::Timestamp(ts) => write!(self.chunk, "{ts}").expect("writing to String"),
        }
    }
}
/// Largest magnitude below which every integral `f64` converts to `i64` exactly.
const EXACT_INTEGER_F64_LIMIT: f64 = 9_007_199_254_740_992.0; // 2^53

/// Appends `value` as a CSV field, byte-identical to its `Display` output.
///
/// `Display` renders integral floats without a fractional part (`3`, `-0`), so
/// integral values take the much cheaper integer formatter. Most exported
/// statistics (lengths, counts, totals, empty stats) are integral. Negative zero
/// keeps the float path because `-0` has no `i64` representation.
fn append_float(output: &mut String, value: f64) {
    // Empty summaries often account for most of a row. Leave -0 to Display.
    if value == 0.0 && !value.is_sign_negative() {
        output.push('0');
        return;
    }
    // The round trip through i64 tests integrality without a libm `trunc` call;
    // NaN fails the range check.
    let integer = value as i64;
    if value.abs() < EXACT_INTEGER_F64_LIMIT && integer as f64 == value && value != 0.0 {
        push_i64_digits(output, integer);
    } else if (1e-5..33_554_432.0).contains(&value.abs()) && value.to_bits() & 63 != 0 {
        // Both formatters use plain decimal in this range. They can break
        // ties between shortest strings differently. A binary64 needs at
        // most 17 significant decimal digits, hence at most 21 places here.
        // A tie would have a reduced denominator dividing 2^22. Below 2^25
        // a nonzero low six-bit suffix requires a denominator of at least
        // 2^(52 - 24 - 5) = 2^23, so the closest shortest string is unique.
        output.push_str(ryu::Buffer::new().format_finite(value));
    } else {
        let _ = write!(output, "{value}");
    }
}

/// Appends the decimal form of `value`, matching its `Display` output without
/// going through the `fmt` machinery.
fn push_i64_digits(output: &mut String, value: i64) {
    if (0..=9).contains(&value) {
        output.push(char::from(b'0' + value as u8));
    } else {
        output.push_str(itoa::Buffer::new().format(value));
    }
}

macro_rules! fields {
    ($row:expr, $($value:expr),+ $(,)?) => {
        $( $row.field($value); )+
    };
}
pub(crate) use fields;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shortest_decimals_keep_display_rounding() {
        let mut actual = String::new();
        let mut expected = String::new();
        let mut check = |x: f64| {
            actual.clear();
            expected.clear();
            append_float(&mut actual, x);
            write!(expected, "{x}").unwrap();
            assert_eq!(actual, expected, "bits {:016x}", x.to_bits());
        };
        // The two equally close shortest strings for 1 + 2^-17 end in
        // 12 and 13. Display chooses 13, while Ryū chooses the even digit.
        let halfway = 1.0 + 1.0 / 131_072.0;
        check(halfway);
        check(-halfway);
        for x in [1e-5_f64, 0.1, 0.5, 1.0, 1000.0, 33_554_432.0] {
            for bits in (x.to_bits() - 128)..=(x.to_bits() + 128) {
                check(f64::from_bits(bits));
                check(-f64::from_bits(bits));
            }
        }
        let mut word = 0x51470d6f2ac90134_u64;
        for exponent in 1005_u64..=1050 {
            for trailing in 0..52 {
                word ^= word << 13;
                word ^= word >> 7;
                word ^= word << 17;
                let bit = 1u64 << trailing;
                let mantissa = (word & ((1u64 << 52) - 1) & !(bit - 1)) | bit;
                check(f64::from_bits((exponent << 52) | mantissa));
            }
        }
    }

    #[test]
    fn csv_numbers_match_display_at_formatting_boundaries() {
        let mut row = String::new();
        let mut expected = Vec::new();
        let mut csv = CsvRow::new(&mut row);
        for value in [i64::MIN, -9, -1, 0, 1, 9, 10, 100, i64::MAX] {
            csv.field(value);
            expected.push(value.to_string());
        }
        for value in [
            -0.0,
            0.0,
            9.0,
            -0.125,
            f64::MIN_POSITIVE,
            EXACT_INTEGER_F64_LIMIT - 1.0,
            EXACT_INTEGER_F64_LIMIT,
            -EXACT_INTEGER_F64_LIMIT,
            f64::MAX,
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
        ] {
            csv.field(value);
            expected.push(value.to_string());
        }
        assert_eq!(row, expected.join(","));
    }
}
