//! Structure-aware mutations of protobuf inputs: a field's value is changed, or the field
//! removed or repeated, at any depth, and every enclosing length is re-encoded to match. Byte
//! mutations alone almost never get past a nested length prefix.

use rand::rngs::StdRng;
use rand::RngExt;

const MAX_DEPTH: usize = 8;

enum Value {
    Varint(u64),
    Fixed64([u8; 8]),
    Fixed32([u8; 4]),
    Bytes(Vec<u8>),
    Message(Vec<Field>),
}

struct Field {
    number: u64,
    value: Value,
}

fn read_varint(bytes: &mut &[u8]) -> Option<u64> {
    let mut value = 0u64;
    for shift in (0..64).step_by(7) {
        let (&byte, rest) = bytes.split_first()?;
        *bytes = rest;
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Some(value);
        }
    }
    None
}

fn write_varint(mut value: u64, out: &mut Vec<u8>) {
    while value >= 0x80 {
        out.push(value as u8 | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

fn take<'a>(bytes: &mut &'a [u8], len: usize) -> Option<&'a [u8]> {
    if len > bytes.len() {
        return None;
    }
    let (head, tail) = bytes.split_at(len);
    *bytes = tail;
    Some(head)
}

fn parse(mut bytes: &[u8], depth: usize) -> Option<Vec<Field>> {
    let mut fields = Vec::new();
    while !bytes.is_empty() {
        let key = read_varint(&mut bytes)?;
        let number = key >> 3;
        if number == 0 {
            return None;
        }
        let value = match key & 7 {
            0 => Value::Varint(read_varint(&mut bytes)?),
            1 => Value::Fixed64(take(&mut bytes, 8)?.try_into().ok()?),
            2 => {
                let len = usize::try_from(read_varint(&mut bytes)?).ok()?;
                let inner = take(&mut bytes, len)?;
                let message = if depth < MAX_DEPTH {
                    parse(inner, depth + 1).filter(|f| !f.is_empty())
                } else {
                    None
                };
                match message {
                    Some(message) => Value::Message(message),
                    None => Value::Bytes(inner.to_vec()),
                }
            }
            5 => Value::Fixed32(take(&mut bytes, 4)?.try_into().ok()?),
            _ => return None,
        };
        fields.push(Field { number, value });
    }
    Some(fields)
}

fn encode(fields: &[Field], out: &mut Vec<u8>) {
    for field in fields {
        let wire_type = match field.value {
            Value::Varint(_) => 0,
            Value::Fixed64(_) => 1,
            Value::Bytes(_) | Value::Message(_) => 2,
            Value::Fixed32(_) => 5,
        };
        write_varint(field.number << 3 | wire_type, out);
        match &field.value {
            Value::Varint(value) => write_varint(*value, out),
            Value::Fixed64(bytes) => out.extend_from_slice(bytes),
            Value::Fixed32(bytes) => out.extend_from_slice(bytes),
            Value::Bytes(bytes) => {
                write_varint(bytes.len() as u64, out);
                out.extend_from_slice(bytes);
            }
            Value::Message(inner) => {
                let mut nested = Vec::new();
                encode(inner, &mut nested);
                write_varint(nested.len() as u64, out);
                out.extend_from_slice(&nested);
            }
        }
    }
}

fn count(fields: &[Field]) -> usize {
    fields
        .iter()
        .map(|field| match &field.value {
            Value::Message(inner) => 1 + count(inner),
            _ => 1,
        })
        .sum()
}

fn interesting_varint(rng: &mut StdRng, old: u64) -> u64 {
    match rng.random_range(0..8) {
        0 => 0,
        1 => 1,
        2 => old.wrapping_add(1),
        3 => old.wrapping_sub(1),
        4 => u64::from(u32::MAX),
        5 => u64::MAX,
        6 => rng.random_range(0..256),
        _ => rng.random(),
    }
}

fn mutate_value(rng: &mut StdRng, value: &mut Value) {
    match value {
        Value::Varint(old) => *old = interesting_varint(rng, *old),
        Value::Fixed64(bytes) => bytes[rng.random_range(0..8)] = rng.random(),
        Value::Fixed32(bytes) => bytes[rng.random_range(0..4)] = rng.random(),
        Value::Bytes(bytes) => match rng.random_range(0..3) {
            0 if !bytes.is_empty() => bytes.truncate(rng.random_range(0..bytes.len())),
            1 => bytes.extend((0..rng.random_range(1..=32)).map(|_| rng.random::<u8>())),
            _ if !bytes.is_empty() => {
                let at = rng.random_range(0..bytes.len());
                bytes[at] ^= 1 << rng.random_range(0..8);
            }
            _ => bytes.push(rng.random()),
        },
        Value::Message(inner) => inner.clear(),
    }
}

/// Mutates the `target`-th field in pre-order, counting down `target`; false if there is none.
fn mutate_nth(rng: &mut StdRng, fields: &mut Vec<Field>, target: &mut usize) -> bool {
    let mut index = 0;
    while index < fields.len() {
        if *target == 0 {
            match rng.random_range(0..6) {
                0 => {
                    fields.remove(index);
                }
                1 => {
                    let mut copy = Vec::new();
                    encode(&fields[index..=index], &mut copy);
                    if let Some(mut parsed) = parse(&copy, 0) {
                        fields.insert(index, parsed.remove(0));
                    }
                }
                2 => fields[index].number = rng.random_range(1..=16),
                _ => mutate_value(rng, &mut fields[index].value),
            }
            return true;
        }
        *target -= 1;
        if let Value::Message(inner) = &mut fields[index].value {
            if mutate_nth(rng, inner, target) {
                return true;
            }
        }
        index += 1;
    }
    false
}

/// Tries the input as protobuf whole, after a version byte, and between a version byte and an
/// 8-byte MAC (Signal messages), keeping what surrounds it.
pub fn mutate(rng: &mut StdRng, input: &[u8]) -> Option<Vec<u8>> {
    let len = input.len();
    let ranges = [(0, len), (1, len), (1, len.saturating_sub(8))];
    let (start, end, mut fields) = ranges.into_iter().find_map(|(start, end)| {
        let fields = parse(input.get(start..end)?, 0).filter(|f| !f.is_empty())?;
        Some((start, end, fields))
    })?;
    let mut target = rng.random_range(0..count(&fields));
    mutate_nth(rng, &mut fields, &mut target);
    let mut out = input[..start].to_vec();
    encode(&fields, &mut out);
    out.extend_from_slice(&input[end..]);
    Some(out)
}
