//! Compact, bounded, lossless encoding for retained WebSocket messages.

use super::StoredMessage;

const MAGIC: &[u8; 4] = b"WSM2";
const MAX_MESSAGES: usize = 1024;
const MAX_PAYLOAD: usize = 16 * 1024 * 1024;
pub(super) const MAX_WIRE: usize = MAX_PAYLOAD + MAX_MESSAGES * 24 + 16;

// Detect accidental corruption of the frame header, descriptors or payload.
// A four-byte SHA-256 prefix checks accidental damage, not authenticity.
fn checksum(bytes: &[u8]) -> [u8; 4] {
    let digest = ring::digest::digest(&ring::digest::SHA256, bytes);
    digest.as_ref()[..4]
        .try_into()
        .expect("SHA-256 has 32 bytes")
}

pub(super) fn encode(messages: &[StoredMessage]) -> Result<Vec<u8>, ()> {
    if messages.len() > MAX_MESSAGES
        || messages
            .iter()
            .try_fold(0usize, |n, m| n.checked_add(m.payload.len()))
            .ok_or(())?
            > MAX_PAYLOAD
    {
        return Err(());
    }
    let mut raw = Vec::new();
    put_varint(messages.len() as u64, &mut raw);
    let mut previous = 0i64;
    for m in messages {
        let delta = m.timestamp_us.checked_sub(previous).ok_or(())?;
        put_varint(zigzag(delta), &mut raw);
        previous = m.timestamp_us;
        raw.push(
            u8::from(m.from_client) | (u8::from(m.is_text) << 1) | (u8::from(m.complete) << 2),
        );
        put_varint(m.payload.len() as u64, &mut raw);
        raw.extend_from_slice(&m.payload);
    }
    let compressed = zstd::bulk::compress(&raw, 1).map_err(|_| ())?;
    let (kind, body) = if compressed.len() < raw.len() {
        (1u8, compressed.as_slice())
    } else {
        (0u8, raw.as_slice())
    };
    let mut out = Vec::with_capacity(body.len() + 16);
    out.extend_from_slice(MAGIC);
    out.push(kind);
    put_varint(raw.len() as u64, &mut out);
    out.extend_from_slice(body);
    out.extend_from_slice(&checksum(&out));
    if out.len() > MAX_WIRE {
        return Err(());
    }
    Ok(out)
}

pub(super) fn decode(data: &[u8]) -> Result<Vec<StoredMessage>, ()> {
    if data.len() > MAX_WIRE || data.len() < 9 || !data.starts_with(MAGIC) {
        return Err(());
    }
    let (data, expected_checksum) = data.split_at(data.len() - 4);
    if checksum(data) != expected_checksum {
        return Err(());
    }
    let kind = data[4];
    let mut pos = 5;
    let expected = get_varint(data, &mut pos)? as usize;
    if expected > MAX_PAYLOAD + MAX_MESSAGES * 16 {
        return Err(());
    }
    let raw = match kind {
        0 => {
            if data.len() - pos != expected {
                return Err(());
            }
            &data[pos..]
        }
        1 => {
            let v = zstd::bulk::decompress(&data[pos..], expected).map_err(|_| ())?;
            if v.len() != expected {
                return Err(());
            }
            return decode_raw(&v);
        }
        _ => return Err(()),
    };
    decode_raw(raw)
}

fn decode_raw(raw: &[u8]) -> Result<Vec<StoredMessage>, ()> {
    let mut p = 0;
    let n = get_varint(raw, &mut p)? as usize;
    if n > MAX_MESSAGES {
        return Err(());
    }
    let mut out = Vec::with_capacity(n);
    let mut time = 0i64;
    let mut total = 0usize;
    for _ in 0..n {
        time = time
            .checked_add(unzigzag(get_varint(raw, &mut p)?))
            .ok_or(())?;
        let flags = *raw.get(p).ok_or(())?;
        p += 1;
        if flags & !7 != 0 {
            return Err(());
        }
        let len = get_varint(raw, &mut p)? as usize;
        total = total.checked_add(len).ok_or(())?;
        if total > MAX_PAYLOAD {
            return Err(());
        }
        let end = p.checked_add(len).ok_or(())?;
        let payload = raw.get(p..end).ok_or(())?.to_vec();
        p = end;
        out.push(StoredMessage {
            timestamp_us: time,
            from_client: flags & 1 != 0,
            is_text: flags & 2 != 0,
            complete: flags & 4 != 0,
            payload,
        });
    }
    if p != raw.len() {
        return Err(());
    }
    Ok(out)
}
fn put_varint(mut n: u64, out: &mut Vec<u8>) {
    while n >= 128 {
        out.push((n as u8) | 128);
        n >>= 7;
    }
    out.push(n as u8);
}
fn get_varint(b: &[u8], p: &mut usize) -> Result<u64, ()> {
    let mut n = 0u64;
    for shift in (0..=63).step_by(7) {
        let x = *b.get(*p).ok_or(())?;
        *p += 1;
        if shift == 63 && x > 1 {
            return Err(());
        }
        n |= u64::from(x & 127) << shift;
        if x & 128 == 0 {
            return Ok(n);
        }
    }
    Err(())
}
fn zigzag(n: i64) -> u64 {
    ((n << 1) ^ (n >> 63)) as u64
}
fn unzigzag(n: u64) -> i64 {
    ((n >> 1) as i64) ^ (-((n & 1) as i64))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn roundtrip_raw_and_compressible() {
        for payload in [vec![0, 255, 1, 2], vec![b'a'; 4096]] {
            let m = vec![
                StoredMessage {
                    timestamp_us: -9,
                    from_client: true,
                    is_text: false,
                    complete: true,
                    payload,
                },
                StoredMessage {
                    timestamp_us: 12,
                    from_client: false,
                    is_text: true,
                    complete: false,
                    payload: vec![],
                },
            ];
            let bytes = encode(&m).unwrap();
            assert_eq!(bytes[4], u8::from(m[0].payload.len() == 4096));
            assert_eq!(decode(&bytes).unwrap(), m);
            let mut corrupted = bytes.clone();
            let last_payload = corrupted.len() - 5;
            corrupted[last_payload] ^= 1;
            assert!(decode(&corrupted).is_err());
            for end in 0..bytes.len() {
                assert!(decode(&bytes[..end]).is_err());
            }
        }
    }
    #[test]
    fn rejects_truncation_and_bad_header() {
        let e = encode(&[]).unwrap();
        assert!(decode(&e[..4]).is_err());
        let mut b = e;
        b[0] = 0;
        assert!(decode(&b).is_err());
    }

    // Keep valid checksums so these cases reach the bounded frame/record parser.
    fn frame(kind: u8, expected: u64, body: &[u8]) -> Vec<u8> {
        let mut bytes = MAGIC.to_vec();
        bytes.push(kind);
        put_varint(expected, &mut bytes);
        bytes.extend_from_slice(body);
        bytes.extend_from_slice(&checksum(&bytes));
        bytes
    }

    #[test]
    fn rejects_malformed_records_with_valid_checksums() {
        let mut too_many = Vec::new();
        put_varint((MAX_MESSAGES + 1) as u64, &mut too_many);
        let mut time_overflow = vec![2];
        put_varint(zigzag(i64::MAX), &mut time_overflow);
        time_overflow.extend_from_slice(&[7, 0, 2, 7, 0]);
        for raw in [
            vec![0x80],     // Truncated count.
            vec![0xff; 10], // Overflowing count.
            too_many,
            vec![1, 0],          // Missing flags.
            vec![1, 0, 8, 0],    // Unknown flags.
            vec![1, 0, 7, 0x80], // Truncated payload length.
            vec![1, 0, 7, 1],    // Missing payload.
            vec![0, 0],          // Trailing bytes.
            time_overflow,
        ] {
            assert!(decode(&frame(0, raw.len() as u64, &raw)).is_err());
        }
    }

    #[test]
    fn rejects_oversized_and_inconsistent_frames() {
        assert!(decode(&vec![0; MAX_WIRE + 1]).is_err());
        assert!(decode(&frame(2, 1, &[0])).is_err());
        assert!(decode(&frame(0, 2, &[0])).is_err());
        assert!(decode(&frame(0, (MAX_PAYLOAD + MAX_MESSAGES * 16 + 1) as u64, &[])).is_err());
        let compressed = zstd::bulk::compress(&[0; 128], 1).unwrap();
        assert!(decode(&frame(1, 1, &compressed)).is_err());
        assert!(decode(&frame(1, 129, &compressed)).is_err());
        assert!(decode(&frame(1, 1, &[0])).is_err());
    }
}
