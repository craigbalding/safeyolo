use std::{
    fs::{File, OpenOptions},
    os::unix::fs::{FileExt, OpenOptionsExt},
    path::Path,
};

use serde_json::{Value, json};

struct Format {
    bits: u32,
    little_endian: bool,
}

impl Format {
    fn number(&self, bytes: &[u8], offset: usize, width: usize) -> Option<u64> {
        let field = bytes.get(offset..offset.checked_add(width)?)?;
        let mut result = 0_u64;
        for &byte in field {
            result = (result << 8) | u64::from(byte);
        }
        Some(if self.little_endian {
            result.swap_bytes() >> ((8 - width) * 8)
        } else {
            result
        })
    }

    fn word(&self, bytes: &[u8], offset: usize) -> Option<u64> {
        self.number(bytes, offset, if self.bits == 64 { 8 } else { 4 })
    }
}

pub(super) fn metadata(path: &Path) -> Value {
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
        .open(path)
    {
        Ok(file) if file.metadata().is_ok_and(|info| info.is_file()) => file,
        _ => return json!({"status":"unavailable"}),
    };
    let mut header = [0_u8; 256];
    let Ok(count) = file.read_at(&mut header, 0) else {
        return json!({"status":"unavailable"});
    };
    let header = &header[..count];
    if let Some(shebang) = header.strip_prefix(b"#!") {
        let interpreter = shebang
            .split(|byte| *byte == b'\n')
            .next()
            .and_then(|line| std::str::from_utf8(line).ok())
            .and_then(|line| line.split_whitespace().next())
            .filter(|path| {
                path.starts_with('/') && path.len() <= 128 && !path.chars().any(char::is_control)
            });
        return json!({"format":"script","interpreter":interpreter});
    }
    if header.len() < 64 || !header.starts_with(b"\x7fELF") {
        return json!({"status":"ELF metadata unavailable"});
    }
    let bits = match header[4] {
        1 => 32,
        2 => 64,
        _ => return json!({"status":"unsupported ELF class"}),
    };
    let little_endian = match header[5] {
        1 => true,
        2 => false,
        _ => return json!({"status":"unsupported ELF byte order"}),
    };
    let format = Format {
        bits,
        little_endian,
    };
    let machine = format.number(&header, 18, 2);
    let architecture = match machine {
        Some(3) => Some("x86"),
        Some(62) => Some("x86_64"),
        Some(40) => Some("arm"),
        Some(183) => Some("aarch64"),
        Some(243) => Some("riscv"),
        Some(21) => Some("powerpc64"),
        Some(22) => Some("s390x"),
        _ => None,
    };
    json!({"format":"ELF","bits":bits,"architecture":architecture,"machine":machine,
        "declared_libraries":needed(&file,&format,header)})
}

fn needed(file: &File, format: &Format, header: &[u8]) -> Option<Vec<String>> {
    let is_64 = format.bits == 64;
    let phoff = format.word(header, if is_64 { 32 } else { 28 })?;
    let phsize = format.number(header, if is_64 { 54 } else { 42 }, 2)?;
    let phnum = format.number(header, if is_64 { 56 } else { 44 }, 2)?;
    if phnum == 0 {
        return Some(vec![]);
    }
    if phnum > 128 || phsize != if is_64 { 56 } else { 32 } {
        return None;
    }
    let mut loads = Vec::new();
    let mut dynamic = None;
    for index in 0..phnum {
        let mut entry = [0_u8; 56];
        let offset = phoff.checked_add(index.checked_mul(phsize)?)?;
        file.read_exact_at(&mut entry[..phsize as usize], offset)
            .ok()?;
        let segment_type = format.number(&entry, 0, 4)?;
        let offset = format.word(&entry, if is_64 { 8 } else { 4 })?;
        let address = format.word(&entry, if is_64 { 16 } else { 8 })?;
        let size = format.word(&entry, if is_64 { 32 } else { 16 })?;
        match segment_type {
            1 => loads.push((address, offset, size)),
            2 => dynamic = Some((offset, size)),
            _ => {}
        }
    }
    let Some((offset, size)) = dynamic else {
        return Some(vec![]);
    };
    if size > 65536 {
        return None;
    }
    let word = if is_64 { 8 } else { 4 };
    let stride = word * 2;
    let mut data = vec![0_u8; size as usize];
    file.read_exact_at(&mut data, offset).ok()?;
    let mut strings = None;
    let mut string_size = None;
    let mut names = Vec::new();
    for entry in data.chunks_exact(stride) {
        match format.word(entry, 0)? {
            0 => break,
            1 if names.len() < 32 => names.push(format.word(entry, word)?),
            1 => return None,
            5 => strings = Some(format.word(entry, word)?),
            10 => string_size = Some(format.word(entry, word)?),
            _ => {}
        }
    }
    if names.is_empty() {
        return Some(vec![]);
    }
    let strings = strings?;
    let string_size = string_size?;
    let (offset, segment_remaining) = loads.into_iter().find_map(|(address, offset, size)| {
        let delta = strings.checked_sub(address)?;
        (delta < size).then_some((offset.checked_add(delta)?, size.checked_sub(delta)?))
    })?;
    if string_size > segment_remaining {
        return None;
    }
    names
        .into_iter()
        .map(|name| {
            let length = string_size.checked_sub(name)?.min(256);
            let mut text = vec![0_u8; length as usize];
            file.read_exact_at(&mut text, offset.checked_add(name)?)
                .ok()?;
            let end = text.iter().position(|byte| *byte == 0)?;
            let value = String::from_utf8_lossy(&text[..end]);
            if value.is_empty() || value.chars().any(char::is_control) {
                return None;
            }
            Some(value.into_owned())
        })
        .collect()
}
