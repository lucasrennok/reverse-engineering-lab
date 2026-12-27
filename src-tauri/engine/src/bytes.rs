//! Leituras com verificação de limite. Amostras podem ser malformadas de propósito.

pub fn u16_at(data: &[u8], at: usize) -> Option<u16> {
    let slice = data.get(at..at.checked_add(2)?)?;
    Some(u16::from_le_bytes(slice.try_into().ok()?))
}

pub fn u32_at(data: &[u8], at: usize) -> Option<u32> {
    let slice = data.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes(slice.try_into().ok()?))
}

pub fn i32_at(data: &[u8], at: usize) -> Option<i32> {
    u32_at(data, at).map(|value| value as i32)
}

pub fn u64_at(data: &[u8], at: usize) -> Option<u64> {
    let slice = data.get(at..at.checked_add(8)?)?;
    Some(u64::from_le_bytes(slice.try_into().ok()?))
}

/// Inteiro ULEB128; avança `at`.
pub fn uleb(data: &[u8], at: &mut usize) -> Option<u32> {
    let mut value = 0_u32;
    for shift in (0..35).step_by(7) {
        let byte = *data.get(*at)?;
        *at += 1;
        value |= u32::from(byte & 0x7f).checked_shl(shift).unwrap_or(0);
        if byte & 0x80 == 0 {
            return Some(value);
        }
    }
    None
}

pub fn find(haystack: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if needle.is_empty() || from >= haystack.len() {
        return None;
    }
    memchr::memmem::find(&haystack[from..], needle).map(|at| at + from)
}

pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(String::with_capacity(bytes.len() * 2), |mut out, byte| {
        let _ = write!(out, "{byte:02x}");
        out
    })
}

/// Aceita "90 90", "9090" e "0x90,0x90".
pub fn parse_hex(text: &str) -> Option<Vec<u8>> {
    let clean: String = text.replace("0x", "").chars().filter(|c| !c.is_whitespace() && *c != ',').collect();
    if clean.is_empty() || !clean.len().is_multiple_of(2) || !clean.is_ascii() {
        return None;
    }
    (0..clean.len()).step_by(2).map(|i| u8::from_str_radix(&clean[i..i + 2], 16).ok()).collect()
}

/// Entropia de Shannon em bits por byte (0 a 8).
pub fn entropy(data: &[u8]) -> f32 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0_u32; 256];
    for &byte in data {
        counts[byte as usize] += 1;
    }
    let total = data.len() as f32;
    counts
        .iter()
        .filter(|&&count| count > 0)
        .map(|&count| {
            let p = count as f32 / total;
            -p * p.log2()
        })
        .sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn le_hexadecimal_em_varios_formatos() {
        assert_eq!(parse_hex("90 90"), Some(vec![0x90, 0x90]));
        assert_eq!(parse_hex("0x90,0xCC"), Some(vec![0x90, 0xcc]));
        assert_eq!(parse_hex("9"), None);
        assert_eq!(parse_hex("zz"), None);
        assert_eq!(parse_hex("é1"), None);
    }

    #[test]
    fn entropia_vai_de_zero_a_oito() {
        assert_eq!(entropy(&[7; 100]), 0.0);
        let all: Vec<u8> = (0..=255).collect();
        assert!((entropy(&all) - 8.0).abs() < 0.001);
    }

    #[test]
    fn leituras_fora_do_limite_nao_quebram() {
        assert_eq!(u32_at(&[1, 2], 0), None);
        assert_eq!(u32_at(&[1, 2, 3, 4], usize::MAX), None);
        assert_eq!(uleb(&[0x80], &mut 0), None);
    }
}
