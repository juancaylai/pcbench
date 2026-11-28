//! Detección de firma Authenticode leyendo la tabla de certificados del PE.
//!
//! No valida la cadena de confianza (eso requiere `WinVerifyTrust` y acceso a
//! los almacenes de certificados). Responde una pregunta más simple y muy útil
//! como señal: **¿este ejecutable trae firma digital o no?**
//!
//! Un `.exe` sin firma corriendo desde `%TEMP%` es exactamente el patrón que
//! queremos marcar. Un binario firmado no es garantía de nada, pero su ausencia
//! en software de escritorio es una anomalía real.

use crate::model::SignatureStatus;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

/// Cantidad de bytes de cabecera que alcanzan para llegar a los data
/// directories en cualquier PE razonable.
const HEADER_WINDOW: usize = 4096;

pub struct SignatureChecker {
    cache: HashMap<PathBuf, SignatureStatus>,
}

impl SignatureChecker {
    pub fn new() -> Self {
        Self {
            cache: HashMap::new(),
        }
    }

    pub fn check(&mut self, path: &Path) -> SignatureStatus {
        if let Some(cached) = self.cache.get(path) {
            return *cached;
        }
        let status = detect(path);
        self.cache.insert(path.to_path_buf(), status);
        status
    }
}

impl Default for SignatureChecker {
    fn default() -> Self {
        Self::new()
    }
}

pub fn detect(path: &Path) -> SignatureStatus {
    let Ok(bytes) = fs::read(path) else {
        return SignatureStatus::Unknown;
    };
    let status = parse_headers(&bytes);

    // Los binarios del sistema se validan mediante catálogos firmados por
    // Microsoft, no con un certificado incrustado. Sin esta distinción,
    // `svchost.exe` aparecería como "sin firma" en la tabla de procesos.
    if status == SignatureStatus::Unsigned && is_windows_dir(path) {
        return SignatureStatus::Catalog;
    }
    status
}

fn is_windows_dir(path: &Path) -> bool {
    path.to_string_lossy()
        .to_ascii_lowercase()
        .contains("\\windows\\")
}

/// Interpreta las cabeceras DOS + PE + optional header.
///
/// Devuelve `NotApplicable` si el archivo no es un PE válido.
pub fn parse_headers(bytes: &[u8]) -> SignatureStatus {
    if bytes.len() < 64 || &bytes[0..2] != b"MZ" {
        return SignatureStatus::NotApplicable;
    }

    let e_lfanew =
        u32::from_le_bytes([bytes[0x3c], bytes[0x3d], bytes[0x3e], bytes[0x3f]]) as usize;
    if e_lfanew + 24 > bytes.len() || e_lfanew + 24 > HEADER_WINDOW {
        return SignatureStatus::Unknown;
    }
    let coff = &bytes[e_lfanew..e_lfanew + 24];
    if &coff[0..4] != b"PE\0\0" {
        return SignatureStatus::NotApplicable;
    }

    let optional_size = u16::from_le_bytes([coff[20], coff[21]]) as usize;
    let optional_start = e_lfanew + 24;
    let optional_end = optional_start + optional_size;
    if optional_size < 96 || optional_end > bytes.len() {
        return SignatureStatus::Unknown;
    }
    let optional = &bytes[optional_start..optional_end];

    let magic = u16::from_le_bytes([optional[0], optional[1]]);
    let data_dir_offset = match magic {
        0x10b => 96,  // PE32
        0x20b => 112, // PE32+
        _ => return SignatureStatus::Unknown,
    };

    // Índice 4 = IMAGE_DIRECTORY_ENTRY_SECURITY (tabla de certificados).
    let entry = data_dir_offset + 4 * 8;
    if optional.len() < entry + 8 {
        return SignatureStatus::Unsigned;
    }
    let address = u32::from_le_bytes([
        optional[entry],
        optional[entry + 1],
        optional[entry + 2],
        optional[entry + 3],
    ]);
    let size = u32::from_le_bytes([
        optional[entry + 4],
        optional[entry + 5],
        optional[entry + 6],
        optional[entry + 7],
    ]);

    if address == 0 || size == 0 {
        SignatureStatus::Unsigned
    } else {
        SignatureStatus::Signed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Arma un PE mínimo con tabla de certificados opcional.
    fn fake_pe(with_cert: bool, pe32_plus: bool) -> Vec<u8> {
        let mut buf = vec![0u8; HEADER_WINDOW];
        buf[0..2].copy_from_slice(b"MZ");
        let e_lfanew = 0x80usize;
        buf[0x3c..0x40].copy_from_slice(&(e_lfanew as u32).to_le_bytes());

        buf[e_lfanew..e_lfanew + 4].copy_from_slice(b"PE\0\0");
        let optional_size: usize = if pe32_plus { 240 } else { 224 };
        buf[e_lfanew + 20..e_lfanew + 22].copy_from_slice(&(optional_size as u16).to_le_bytes());

        let optional_start = e_lfanew + 24;
        let magic: u16 = if pe32_plus { 0x20b } else { 0x10b };
        buf[optional_start..optional_start + 2].copy_from_slice(&magic.to_le_bytes());

        let data_dir = optional_start + if pe32_plus { 112 } else { 96 };
        let entry = data_dir + 4 * 8;
        if with_cert {
            buf[entry..entry + 4].copy_from_slice(&0x1_0000u32.to_le_bytes());
            buf[entry + 4..entry + 8].copy_from_slice(&512u32.to_le_bytes());
        }
        buf
    }

    #[test]
    fn detects_unsigned_pe32() {
        assert_eq!(
            parse_headers(&fake_pe(false, false)),
            SignatureStatus::Unsigned
        );
    }

    #[test]
    fn detects_signed_pe32_plus() {
        assert_eq!(parse_headers(&fake_pe(true, true)), SignatureStatus::Signed);
    }

    #[test]
    fn non_pe_is_not_applicable() {
        assert_eq!(
            parse_headers(b"not an executable"),
            SignatureStatus::NotApplicable
        );
        let mut txt = vec![0u8; 128];
        txt[0..2].copy_from_slice(b"MZ");
        assert_eq!(parse_headers(&txt), SignatureStatus::NotApplicable);
    }

    #[test]
    fn truncated_headers_are_unknown() {
        let mut buf = fake_pe(false, false);
        buf.truncate(200);
        assert_eq!(parse_headers(&buf), SignatureStatus::Unknown);
    }

    #[test]
    fn real_system_binary_uses_catalog_signature() {
        // notepad.exe se valida por catálogo, no por certificado incrustado.
        let notepad = Path::new(r"C:\Windows\System32\notepad.exe");
        let status = detect(notepad);
        assert!(
            matches!(status, SignatureStatus::Catalog | SignatureStatus::Unknown),
            "estado inesperado: {status:?}"
        );
        // El parser puro, en cambio, ve correctamente que no hay tabla de
        // certificados en el PE.
        if status == SignatureStatus::Catalog {
            let bytes = fs::read(notepad).expect("notepad.exe debe existir");
            assert_eq!(parse_headers(&bytes), SignatureStatus::Unsigned);
        }
    }
}
