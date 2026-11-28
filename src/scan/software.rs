//! Programas instalados, entradas de arranque y servicios automáticos.
//!
//! Todo sale del registro de Windows, que es rápido y no necesita lanzar
//! procesos externos.

use crate::model::{ProgramInfo, ServiceInfo, StartupEntry};
use std::collections::HashSet;
use std::path::PathBuf;
use winreg::HKEY;
use winreg::RegKey;
use winreg::enums::*;

const UNINSTALL_64: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
const UNINSTALL_32: &str = r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall";
const RUN_64: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
const RUN_32: &str = r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run";
const SERVICES: &str = r"SYSTEM\CurrentControlSet\Services";

// ---------------------------------------------------------------------------
// Programas instalados
// ---------------------------------------------------------------------------

pub fn programs(warnings: &mut Vec<String>) -> Vec<ProgramInfo> {
    let mut out = Vec::new();
    let mut seen: HashSet<(String, String)> = HashSet::new();

    read_programs(
        HKEY_LOCAL_MACHINE,
        UNINSTALL_64,
        &mut out,
        &mut seen,
        warnings,
    );
    read_programs(
        HKEY_LOCAL_MACHINE,
        UNINSTALL_32,
        &mut out,
        &mut seen,
        warnings,
    );
    read_programs(
        HKEY_CURRENT_USER,
        UNINSTALL_64,
        &mut out,
        &mut seen,
        warnings,
    );

    out.sort_by_key(|p| p.name.to_lowercase());
    out
}

fn read_programs(
    hive: HKEY,
    path: &str,
    out: &mut Vec<ProgramInfo>,
    seen: &mut HashSet<(String, String)>,
    warnings: &mut Vec<String>,
) {
    let Ok(root) = RegKey::predef(hive).open_subkey_with_flags(path, KEY_READ) else {
        return;
    };

    for sub_name in root.enum_keys().flatten() {
        let Ok(sub) = root.open_subkey(&sub_name) else {
            continue;
        };

        // Las actualizaciones y los componentes internos no son "programas".
        if sub.get_value::<u32, _>("SystemComponent").unwrap_or(0) == 1 {
            continue;
        }
        if let Ok(release) = sub.get_value::<String, _>("ReleaseType")
            && (release.eq_ignore_ascii_case("Update") || release.eq_ignore_ascii_case("Hotfix"))
        {
            continue;
        }

        let name: String = sub.get_value("DisplayName").unwrap_or_default();
        let name = name.trim().to_string();
        if name.is_empty() || name.starts_with("Update for ") || name.starts_with("Security Update")
        {
            continue;
        }

        let version: String = sub.get_value("DisplayVersion").unwrap_or_default();
        if !seen.insert((name.to_lowercase(), version.clone())) {
            continue;
        }

        let publisher: String = sub.get_value("Publisher").unwrap_or_default();
        let uninstall = sub
            .get_value::<String, _>("UninstallString")
            .ok()
            .filter(|s| !s.trim().is_empty());
        let install_location = sub
            .get_value::<String, _>("InstallLocation")
            .ok()
            .filter(|s| !s.trim().is_empty());
        let size_kb = sub.get_value::<u32, _>("EstimatedSize").ok().map(u64::from);

        if uninstall.is_none() && install_location.is_none() && size_kb.is_none() {
            warnings.push(format!("«{name}» no declara desinstalador ni ruta."));
        }

        out.push(ProgramInfo {
            name,
            version: version.trim().to_string(),
            publisher: publisher.trim().to_string(),
            uninstall,
            install_location,
            size_kb,
        });
    }
}

// ---------------------------------------------------------------------------
// Arranque automático
// ---------------------------------------------------------------------------

pub fn startup(warnings: &mut Vec<String>) -> Vec<StartupEntry> {
    let mut out = Vec::new();

    read_run_key(HKEY_LOCAL_MACHINE, RUN_64, "HKLM", &mut out, warnings);
    read_run_key(HKEY_LOCAL_MACHINE, RUN_32, "HKLM32", &mut out, warnings);
    read_run_key(HKEY_CURRENT_USER, RUN_64, "HKCU", &mut out, warnings);

    for dir in startup_folders() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let file_name = entry.file_name().to_string_lossy().into_owned();
            if file_name.eq_ignore_ascii_case("desktop.ini") {
                continue;
            }
            out.push(StartupEntry {
                name: file_name,
                command: entry.path().to_string_lossy().into_owned(),
                source: "Carpeta de inicio".to_string(),
                hive: String::new(),
                key: dir.to_string_lossy().into_owned(),
                enabled: true,
            });
        }
    }

    out
}

fn read_run_key(
    hive: HKEY,
    path: &str,
    hive_label: &str,
    out: &mut Vec<StartupEntry>,
    warnings: &mut Vec<String>,
) {
    let Ok(key) = RegKey::predef(hive).open_subkey_with_flags(path, KEY_READ) else {
        return;
    };
    for (name, value) in key.enum_values().flatten() {
        let command = value.to_string().trim_matches('\0').to_string();
        if command.is_empty() {
            warnings.push(format!("Entrada de arranque «{name}» sin comando."));
            continue;
        }
        out.push(StartupEntry {
            name,
            command,
            source: "Registro".to_string(),
            hive: hive_label.to_string(),
            key: path.to_string(),
            enabled: true,
        });
    }
}

fn startup_folders() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Ok(appdata) = std::env::var("APPDATA") {
        dirs.push(PathBuf::from(appdata).join(r"Microsoft\Windows\Start Menu\Programs\Startup"));
    }
    if let Ok(programdata) = std::env::var("PROGRAMDATA") {
        dirs.push(
            PathBuf::from(programdata).join(r"Microsoft\Windows\Start Menu\Programs\Startup"),
        );
    }
    dirs
}

// ---------------------------------------------------------------------------
// Servicios
// ---------------------------------------------------------------------------

pub fn services(warnings: &mut Vec<String>) -> Vec<ServiceInfo> {
    let mut out = Vec::new();
    let Ok(root) = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(SERVICES, KEY_READ)
    else {
        warnings.push("No se pudo leer la lista de servicios.".to_string());
        return out;
    };

    for name in root.enum_keys().flatten() {
        let Ok(sub) = root.open_subkey(&name) else {
            continue;
        };
        // 2 = arranque automático. El resto no consume recursos al inicio.
        if sub.get_value::<u32, _>("Start").unwrap_or(3) != 2 {
            continue;
        }
        let image_path: String = sub.get_value("ImagePath").unwrap_or_default();
        let display: String = sub
            .get_value("DisplayName")
            .unwrap_or_else(|_| name.clone());

        let lower = image_path.to_ascii_lowercase();
        let is_microsoft = lower.contains(r"\system32\") || lower.contains(r"\syswow64\");

        out.push(ServiceInfo {
            name,
            display: display.trim().to_string(),
            image_path: image_path.trim().to_string(),
            start_mode: "automático".to_string(),
            is_microsoft,
        });
    }

    out.sort_by_key(|s| s.display.to_lowercase());
    out
}
