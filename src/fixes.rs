//! Aplicación de los arreglos "seguros".
//!
//! Reglas de la casa:
//! - nunca se toca un proceso protegido del sistema;
//! - desactivar una entrada de arranque guarda un respaldo en JSON antes de
//!   borrar el valor;
//! - abrir un desinstalador o una herramienta de Windows no cambia nada por sí
//!   solo: el usuario decide.

use crate::model::FixKind;
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::process::Command;
use sysinfo::{Pid, ProcessesToUpdate, System};
use winreg::RegKey;
use winreg::enums::*;

#[derive(Debug, Serialize, Deserialize)]
struct BackupEntry {
    timestamp: String,
    hive: String,
    key: String,
    value: String,
    data: String,
}

pub fn apply(fix: &FixKind) -> Result<String> {
    match fix {
        FixKind::KillProcess { pid, name } => kill_process(*pid, name),
        FixKind::DisableStartup { hive, key, value } => disable_startup(hive, key, value),
        FixKind::OpenUninstaller { command, name } => open_uninstaller(name, command),
        FixKind::OpenTool { label, target } => open_tool(label, target),
    }
}

// ---------------------------------------------------------------------------
// Terminar proceso
// ---------------------------------------------------------------------------

fn kill_process(pid: u32, name: &str) -> Result<String> {
    if crate::rules::is_protected(&name.to_ascii_lowercase()) {
        bail!("«{name}» es un proceso del sistema: no se termina nunca desde acá.");
    }

    let mut sys = System::new_all().context("No se pudo leer la lista de procesos")?;
    sys.refresh_processes(ProcessesToUpdate::All, true);

    let target = Pid::from_u32(pid);
    let Some(process) = sys.process(target) else {
        bail!("El proceso «{name}» ya no está corriendo.");
    };

    if process.kill() {
        Ok(format!("Se terminó «{name}» (PID {pid})."))
    } else {
        bail!("Windows no permitió terminar «{name}». Probá ejecutar pcbench como administrador.")
    }
}

// ---------------------------------------------------------------------------
// Desactivar entrada de arranque
// ---------------------------------------------------------------------------

fn disable_startup(hive: &str, key_path: &str, value: &str) -> Result<String> {
    let hive_key = match hive {
        "HKLM" | "HKLM32" => HKEY_LOCAL_MACHINE,
        "HKCU" => HKEY_CURRENT_USER,
        other => bail!("Ubicación de registro desconocida: {other}"),
    };

    let key = RegKey::predef(hive_key)
        .open_subkey_with_flags(key_path, KEY_READ | KEY_WRITE)
        .with_context(|| format!("No se pudo abrir {hive}\\{key_path}"))?;

    let data: String = key
        .get_value(value)
        .with_context(|| format!("La entrada «{value}» ya no existe"))?;

    backup_entry(hive, key_path, value, &data)?;
    key.delete_value(value)
        .with_context(|| format!("No se pudo quitar «{value}»"))?;

    Ok(format!(
        "«{value}» ya no arranca con Windows. Respaldo guardado en {}.",
        backup_file().display()
    ))
}

fn backup_file() -> PathBuf {
    let base = std::env::var("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("."));
    base.join("pcbench")
        .join("backups")
        .join("startup-backup.json")
}

fn backup_entry(hive: &str, key: &str, value: &str, data: &str) -> Result<()> {
    let path = backup_file();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("No se pudo crear {}", parent.display()))?;
    }

    let mut entries: Vec<BackupEntry> = std::fs::read_to_string(&path)
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_default();

    entries.push(BackupEntry {
        timestamp: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        hive: hive.to_string(),
        key: key.to_string(),
        value: value.to_string(),
        data: data.to_string(),
    });

    let json = serde_json::to_string_pretty(&entries)?;
    std::fs::write(&path, json)
        .with_context(|| format!("No se pudo escribir {}", path.display()))?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Abrir desinstalador / herramientas
// ---------------------------------------------------------------------------

fn open_uninstaller(name: &str, command: &str) -> Result<String> {
    Command::new("cmd")
        .args(["/C", command])
        .spawn()
        .with_context(|| format!("No se pudo abrir el desinstalador de «{name}»"))?;
    Ok(format!(
        "Se abrió el desinstalador de «{name}». Seguí los pasos en la ventana que apareció."
    ))
}

fn open_tool(label: &str, target: &str) -> Result<String> {
    if target.starts_with("ms-") || target.starts_with("http") {
        Command::new("cmd")
            .args(["/C", "start", "", target])
            .spawn()
            .with_context(|| format!("No se pudo abrir «{label}»"))?;
    } else {
        Command::new(target)
            .spawn()
            .with_context(|| format!("No se pudo abrir «{label}»"))?;
    }
    Ok(format!("Se abrió «{label}»."))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protected_processes_are_refused() {
        let err = kill_process(4, "svchost").unwrap_err().to_string();
        assert!(err.contains("proceso del sistema"));
    }

    #[test]
    fn missing_process_is_reported_cleanly() {
        // PID altísimo: no existe.
        let err = kill_process(999_999, "noexiste").unwrap_err().to_string();
        assert!(err.contains("ya no está corriendo"));
    }

    #[test]
    fn unknown_hive_is_refused() {
        let err = disable_startup("HKXX", r"Software\X", "v")
            .unwrap_err()
            .to_string();
        assert!(err.contains("desconocida"));
    }
}
