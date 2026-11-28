//! Especificaciones del equipo: CPU, RAM, GPU, discos, versión de Windows.

use crate::model::{DiskInfo, Specs};
use sysinfo::{Disks, System};
use winreg::RegKey;
use winreg::enums::HKEY_LOCAL_MACHINE;

pub fn collect(sys: &System, warnings: &mut Vec<String>) -> Specs {
    let mut disks: Vec<DiskInfo> = Vec::new();
    match Disks::new_with_refreshed_list() {
        Ok(list) => {
            for disk in &list {
                if disk.total_space() == 0 {
                    continue;
                }
                disks.push(DiskInfo {
                    mount: disk.mount_point().to_string_lossy().into_owned(),
                    filesystem: disk.file_system().to_string_lossy().into_owned(),
                    total: disk.total_space(),
                    free: disk.available_space(),
                });
            }
        }
        Err(error) => warnings.push(format!("No se pudieron leer los discos: {error}")),
    }
    disks.sort_by_key(|d| std::cmp::Reverse(d.total));

    let cpu_brand = sys
        .cpus()
        .first()
        .map(|c| c.brand().trim().to_string())
        .filter(|b| !b.is_empty())
        .unwrap_or_else(|| "CPU desconocida".to_string());

    let gpu = gpu_name().unwrap_or_else(|| {
        warnings.push("No se pudo leer el modelo de la GPU.".to_string());
        "GPU desconocida".to_string()
    });

    Specs {
        hostname: System::host_name().unwrap_or_else(|_| "equipo".to_string()),
        cpu_brand,
        cpu_cores: sys.cpus().len(),
        ram_total: sys.total_memory(),
        ram_used: sys.used_memory(),
        os_name: System::long_os_version().unwrap_or_else(|_| "Windows".to_string()),
        os_version: System::os_version().unwrap_or_else(|_| "?".to_string()),
        kernel: System::kernel_version().unwrap_or_else(|_| "?".to_string()),
        gpu,
        uptime_secs: System::uptime().unwrap_or(0),
        disks,
        is_admin: is_admin(),
    }
}

/// Lee el nombre de la GPU desde el registro, sin lanzar procesos externos.
fn gpu_name() -> Option<String> {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let base = r"SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}";
    let key = hklm.open_subkey(base).ok()?;
    for name in key.enum_keys().flatten() {
        if !name.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let Ok(sub) = key.open_subkey(&name) else {
            continue;
        };
        if let Ok(desc) = sub.get_value::<String, _>("DriverDesc") {
            let desc = desc.trim().to_string();
            if !desc.is_empty() {
                return Some(desc);
            }
        }
    }
    None
}

#[cfg(windows)]
fn is_admin() -> bool {
    #[link(name = "shell32")]
    unsafe extern "system" {
        fn IsUserAnAdmin() -> i32;
    }
    // SAFETY: `IsUserAnAdmin` no toma argumentos ni toca memoria que controlemos.
    unsafe { IsUserAnAdmin() != 0 }
}

#[cfg(not(windows))]
fn is_admin() -> bool {
    false
}
