//! Orquestación del escaneo. Una sola pasada por el sistema, resultados
//! compartidos por reglas, TUI y reporte.

pub mod processes;
pub mod signature;
pub mod software;
pub mod specs;

use crate::model::ScanResult;
use std::time::Duration;
use sysinfo::{ProcessesToUpdate, System};

pub fn run() -> ScanResult {
    let mut warnings = Vec::new();

    let mut sys = match System::new_all() {
        Ok(sys) => sys,
        Err(error) => {
            return ScanResult {
                warnings: vec![format!("No se pudo inicializar el escaneo: {error}")],
                ..Default::default()
            };
        }
    };
    // El uso de CPU es una diferencia entre dos muestras: sin esta pausa todos
    // los procesos aparecen en 0%.
    std::thread::sleep(Duration::from_millis(450));
    sys.refresh_cpu_all();
    sys.refresh_processes(ProcessesToUpdate::All, true);

    let mut checker = signature::SignatureChecker::new();
    let specs = specs::collect(&sys, &mut warnings);
    let processes = processes::collect(&sys, &mut checker);
    let programs = software::programs(&mut warnings);
    let startup = software::startup(&mut warnings);
    let services = software::services(&mut warnings);

    ScanResult {
        specs,
        processes,
        programs,
        startup,
        services,
        warnings,
    }
}
