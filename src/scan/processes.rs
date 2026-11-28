//! Enumeración de procesos vivos con su firma y su ruta.

use crate::model::{ProcInfo, SignatureStatus};
use crate::scan::signature::SignatureChecker;
use sysinfo::System;

pub fn collect(sys: &System, checker: &mut SignatureChecker) -> Vec<ProcInfo> {
    let mut procs: Vec<ProcInfo> = sys
        .processes()
        .iter()
        .map(|(pid, p)| {
            let path = p.exe().map(|e| e.to_path_buf());
            let signature = match path.as_deref() {
                Some(path) => checker.check(path),
                None => SignatureStatus::Unknown,
            };
            ProcInfo {
                pid: pid.as_u32(),
                name: p.name().to_string_lossy().into_owned(),
                cpu: p.cpu_usage(),
                memory: p.memory(),
                path,
                parent: p.parent().map(|parent| parent.as_u32()),
                signature,
            }
        })
        .collect();

    // Los que más RAM ocupan primero: es el orden que le importa al usuario.
    procs.sort_by_key(|p| std::cmp::Reverse(p.memory));
    procs
}
