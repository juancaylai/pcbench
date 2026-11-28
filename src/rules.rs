//! Motor de reglas: convierte datos crudos del sistema en hallazgos con
//! severidad, explicación y acción sugerida.
//!
//! Todo acá es una función pura sobre `ScanResult`. Eso permite testear las
//! reglas con fixtures sin tocar la máquina real.

use crate::model::*;
use std::collections::HashMap;

/// Umbral a partir del cual un proceso "está usando mucha RAM".
pub const RAM_HIGH_BYTES: u64 = 1_500 * 1024 * 1024;
/// Umbral de CPU sostenida (por núcleo) para marcar un proceso.
pub const CPU_HIGH_PCT: f32 = 30.0;
/// Más de tantas entradas de arranque ya es ruido.
pub const STARTUP_LIMIT: usize = 15;
/// Más de tantos procesos vivos empieza a notarse.
pub const PROCESS_LIMIT: usize = 350;

/// Procesos que nunca se ofrecen para terminar.
const PROTECTED: &[&str] = &[
    "system",
    "system idle process",
    "registry",
    "memory compression",
    "smss",
    "csrss",
    "wininit",
    "winlogon",
    "services",
    "lsass",
    "svchost",
    "explorer",
    "dwm",
    "fontdrvhost",
    "spoolsv",
    "sihost",
    "ctfmon",
    "taskhostw",
    "runtimebroker",
    "searchindexer",
    "audiodg",
    "wudfhost",
    "dllhost",
    "conhost",
    "msmpeng",
    "nissrv",
    "securityhealthservice",
    "lsaiso",
];

/// Nombres de procesos del sistema que el malware suele imitar.
const SYSTEM_LOOKALIKES: &[&str] = &[
    "svchost",
    "lsass",
    "csrss",
    "winlogon",
    "wininit",
    "services",
    "smss",
    "spoolsv",
    "taskhostw",
    "dwm",
    "conhost",
    "explorer",
];

/// Programas que solo existen para ocupar espacio o vender algo.
const BLOATWARE: &[&str] = &[
    "mcafee",
    "norton",
    "avast",
    "avg ",
    "wildtangent",
    "ask toolbar",
    "babylon",
    "yandex",
    "mail.ru",
    "opera gx",
    "driver booster",
    "driver easy",
    "ccleaner",
    "advanced systemcare",
    "pc optimizer",
    "web companion",
    "lavasoft",
    "search protect",
    "conduit",
    "delta toolbar",
    "sweetpacks",
    "shopular",
];

const ANTIVIRUS: &[&str] = &[
    "mcafee",
    "norton",
    "avast",
    "avg",
    "kaspersky",
    "bitdefender",
    "eset",
    "malwarebytes",
    "trend micro",
    "sophos",
    "avira",
    "panda",
    "360 total security",
];

pub fn analyze(scan: &ScanResult) -> Vec<Finding> {
    let mut findings = Vec::new();
    findings.extend(system_rules(scan));
    findings.extend(process_rules(scan));
    findings.extend(startup_rules(scan));
    findings.extend(software_rules(scan));
    findings.extend(security_rules(scan));

    // Primero lo más grave; a igual severidad, lo que más pesa por categoría.
    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.category.label().cmp(b.category.label()))
            .then_with(|| a.title.cmp(&b.title))
    });
    findings
}

// ---------------------------------------------------------------------------
// Sistema
// ---------------------------------------------------------------------------

fn system_rules(scan: &ScanResult) -> Vec<Finding> {
    let mut out = Vec::new();
    let specs = &scan.specs;

    let free_ratio = 1.0 - specs.ram_used_ratio();
    if free_ratio < 0.10 {
        out.push(
            Finding::new(
                "ram-critica",
                Category::System,
                Severity::High,
                format!(
                    "La memoria RAM está al límite: queda {} de {}",
                    human_bytes(specs.ram_free()),
                    human_bytes(specs.ram_total)
                ),
                "Con menos del 10% libre, Windows empieza a usar el disco como memoria y todo se vuelve lento.",
            )
            .with_evidence(format!("Uso actual: {:.0}%", specs.ram_used_ratio() * 100.0))
            .with_fix(FixKind::OpenTool {
                label: "Administrador de tareas".into(),
                target: "taskmgr".into(),
            }),
        );
    } else if free_ratio < 0.20 {
        out.push(
            Finding::new(
                "ram-ajustada",
                Category::System,
                Severity::Medium,
                format!("Queda poca RAM libre ({})", human_bytes(specs.ram_free())),
                "Todavía funciona, pero cualquier programa pesado puede empujar al sistema a usar el disco.",
            )
            .with_fix(FixKind::OpenTool {
                label: "Administrador de tareas".into(),
                target: "taskmgr".into(),
            }),
        );
    }

    if let Some(disk) = specs.system_disk() {
        let used = disk.used_ratio();
        if used > 0.90 {
            out.push(
                Finding::new(
                    "disco-critico",
                    Category::System,
                    Severity::High,
                    format!(
                        "El disco {} está casi lleno: {} libres",
                        disk.mount,
                        human_bytes(disk.free)
                    ),
                    "Con menos del 10% libre Windows no puede desfragmentar ni actualizar y el rendimiento cae en picada.",
                )
                .with_evidence(format!("Uso: {:.0}% de {}", used * 100.0, human_bytes(disk.total)))
                .with_fix(FixKind::OpenTool {
                    label: "Liberador de espacio".into(),
                    target: "cleanmgr".into(),
                }),
            );
        } else if used > 0.80 {
            out.push(
                Finding::new(
                    "disco-ajustado",
                    Category::System,
                    Severity::Medium,
                    format!(
                        "El disco {} está lleno en un {:.0}%",
                        disk.mount,
                        used * 100.0
                    ),
                    "Conviene liberar espacio antes de que afecte a las actualizaciones de Windows.",
                )
                .with_fix(FixKind::OpenTool {
                    label: "Liberador de espacio".into(),
                    target: "cleanmgr".into(),
                }),
            );
        }
    }

    if specs.uptime_secs > 14 * 86_400 {
        out.push(
            Finding::new(
                "uptime-alto",
                Category::System,
                Severity::Low,
                format!(
                    "Hace {} que no se reinicia",
                    human_duration(specs.uptime_secs)
                ),
                "Reiniciar libera memoria retenida y aplica actualizaciones pendientes.",
            )
            .with_evidence(format!(
                "Encendido desde hace {}",
                human_duration(specs.uptime_secs)
            )),
        );
    }

    if specs.os_name.contains("Windows 10") {
        out.push(
            Finding::new(
                "windows-10",
                Category::System,
                Severity::Medium,
                "Windows 10 ya no recibe actualizaciones de seguridad".to_string(),
                "El soporte terminó en octubre de 2025. Sin parches, cualquier falla conocida queda abierta.",
            )
            .with_evidence(specs.os_name.clone()),
        );
    }

    out
}

// ---------------------------------------------------------------------------
// Procesos
// ---------------------------------------------------------------------------

fn process_rules(scan: &ScanResult) -> Vec<Finding> {
    let mut out = Vec::new();

    for proc in &scan.processes {
        if proc.pid == std::process::id() {
            continue;
        }
        let lower = proc.name.to_ascii_lowercase();

        if !is_protected(&lower) && proc.memory > RAM_HIGH_BYTES {
            out.push(
                Finding::new(
                    format!("mem-{}", proc.pid),
                    Category::Processes,
                    Severity::High,
                    format!(
                        "{} está consumiendo {} de RAM",
                        proc.name,
                        human_bytes(proc.memory)
                    ),
                    "Un proceso que retiene más de 1,5 GB suele tener una fuga de memoria o estar mal cerrado.",
                )
                .with_evidence(process_evidence(proc))
                .with_fix(FixKind::KillProcess {
                    pid: proc.pid,
                    name: proc.name.clone(),
                }),
            );
        }

        if !is_protected(&lower) && proc.cpu > CPU_HIGH_PCT {
            out.push(
                Finding::new(
                    format!("cpu-{}", proc.pid),
                    Category::Processes,
                    Severity::High,
                    format!("{} está usando {:.0}% de CPU", proc.name, proc.cpu),
                    "Mientras este proceso trabaja, el resto del equipo compite por el procesador.",
                )
                .with_evidence(process_evidence(proc))
                .with_fix(FixKind::KillProcess {
                    pid: proc.pid,
                    name: proc.name.clone(),
                }),
            );
        }
    }

    // Procesos repetidos del mismo ejecutable.
    let mut counts: HashMap<String, Vec<u32>> = HashMap::new();
    for proc in &scan.processes {
        if proc.pid == std::process::id() {
            continue;
        }
        counts
            .entry(proc.name.to_ascii_lowercase())
            .or_default()
            .push(proc.pid);
    }
    for (name, pids) in counts {
        if pids.len() >= 4 && !is_protected(&name) && !is_browser_helper(&name) {
            out.push(
                Finding::new(
                    format!("dup-{name}"),
                    Category::Processes,
                    Severity::Medium,
                    format!("{name} tiene {} instancias abiertas", pids.len()),
                    "Las copias de más consumen RAM y CPU sin que las estés usando.",
                )
                .with_evidence(format!("PIDs: {:?}", pids)),
            );
        }
    }

    if scan.processes.len() > PROCESS_LIMIT {
        out.push(
            Finding::new(
                "demasiados-procesos",
                Category::Processes,
                Severity::Low,
                format!("Hay {} procesos corriendo", scan.processes.len()),
                "Cada proceso reserva memoria. Cerrar lo que no usás deja aire para lo que sí.",
            )
            .with_evidence(format!("Límite recomendado: {PROCESS_LIMIT}")),
        );
    }

    out
}

// ---------------------------------------------------------------------------
// Arranque
// ---------------------------------------------------------------------------

fn startup_rules(scan: &ScanResult) -> Vec<Finding> {
    let mut out = Vec::new();

    if scan.startup.len() > STARTUP_LIMIT {
        out.push(
            Finding::new(
                "arranque-cargado",
                Category::Startup,
                Severity::Medium,
                format!(
                    "{} programas arrancan solos con Windows",
                    scan.startup.len()
                ),
                "Cada uno retrasa el inicio y deja un proceso vivo para siempre.",
            )
            .with_evidence(format!("Recomendado: hasta {STARTUP_LIMIT}")),
        );
    }

    for entry in &scan.startup {
        let cmd = entry.command.to_ascii_lowercase();
        let risky = ["\\temp\\", "\\downloads\\", "\\appdata\\local\\temp\\"]
            .iter()
            .any(|needle| cmd.contains(needle));

        if risky {
            let fix = if entry.source == "Registro" {
                Some(FixKind::DisableStartup {
                    hive: entry.hive.clone(),
                    key: entry.key.clone(),
                    value: entry.name.clone(),
                })
            } else {
                None
            };

            let mut finding = Finding::new(
                format!("arranque-{}", entry.name),
                Category::Security,
                Severity::High,
                format!("«{}» arranca desde una carpeta temporal", entry.name),
                "Los programas legítimos se instalan en Program Files, no en Temp ni en Descargas.",
            )
            .with_evidence(entry.command.clone())
            .with_evidence(format!("Origen: {}", entry.source));

            if let Some(fix) = fix {
                finding = finding.with_fix(fix);
            }
            out.push(finding);
        }
    }

    out
}

// ---------------------------------------------------------------------------
// Programas
// ---------------------------------------------------------------------------

fn software_rules(scan: &ScanResult) -> Vec<Finding> {
    let mut out = Vec::new();

    for program in &scan.programs {
        let name = program.name.to_ascii_lowercase();
        let is_bloat = BLOATWARE.iter().any(|b| name.contains(b));
        if !is_bloat {
            continue;
        }

        let fix = program
            .uninstall
            .as_ref()
            .map(|cmd| FixKind::OpenUninstaller {
                name: program.name.clone(),
                command: cmd.clone(),
            });

        let mut finding = Finding::new(
            format!("bloat-{}", program.name),
            Category::Software,
            Severity::Medium,
            format!("«{}» es software de relleno", program.name),
            "Este tipo de programa suele agregar servicios en segundo plano, avisos y publicidad sin aportar nada.",
        )
        .with_evidence(format!("Versión: {}", empty_as(program.version.as_str(), "?")));

        if let Some(publisher) = Some(program.publisher.as_str()).filter(|p| !p.is_empty()) {
            finding = finding.with_evidence(format!("Editor: {publisher}"));
        }
        if let Some(fix) = fix {
            finding = finding.with_fix(fix);
        }
        out.push(finding);
    }

    let avs: Vec<&ProgramInfo> = scan
        .programs
        .iter()
        .filter(|p| {
            let n = p.name.to_ascii_lowercase();
            ANTIVIRUS.iter().any(|a| n.contains(a))
        })
        .collect();

    if avs.len() > 1 {
        out.push(
            Finding::new(
                "multi-antivirus",
                Category::Security,
                Severity::High,
                format!("Hay {} antivirus instalados a la vez", avs.len()),
                "Dos antivirus se pelean por los mismos archivos y hacen la PC mucho más lenta.",
            )
            .with_evidence(
                avs.iter()
                    .map(|p| p.name.clone())
                    .collect::<Vec<_>>()
                    .join(" · "),
            ),
        );
    }

    out
}

// ---------------------------------------------------------------------------
// Seguridad (señales en procesos)
// ---------------------------------------------------------------------------

fn security_rules(scan: &ScanResult) -> Vec<Finding> {
    let mut out = Vec::new();

    for proc in &scan.processes {
        let lower = proc.name.to_ascii_lowercase();
        if is_protected(&lower) || proc.pid == std::process::id() {
            continue;
        }

        if proc.runs_from_suspicious_path() {
            out.push(
                Finding::new(
                    format!("ruta-{}", proc.pid),
                    Category::Security,
                    Severity::High,
                    format!("{} se ejecuta desde una carpeta temporal", proc.name),
                    "Es el patrón más común de un programa no deseado: se copia a Temp y se ejecuta desde ahí.",
                )
                .with_evidence(process_evidence(proc))
                .with_fix(FixKind::KillProcess {
                    pid: proc.pid,
                    name: proc.name.clone(),
                }),
            );
        }

        if proc.signature == SignatureStatus::Unsigned && proc.outside_program_dirs() {
            out.push(
                Finding::new(
                    format!("sinfirma-{}", proc.pid),
                    Category::Security,
                    Severity::High,
                    format!("{} no tiene firma digital", proc.name),
                    "El software de escritorio serio va firmado. Un ejecutable sin firma fuera de Program Files es sospechoso.",
                )
                .with_evidence(process_evidence(proc)),
            );
        }

        if looks_like_system_process(&lower) {
            out.push(
                Finding::new(
                    format!("suplantacion-{}", proc.pid),
                    Category::Security,
                    Severity::Critical,
                    format!("«{}» imita a un proceso de Windows", proc.name),
                    "El nombre se parece al de un proceso legítimo del sistema. Es una técnica clásica para pasar desapercibido.",
                )
                .with_evidence(process_evidence(proc))
                .with_fix(FixKind::KillProcess {
                    pid: proc.pid,
                    name: proc.name.clone(),
                }),
            );
        }
    }

    out
}

// ---------------------------------------------------------------------------
// Utilidades
// ---------------------------------------------------------------------------

fn process_evidence(proc: &ProcInfo) -> String {
    let path = proc
        .path
        .as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "(ruta no accesible)".to_string());
    format!("PID {} · {}", proc.pid, path)
}

fn empty_as(value: &str, fallback: &str) -> String {
    if value.is_empty() {
        fallback.to_string()
    } else {
        value.to_string()
    }
}

pub fn is_protected(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    let stem = lower.strip_suffix(".exe").unwrap_or(&lower);
    PROTECTED.contains(&stem)
}

/// Ayudantes de navegador: decenas de procesos con el mismo nombre es normal.
fn is_browser_helper(name: &str) -> bool {
    [
        "chrome",
        "msedge",
        "firefox",
        "brave",
        "opera",
        "vivaldi",
        "msedgewebview2",
        "runtimebroker",
        "svchost",
        "dllhost",
    ]
    .iter()
    .any(|b| name.contains(b))
}

/// ¿El nombre imita a un proceso del sistema? Compara con sustituciones
/// típicas (0→o, 1→l, 3→e, 5→s) y con distancia de edición 1.
pub fn looks_like_system_process(name: &str) -> bool {
    let stem = name.trim_end_matches(".exe");
    if SYSTEM_LOOKALIKES.contains(&stem) {
        return false;
    }

    let normalized: String = stem
        .chars()
        .map(|c| match c {
            '0' => 'o',
            '1' => 'l',
            '3' => 'e',
            '5' => 's',
            other => other,
        })
        .collect();

    if SYSTEM_LOOKALIKES.contains(&normalized.as_str()) {
        return true;
    }

    SYSTEM_LOOKALIKES
        .iter()
        .any(|known| edit_distance(&normalized, known) == 1 && stem.len() >= 4)
}

/// Distancia de edición con transposiciones adyacentes (Damerau-Levenshtein,
/// variante OSA), O(n·m) con tres filas.
///
/// La transposición importa: `scvhost` es `svchost` con dos letras cambiadas
/// de lugar. Levenshtein clásico lo cuenta como 2 y lo deja pasar; acá cuenta
/// como 1 y se detecta como suplantación.
pub fn edit_distance(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    if a.is_empty() {
        return b.len();
    }
    if b.is_empty() {
        return a.len();
    }

    let mut prevprev = vec![0usize; b.len() + 1]; // fila i-2
    let mut prev: Vec<usize> = (0..=b.len()).collect(); // fila i-1
    let mut cur = vec![0usize; b.len() + 1]; // fila i

    for i in 1..=a.len() {
        cur[0] = i;
        for j in 1..=b.len() {
            let cost = usize::from(a[i - 1] != b[j - 1]);
            cur[j] = (prev[j] + 1).min(cur[j - 1] + 1).min(prev[j - 1] + cost);
            if i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1] {
                cur[j] = cur[j].min(prevprev[j - 2] + 1);
            }
        }
        std::mem::swap(&mut prevprev, &mut prev);
        std::mem::swap(&mut prev, &mut cur);
    }
    prev[b.len()]
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn proc(
        name: &str,
        pid: u32,
        mem: u64,
        cpu: f32,
        path: &str,
        sig: SignatureStatus,
    ) -> ProcInfo {
        ProcInfo {
            pid,
            name: name.to_string(),
            cpu,
            memory: mem,
            path: Some(PathBuf::from(path)),
            parent: None,
            signature: sig,
        }
    }

    fn scan_with(procs: Vec<ProcInfo>) -> ScanResult {
        ScanResult {
            specs: Specs {
                cpu_brand: "Test CPU".into(),
                cpu_cores: 4,
                ram_total: 16 * 1024 * 1024 * 1024,
                ram_used: 4 * 1024 * 1024 * 1024,
                os_name: "Windows 11 Pro".into(),
                ..Default::default()
            },
            processes: procs,
            ..Default::default()
        }
    }

    #[test]
    fn healthy_machine_has_no_findings() {
        let scan = scan_with(vec![proc(
            "app.exe",
            100,
            100 * 1024 * 1024,
            1.0,
            r"C:\Program Files\App\app.exe",
            SignatureStatus::Signed,
        )]);
        assert!(analyze(&scan).is_empty());
    }

    #[test]
    fn high_memory_process_is_flagged() {
        let scan = scan_with(vec![proc(
            "hog.exe",
            10,
            3 * 1024 * 1024 * 1024,
            0.0,
            r"C:\Program Files\Hog\hog.exe",
            SignatureStatus::Signed,
        )]);
        let findings = analyze(&scan);
        assert!(findings.iter().any(|f| f.id == "mem-10"));
    }

    #[test]
    fn protected_processes_are_never_offered_for_kill() {
        let scan = scan_with(vec![proc(
            "svchost.exe",
            10,
            3 * 1024 * 1024 * 1024,
            90.0,
            r"C:\Windows\System32\svchost.exe",
            SignatureStatus::Signed,
        )]);
        assert!(analyze(&scan).is_empty());
    }

    #[test]
    fn process_from_temp_is_security_finding() {
        let scan = scan_with(vec![proc(
            "updater.exe",
            20,
            10 * 1024 * 1024,
            0.0,
            r"C:\Users\a\AppData\Local\Temp\updater.exe",
            SignatureStatus::Unsigned,
        )]);
        let findings = analyze(&scan);
        assert!(
            findings
                .iter()
                .any(|f| f.category == Category::Security && f.severity == Severity::High)
        );
        assert!(findings.iter().any(|f| f.id == "ruta-20"));
    }

    #[test]
    fn unsigned_binary_outside_program_files_is_flagged() {
        let scan = scan_with(vec![proc(
            "tool.exe",
            30,
            10 * 1024 * 1024,
            0.0,
            r"C:\Users\a\Desktop\tool.exe",
            SignatureStatus::Unsigned,
        )]);
        assert!(analyze(&scan).iter().any(|f| f.id == "sinfirma-30"));
    }

    #[test]
    fn signed_binary_outside_program_files_is_not_flagged() {
        let scan = scan_with(vec![proc(
            "tool.exe",
            31,
            10 * 1024 * 1024,
            0.0,
            r"C:\Users\a\Desktop\tool.exe",
            SignatureStatus::Signed,
        )]);
        assert!(!analyze(&scan).iter().any(|f| f.id == "sinfirma-31"));
    }

    #[test]
    fn lookalike_names_are_detected() {
        assert!(looks_like_system_process("svch0st.exe"));
        assert!(looks_like_system_process("scvhost.exe"));
        assert!(looks_like_system_process("lsasss.exe"));
        assert!(!looks_like_system_process("svchost.exe"));
        assert!(!looks_like_system_process("chrome.exe"));
    }

    #[test]
    fn lookalike_produces_critical_finding() {
        let scan = scan_with(vec![proc(
            "svch0st.exe",
            40,
            10 * 1024 * 1024,
            0.0,
            r"C:\Users\a\AppData\Roaming\svch0st.exe",
            SignatureStatus::Unsigned,
        )]);
        let findings = analyze(&scan);
        assert!(
            findings
                .iter()
                .any(|f| f.id == "suplantacion-40" && f.severity == Severity::Critical)
        );
    }

    #[test]
    fn bloatware_gets_uninstaller_fix() {
        let mut scan = scan_with(vec![]);
        scan.programs.push(ProgramInfo {
            name: "McAfee WebAdvisor".into(),
            version: "1.0".into(),
            publisher: "McAfee".into(),
            uninstall: Some(r"MsiExec.exe /X{ABC}".into()),
            ..Default::default()
        });
        let findings = analyze(&scan);
        let bloat = findings
            .iter()
            .find(|f| f.id.starts_with("bloat-"))
            .unwrap();
        assert!(matches!(bloat.fix, Some(FixKind::OpenUninstaller { .. })));
    }

    #[test]
    fn two_antivirus_are_reported() {
        let mut scan = scan_with(vec![]);
        for name in ["Avast Free Antivirus", "Norton Security"] {
            scan.programs.push(ProgramInfo {
                name: name.into(),
                ..Default::default()
            });
        }
        assert!(analyze(&scan).iter().any(|f| f.id == "multi-antivirus"));
    }

    #[test]
    fn low_disk_is_flagged() {
        let mut scan = scan_with(vec![]);
        scan.specs.disks = vec![DiskInfo {
            mount: "C:\\".into(),
            filesystem: "NTFS".into(),
            total: 500 * 1024 * 1024 * 1024,
            free: 20 * 1024 * 1024 * 1024,
        }];
        assert!(analyze(&scan).iter().any(|f| f.id == "disco-critico"));
    }

    #[test]
    fn full_ram_is_flagged() {
        let mut scan = scan_with(vec![]);
        scan.specs.ram_used = 15 * 1024 * 1024 * 1024;
        assert!(analyze(&scan).iter().any(|f| f.id == "ram-critica"));
    }

    #[test]
    fn findings_are_sorted_by_severity() {
        let mut scan = scan_with(vec![proc(
            "svch0st.exe",
            40,
            10 * 1024 * 1024,
            0.0,
            r"C:\Users\a\AppData\Roaming\svch0st.exe",
            SignatureStatus::Unsigned,
        )]);
        scan.specs.uptime_secs = 30 * 86_400;
        let findings = analyze(&scan);
        let severities: Vec<_> = findings.iter().map(|f| f.severity).collect();
        let mut sorted = severities.clone();
        sorted.sort_by(|a, b| b.cmp(a));
        assert_eq!(severities, sorted);
    }

    #[test]
    fn edit_distance_basics() {
        assert_eq!(edit_distance("", "abc"), 3);
        assert_eq!(edit_distance("abc", ""), 3);
        assert_eq!(edit_distance("abc", "abc"), 0);
        assert_eq!(edit_distance("abc", "abd"), 1);
        assert_eq!(edit_distance("kitten", "sitting"), 3);
    }

    #[test]
    fn adjacent_transpositions_count_as_one_edit() {
        assert_eq!(edit_distance("scvhost", "svchost"), 1);
        assert_eq!(edit_distance("abcdef", "abdcef"), 1);
    }

    #[test]
    fn protected_names_ignore_exe_extension() {
        assert!(is_protected("svchost.exe"));
        assert!(is_protected("SVCHOST.EXE"));
        assert!(!is_protected("svchostx.exe"));
    }
}
