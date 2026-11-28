//! Tipos compartidos por todo el programa.
//!
//! Todo lo que se muestra, se puntúa o se exporta pasa por acá. Los tipos son
//! `Serialize` para poder volcar el resultado a `report.json` sin duplicar
//! estructuras.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

// ---------------------------------------------------------------------------
// Hallazgos
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    /// Cuánto resta al puntaje de 100.
    pub fn weight(self) -> u32 {
        match self {
            Severity::Low => 2,
            Severity::Medium => 5,
            Severity::High => 12,
            Severity::Critical => 25,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Severity::Low => "baja",
            Severity::Medium => "media",
            Severity::High => "alta",
            Severity::Critical => "crítica",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Category {
    System,
    Processes,
    Startup,
    Software,
    Security,
}

impl Category {
    pub fn label(self) -> &'static str {
        match self {
            Category::System => "Sistema",
            Category::Processes => "Procesos",
            Category::Startup => "Arranque",
            Category::Software => "Programas",
            Category::Security => "Seguridad",
        }
    }

    pub const ALL: [Category; 5] = [
        Category::System,
        Category::Processes,
        Category::Startup,
        Category::Software,
        Category::Security,
    ];
}

/// Acción concreta y segura que el usuario puede aplicar sobre un hallazgo.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FixKind {
    /// Terminar un proceso que está consumiendo recursos.
    KillProcess { pid: u32, name: String },
    /// Quitar una entrada de arranque (con respaldo previo del valor).
    DisableStartup {
        hive: String,
        key: String,
        value: String,
    },
    /// Abrir el desinstalador que declara el propio programa.
    OpenUninstaller { name: String, command: String },
    /// Abrir una herramienta de Windows (limpieza, configuración, etc.).
    OpenTool { label: String, target: String },
}

impl FixKind {
    /// Texto corto para la columna "Acción".
    pub fn action_label(&self) -> String {
        match self {
            FixKind::KillProcess { name, .. } => format!("Terminar {name}"),
            FixKind::DisableStartup { value, .. } => format!("Desactivar «{value}»"),
            FixKind::OpenUninstaller { name, .. } => format!("Desinstalar {name}"),
            FixKind::OpenTool { label, .. } => format!("Abrir {label}"),
        }
    }

    /// Frase de confirmación que se le muestra al usuario.
    pub fn confirm_text(&self) -> String {
        match self {
            FixKind::KillProcess { pid, name } => format!(
                "Se va a terminar el proceso «{name}» (PID {pid}).\n\
                 Si el programa tenía cambios sin guardar, se pierden."
            ),
            FixKind::DisableStartup { value, .. } => format!(
                "Se va a quitar «{value}» del arranque automático.\n\
                 Se guarda un respaldo para poder revertirlo. El programa sigue instalado."
            ),
            FixKind::OpenUninstaller { name, .. } => format!(
                "Se va a abrir el desinstalador de «{name}».\n\
                 Vos elegís si desinstalarlo o cancelar."
            ),
            FixKind::OpenTool { label, .. } => {
                format!("Se va a abrir «{label}» de Windows. No se cambia nada automáticamente.")
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub category: Category,
    pub severity: Severity,
    pub title: String,
    pub detail: String,
    pub evidence: Vec<String>,
    pub fix: Option<FixKind>,
}

impl Finding {
    pub fn new(
        id: impl Into<String>,
        category: Category,
        severity: Severity,
        title: impl Into<String>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            id: id.into(),
            category,
            severity,
            title: title.into(),
            detail: detail.into(),
            evidence: Vec::new(),
            fix: None,
        }
    }

    pub fn with_evidence(mut self, evidence: impl Into<String>) -> Self {
        self.evidence.push(evidence.into());
        self
    }

    pub fn with_fix(mut self, fix: FixKind) -> Self {
        self.fix = Some(fix);
        self
    }
}

// ---------------------------------------------------------------------------
// Datos del equipo
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DiskInfo {
    pub mount: String,
    pub filesystem: String,
    pub total: u64,
    pub free: u64,
}

impl DiskInfo {
    pub fn used_ratio(&self) -> f64 {
        if self.total == 0 {
            return 0.0;
        }
        1.0 - (self.free as f64 / self.total as f64)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Specs {
    pub hostname: String,
    pub cpu_brand: String,
    pub cpu_cores: usize,
    pub ram_total: u64,
    pub ram_used: u64,
    pub os_name: String,
    pub os_version: String,
    pub kernel: String,
    pub gpu: String,
    pub uptime_secs: u64,
    pub disks: Vec<DiskInfo>,
    pub is_admin: bool,
}

impl Specs {
    pub fn ram_free(&self) -> u64 {
        self.ram_total.saturating_sub(self.ram_used)
    }

    pub fn ram_used_ratio(&self) -> f64 {
        if self.ram_total == 0 {
            return 0.0;
        }
        self.ram_used as f64 / self.ram_total as f64
    }

    /// Disco donde vive Windows (normalmente `C:\`).
    pub fn system_disk(&self) -> Option<&DiskInfo> {
        self.disks
            .iter()
            .find(|d| d.mount.to_ascii_uppercase().starts_with("C:"))
            .or_else(|| self.disks.first())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SignatureStatus {
    /// El archivo tiene tabla de certificados Authenticode.
    Signed,
    /// Firmado mediante un catálogo de Windows (los binarios del sistema no
    /// llevan el certificado incrustado, pero `Get-AuthenticodeSignature`
    /// los valida igual).
    Catalog,
    /// Ejecutable válido sin firma.
    Unsigned,
    /// No es un ejecutable PE (script, acceso directo, etc.).
    NotApplicable,
    /// No se pudo leer el archivo.
    Unknown,
}

impl SignatureStatus {
    pub fn label(self) -> &'static str {
        match self {
            SignatureStatus::Signed => "firmado",
            SignatureStatus::Catalog => "catálogo",
            SignatureStatus::Unsigned => "SIN FIRMA",
            SignatureStatus::NotApplicable => "n/d",
            SignatureStatus::Unknown => "?",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcInfo {
    pub pid: u32,
    pub name: String,
    /// Porcentaje de un núcleo. Puede superar 100 en equipos multinúcleo.
    pub cpu: f32,
    pub memory: u64,
    pub path: Option<PathBuf>,
    pub parent: Option<u32>,
    pub signature: SignatureStatus,
}

impl ProcInfo {
    /// Rutas desde donde un programa legítimo casi nunca se ejecuta.
    pub fn runs_from_suspicious_path(&self) -> bool {
        let Some(path) = &self.path else {
            return false;
        };
        let p = path.to_string_lossy().to_ascii_lowercase();
        ["\\temp\\", "\\tmp\\", "\\downloads\\", "\\recycle"]
            .iter()
            .any(|needle| p.contains(needle))
    }

    /// ¿Está fuera de las carpetas donde viven los programas instalados?
    pub fn outside_program_dirs(&self) -> bool {
        let Some(path) = &self.path else {
            return false;
        };
        let p = path.to_string_lossy().to_ascii_lowercase();
        ![
            "\\program files",
            "\\program files (x86)",
            "\\windows\\",
            "\\programdata\\",
        ]
        .iter()
        .any(|needle| p.contains(needle))
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProgramInfo {
    pub name: String,
    pub version: String,
    pub publisher: String,
    pub uninstall: Option<String>,
    pub install_location: Option<String>,
    pub size_kb: Option<u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StartupEntry {
    pub name: String,
    pub command: String,
    /// "Registro" o "Carpeta de inicio".
    pub source: String,
    /// Hive del registro, vacío si viene de una carpeta.
    pub hive: String,
    pub key: String,
    pub enabled: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServiceInfo {
    pub name: String,
    pub display: String,
    pub image_path: String,
    pub start_mode: String,
    pub is_microsoft: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScanResult {
    pub specs: Specs,
    pub processes: Vec<ProcInfo>,
    pub programs: Vec<ProgramInfo>,
    pub startup: Vec<StartupEntry>,
    pub services: Vec<ServiceInfo>,
    pub warnings: Vec<String>,
}

// ---------------------------------------------------------------------------
// Puntaje
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CategoryScore {
    pub category: Category,
    pub score: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Score {
    pub total: u32,
    pub by_category: Vec<CategoryScore>,
}

impl Score {
    pub fn of(&self, category: Category) -> u32 {
        self.by_category
            .iter()
            .find(|c| c.category == category)
            .map(|c| c.score)
            .unwrap_or(100)
    }

    pub fn grade(&self) -> &'static str {
        match self.total {
            90..=100 => "Excelente",
            75..=89 => "Buena",
            55..=74 => "Mejorable",
            35..=54 => "Mala",
            _ => "Crítica",
        }
    }
}

// ---------------------------------------------------------------------------
// Formato para humanos
// ---------------------------------------------------------------------------

pub fn human_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

pub fn human_duration(secs: u64) -> String {
    let days = secs / 86_400;
    let hours = (secs % 86_400) / 3_600;
    if days > 0 {
        format!("{days} d {hours} h")
    } else {
        format!("{hours} h")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bytes_are_formatted_in_binary_units() {
        assert_eq!(human_bytes(512), "512 B");
        assert_eq!(human_bytes(1024), "1.0 KB");
        assert_eq!(human_bytes(1024 * 1024 * 3 / 2), "1.5 MB");
        assert_eq!(human_bytes(12 * 1024 * 1024 * 1024), "12.0 GB");
    }

    #[test]
    fn durations_switch_to_days() {
        assert_eq!(human_duration(3_600), "1 h");
        assert_eq!(human_duration(90_000), "1 d 1 h");
    }

    #[test]
    fn severity_weights_are_ordered() {
        assert!(Severity::Critical.weight() > Severity::High.weight());
        assert!(Severity::High.weight() > Severity::Medium.weight());
        assert!(Severity::Medium.weight() > Severity::Low.weight());
    }

    #[test]
    fn suspicious_paths_are_detected_case_insensitively() {
        let mut p = ProcInfo {
            pid: 1,
            name: "x".into(),
            cpu: 0.0,
            memory: 0,
            path: Some(PathBuf::from(r"C:\Users\a\AppData\Local\Temp\evil.exe")),
            parent: None,
            signature: SignatureStatus::Unsigned,
        };
        assert!(p.runs_from_suspicious_path());
        assert!(p.outside_program_dirs());

        p.path = Some(PathBuf::from(r"C:\Program Files\App\app.exe"));
        assert!(!p.runs_from_suspicious_path());
        assert!(!p.outside_program_dirs());
    }
}
