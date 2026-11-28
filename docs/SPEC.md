# Spec: pcbench

Herramienta de diagnóstico de rendimiento para Windows, en Rust, con interfaz de
terminal (TUI). Escanea el equipo, detecta problemas (procesos de relleno,
duplicados, sospechosos, arranque cargado, disco lleno) y devuelve un **puntaje de
salud** con una lista priorizada de arreglos. Los arreglos seguros se aplican uno
por uno, con confirmación explícita.

---

## Objetivo

**Usuario:** el dueño de la PC (uso personal, Windows 11, sin conocimientos técnicos).

**Problema:** la PC se siente lenta y no hay forma simple de saber *qué* lo causa.

**Resultado esperado:** ejecutar `pcbench`, ver en 5 segundos un puntaje, las
especificaciones del equipo y el top de problemas ordenados por impacto, y poder
aplicar arreglos seguros sin riesgo.

**Criterio de éxito:** el usuario abre la TUI, entiende qué está mal sin leer
documentación, aplica al menos un arreglo y el sistema sigue funcionando.

**No es:** un antivirus. No usa firmas de malware ni heurísticas de comportamiento
avanzadas. Detecta *señales de riesgo* (sin firma, ruta anómala, nombre que imita
procesos del sistema) y las reporta como sospechas, nunca como certezas.

---

## Mapa de capacidades

| id            | Responsabilidad                                              | Depende de |
|---------------|--------------------------------------------------------------|------------|
| `scan-core`   | Modelo de datos, specs del equipo, versión de Windows        | —          |
| `scan-procs`  | Procesos: CPU, RAM, ruta, padre, firma, duplicados           | `scan-core`|
| `scan-software`| Programas instalados y versiones, arranque, servicios       | `scan-core`|
| `rules`       | Motor de hallazgos + puntaje por categoría                   | todos los scan |
| `tui`         | Pantallas, navegación, orden, detalle de hallazgo            | `rules`    |
| `fixes`       | Arreglos seguros con confirmación                            | `tui`      |
| `report`      | Exportar `report.html` y `report.json`                       | `rules`    |

**Orden de construcción:** `scan-core` → `scan-procs` + `scan-software` (paralelo)
→ `rules` → `tui` → `fixes` → `report`.

---

## Stack técnico

Rust stable (edición 2021), binario `pcbench.exe`. Dependencias (versiones exactas
fijadas en `Cargo.toml` al crear el proyecto):

| crate        | Uso                                                        |
|--------------|------------------------------------------------------------|
| `ratatui`    | Render de la TUI                                           |
| `crossterm`  | Backend de terminal, eventos de teclado                    |
| `sysinfo`    | CPU, RAM, discos, procesos, versión de OS                  |
| `winreg`     | Registro: programas instalados, entradas de arranque, servicios |
| `windows`    | `WinVerifyTrust` (firma Authenticode) y datos de versión de archivo |
| `serde` + `serde_json` | Export JSON                                      |
| `anyhow`     | Manejo de errores                                          |
| `chrono`     | Fechas del reporte                                         |

Sin red, sin telemetría, sin instalador. Un solo `.exe`.

---

## Comandos

```
Build:   cargo build --release
Run:     cargo run --release
Test:    cargo test
Lint:    cargo clippy --all-targets -- -D warnings
Format:  cargo fmt --check
Report:  pcbench --export           (genera report.html + report.json sin abrir TUI)
```

---

## Estructura del proyecto

```
pcbench/
├── Cargo.toml
├── docs/
│   └── SPEC.md              ← este documento
├── tasks/
│   ├── plan.md              ← plan técnico (fase 2)
│   └── todo.md              ← lista de tareas (fase 3)
└── src/
    ├── main.rs              ← entrada, flags, arranque de TUI
    ├── model.rs             ← Finding, Severity, Category, Score, ScanResult
    ├── scan/
    │   ├── mod.rs
    │   ├── specs.rs         ← CPU, RAM, GPU, discos, OS, uptime
    │   ├── processes.rs     ← procesos + duplicados + ruta/padre
    │   ├── software.rs      ← programas instalados, versiones, arranque, servicios
    │   └── signature.rs     ← verificación Authenticode + publisher
    ├── rules.rs             ← heurísticas puras: ScanResult -> Vec<Finding>
    ├── score.rs             ← puntaje 0–100 por categoría y global
    ├── fixes.rs             ← acciones seguras + confirmación
    ├── report.rs            ← HTML + JSON
    └── ui/
        ├── mod.rs
        ├── app.rs           ← estado, pantalla activa, teclas
        └── screens.rs       ← dashboard, procesos, programas, arranque, arreglos
```

---

## Estilo de código

- Errores con `anyhow::Result`; nunca `unwrap()` en rutas de datos del sistema
  (sí en tests).
- Funciones de escaneo **puras** donde sea posible: reciben datos crudos, devuelven
  `Vec<Finding>`. Eso es lo que se testea.
- Textos de cara al usuario **en español**, sin jerga.
- Cada hallazgo lleva una explicación de *por qué* importa y *qué* hacer.

```rust
/// Un proceso consume mucha RAM de forma sostenida.
pub fn high_memory(proc: &ProcInfo, limit_bytes: u64) -> Option<Finding> {
    if proc.memory_bytes < limit_bytes {
        return None;
    }
    Some(Finding {
        id: format!("mem-{}", proc.pid),
        category: Category::Processes,
        severity: Severity::High,
        title: format!("{} está usando {} de RAM", proc.name, human_bytes(proc.memory_bytes)),
        detail: "Un proceso que crece sin límite suele indicar una fuga de memoria.".into(),
        evidence: vec![format!("PID {} · {}", proc.pid, proc.path.display())],
        fix: Some(FixKind::KillProcess(proc.pid)),
    })
}
```

---

## Estrategia de tests

- **Unitarios (`#[test]` en el mismo archivo):** toda la lógica de `rules`,
  `score`, parsers de registro y formateo (`human_bytes`, duración, porcentajes).
  Es el 80% del valor y no necesita Windows real.
- **Fixtures:** `ScanResult` armados a mano (JSON en `tests/fixtures/`) que
  representan PC sana, PC con bloatware, PC con proceso sospechoso. Se verifica el
  puntaje y el orden de hallazgos.
- **Integración:** un test que corre el escaneo real en la máquina y solo valida
  invariantes (no panickea, puntaje 0–100, specs no vacías).
- **TUI:** sin tests automáticos; *smoke test* manual documentado en `tasks/todo.md`
  (abrir, navegar todas las pantallas, redimensionar, salir con `q`).
- **Cobertura:** no se exige porcentaje numérico; sí que `rules` y `score` tengan
  un test por regla y por borde (0 hallazgos, todos críticos, puntaje nunca < 0).

---

## Límites

**Siempre:**
- `cargo test` + `cargo clippy -D warnings` antes de dar una tarea por terminada.
- Toda acción que modifique el sistema pide confirmación explícita en pantalla.
- El escaneo es de solo lectura.
- Si falta permiso de administrador, se avisa en la TUI y se sigue con lo que se pueda.

**Preguntar antes:**
- Agregar una dependencia nueva.
- Agregar un tipo de arreglo que no sea matar proceso / desactivar entrada de arranque / abrir desinstalador.
- Cambiar el modelo de puntaje.

**Nunca:**
- Borrar archivos o carpetas.
- Modificar el registro sin crear respaldo previo del valor tocado.
- Desactivar servicios de Windows.
- Matar procesos sin confirmación, o procesos del sistema (`System`, `csrss`, `wininit`, `services`, `lsass`, `smss`).
- Enviar datos a la red.

---

## Criterios de éxito

1. `cargo build --release` produce `pcbench.exe` sin warnings de clippy.
2. La TUI abre en < 3 s y muestra: puntaje, specs (CPU, RAM, disco, Windows), y top 5 problemas.
3. Se navega con flechas entre 5 pantallas (Dashboard, Procesos, Programas, Arranque, Arreglos) y se sale con `q`.
4. En una PC con un proceso sospechoso simulado (ejecutable en `%TEMP%` sin firma) aparece como hallazgo de severidad alta.
5. El puntaje baja de forma monótona al agregar hallazgos y nunca sale de 0–100 (verificado por test).
6. Aplicar "terminar proceso" pide confirmación, funciona, y el proceso desaparece de la lista tras reescanear.
7. `pcbench --export` genera `report.html` válido y `report.json` con el mismo contenido.
8. Los 8 criterios anteriores están cubiertos por tests automáticos o por el smoke test documentado.

---

## Supuestos (corregir si alguno está mal)

1. Solo Windows 10/11 x64. No Linux/macOS.
2. Se ejecuta sin admin la mayor parte del tiempo; con admin mejora la cobertura.
3. "Malicioso" = heurística de señales, no detección real. Se comunica así en la UI.
4. El reporte HTML se abre en el navegador por defecto; no hay visor embebido.
5. No hay auto-actualización ni base de datos de firmas.

## Preguntas abiertas

Ninguna bloqueante. Si aparece, se anota acá antes de implementar.
