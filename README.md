# pcbench

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**pcbench** es un diagnóstico de rendimiento para **Windows 10/11 (x64)** escrito en Rust, con una interfaz de terminal (TUI) interactiva.

Escanea el equipo, detecta qué puede estar frenando la PC y devuelve un **puntaje de salud (0–100)** con los problemas ordenados por impacto. Incluye arreglos seguros que se aplican desde la propia interfaz, **siempre con confirmación explícita**.

No es un antivirus. No reemplaza al sentido común ni a un producto de seguridad real: reporta señales de riesgo, nunca certezas.

> **Nota:** La interfaz y la documentación están en español.

---

## Instalación

### Opción A: binario portable (recomendado)

1. Descargá `pcbench-0.1.0-win-x64.zip` desde la sección [Releases](https://github.com/juancaylai/pcbench/releases).
2. Extraelo en cualquier carpeta (por ejemplo `C:\Herramientas\pcbench`).
3. Ejecutá `pcbench.exe`.

No requiere instalación, no escribe en `Program Files` y **no necesita DLLs adicionales**: solo las DLLs del propio Windows. Funciona en Windows 10 y 11 de 64 bits. Se recomienda Windows Terminal para una mejor experiencia, pero funciona en `cmd.exe` y PowerShell.

### Opción B: compilar desde el código

Necesitás:

- [Rust](https://rustup.rs/) (edición 2024; se usa `stable-x86_64-pc-windows-gnu`).
- Git.
- Opcionalmente, Visual Studio Build Tools si querés usar el target MSVC.

```powershell
git clone https://github.com/juancaylai/pcbench.git
cd pcbench
.\setup-toolchain.ps1   # una sola vez: baja MinGW-w64 (dlltool) a .tools
.\build.ps1 -Release
```

El ejecutable queda en `target\release\pcbench.exe`.

**Notas de compilación:**

- El target GNU necesita `dlltool`. `setup-toolchain.ps1` descarga WinLibs a `.tools`. Si ya tenés Visual Studio, podés quitar `rust-toolchain.toml` y compilar con el target MSVC por defecto.
- Evitá rutas con espacios: el linker de MinGW puede fallar con rutas como `C:\Users\...\Mi Proyecto`.
- Para verificar el código:

```powershell
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

---

## Uso

```powershell
pcbench                 # interfaz interactiva
pcbench --export        # escanea y genera report.html + report.json
pcbench --no-tui        # imprime un resumen en consola
pcbench --help
```

El escaneo es de solo lectura. Los reportes se escriben en la carpeta actual.

### Teclas de la interfaz

| Tecla | Acción |
|---|---|
| `1`–`5` / `Tab` | cambiar de sección |
| `↑` `↓` / `j` `k` | mover la selección |
| `PgUp` `PgDn` | saltar 10 filas |
| `Enter` | aplicar el arreglo o ver el detalle |
| `r` | volver a escanear |
| `e` | exportar `report.html` y `report.json` |
| `?` | ayuda |
| `q` | salir |

### Pantallas

1. **Dashboard** — specs del equipo y puntaje por categoría.
2. **Procesos** — CPU, RAM, ruta, padre y firma; destaca duplicados y procesos sospechosos.
3. **Programas** — software instalado, versión, editor y desinstalador.
4. **Arranque** — entradas de inicio y servicios automáticos.
5. **Arreglos** — acciones seguras, con confirmación.

---

## Qué detecta

| Señal | Severidad |
|---|---|
| Proceso con nombre que imita uno de Windows (`svch0st.exe`) | crítica |
| Proceso ejecutándose desde `Temp`, `Downloads` o papelera | alta |
| Ejecutable sin firma digital fuera de `Program Files` | alta |
| Proceso usando más de 1,5 GB de RAM o más de 30 % de CPU | alta |
| RAM libre por debajo del 10 % | alta |
| Disco del sistema por encima del 90 % de uso | alta |
| Dos o más antivirus instalados a la vez | alta |
| Entrada de arranque que apunta a una carpeta temporal | alta |
| Software de relleno conocido (McAfee, Norton, WildTangent…) | media |
| Más de 15 programas en el arranque | media |
| Más de 4 instancias del mismo proceso | media |
| Windows 10 (sin soporte desde octubre de 2025) | media |
| Equipo sin reiniciar hace más de 14 días | baja |

Las reglas y el cálculo del puntaje son funciones puras sobre los datos del escaneo, con tests automatizados que no tocan el sistema real.

---

## Arreglos disponibles

Todos piden confirmación. Cualquier tecla que no sea `s` cancela la acción.

- **Terminar un proceso** que está consumiendo recursos.
- **Quitar una entrada de arranque**, guardando un respaldo en `%LOCALAPPDATA%\pcbench\backups\startup-backup.json`.
- **Abrir el desinstalador** de un programa de relleno (lo decide Windows, pcbench no borra nada).
- **Abrir herramientas de Windows** (Administrador de tareas, Liberador de espacio).

---

## Lo que NO hace

- No borra archivos.
- No desactiva servicios de Windows.
- No toca procesos del sistema (`svchost`, `lsass`, `csrss`, etc.).
- No modifica el registro salvo para quitar una entrada de arranque **con respaldo y confirmación**.
- No es un antivirus: detecta *señales*, no malware por firmas.
- No abre conexiones de red, no envía telemetría y no recopila datos: todo se procesa localmente.

---

## Estructura del código

```
src/
├── model.rs        tipos compartidos y formato humano
├── scan/           lectura del sistema (specs, procesos, registro, firma)
├── rules.rs        heurísticas puras → hallazgos
├── score.rs        puntaje 0–100 por categoría
├── fixes.rs        arreglos seguros con respaldo
├── report.rs       exportación HTML + JSON
└── ui/             interfaz ratatui
```

La especificación está en `docs/SPEC.md` y el plan de trabajo en `tasks/plan.md`.

---

## Dependencias

| Crate | Uso |
|---|---|
| `ratatui` 0.30 | interfaz de terminal |
| `crossterm` 0.29 | eventos de teclado y control de terminal |
| `sysinfo` 0.40 | CPU, RAM, discos y procesos |
| `winreg` 0.56 | lectura del registro de Windows |
| `serde` / `serde_json` | serialización de reportes y respaldos |
| `chrono` 0.4 | fechas de los reportes |
| `anyhow` 1.0 | manejo de errores |

No hay dependencias en tiempo de ejecución fuera del propio Windows.

---

## Licencia

[MIT](LICENSE). Uso libre, con la única condición de conservar el aviso de copyright.

**Advertencia:** este software se entrega "tal cual", sin garantía. Siempre verificá antes de aplicar un arreglo.
