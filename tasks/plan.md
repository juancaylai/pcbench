# Plan técnico — pcbench

## Arquitectura

```
main.rs ──> scan::run() ──> ScanResult ──> rules::analyze() ──> Vec<Finding>
                                              │
                                              └──> score::compute() ──> Score
                                                        │
                          ┌─────────────────────────────┼──────────────────────┐
                          ▼                             ▼                      ▼
                       ui::run()                   report::write_html()   report::write_json()
                          │
                          └──> fixes::apply()  (sólo con confirmación)
```

Flujo de datos en una sola dirección. `ScanResult` es inmutable una vez
producido: las reglas no lo modifican, sólo lo leen. Eso hace que reescanear sea
simplemente reemplazar el `ScanResult` y volver a correr reglas y puntaje.

## Decisiones

| Decisión | Alternativa descartada | Motivo |
|---|---|---|
| `sysinfo` para hardware y procesos | WMI vía PowerShell | Una llamada nativa es ~100× más rápida que lanzar PowerShell por consulta. |
| Registro directo con `winreg` | `Get-CimInstance Win32_Product` | WMI reinstala/valida paquetes MSI y puede tardar minutos. |
| Firma = tabla de certificados del PE | `WinVerifyTrust` | No requiere FFI complejo ni acceso a almacenes; responde la pregunta que importa (¿firmado o no?). |
| Puntaje por resta de pesos | Promedio de sub-puntajes | Monótono y predecible: agregar un hallazgo nunca sube el puntaje. |
| Arreglos con confirmación en la TUI | Arreglos automáticos | Un falso positivo no debe romper nada. |
| Toolchain GNU | MSVC | No hay Visual Studio Build Tools instalado en el equipo. |

## Riesgos

1. **Falsos positivos de seguridad.** Un `.exe` legítimo sin firma en el
   Escritorio se marca como sospechoso. *Mitigación:* severidad "alta", texto que
   aclara que es una señal y no una certeza, y nunca se actúa sin confirmar.
2. **Procesos sin ruta accesible.** Los procesos protegidos del sistema no
   exponen `exe()` sin admin. *Mitigación:* se muestran como "(oculta)" y no
   generan hallazgo por firma.
3. **Costo del escaneo.** Leer la cabecera de cientos de ejecutables. *Mitigación:*
   caché por ruta; en la práctica son ~150 archivos únicos.
4. **Cambios de API de `sysinfo`/`ratatui`.** *Mitigación:* versiones fijadas en
   `Cargo.toml` y `cargo.lock` versionado.

## Orden de construcción

1. `model` + `scan` (specs, procesos, firma, registro) → compila y corre headless.
2. `rules` + `score` + tests unitarios → verifica el motor sin UI.
3. `ui` (app + screens) → TUI navegable.
4. `fixes` → acciones con confirmación.
5. `report` → export HTML/JSON.
6. Integración + smoke test manual.

## Puntos de verificación

| Hito | Cómo se comprueba |
|---|---|
| Escaneo | `cargo run -- --no-tui` imprime specs y conteos reales |
| Reglas | `cargo test` — un test por regla y por borde |
| TUI | abrir, recorrer las 5 pantallas, redimensionar, `q` |
| Arreglos | matar un proceso de prueba, confirmar que desaparece |
| Export | `cargo run -- --export` y abrir `report.html` |
