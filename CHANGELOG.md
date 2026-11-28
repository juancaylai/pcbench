# Changelog

Todos los cambios notables de este proyecto se documentan aquí.

El formato sigue [Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/) y el proyecto adhiere a [Semantic Versioning](https://semver.org/lang/es/).

## [0.1.0] - 2026-11-28

### Agregado

- Escaneo de specs del equipo, procesos, programas instalados, arranque y servicios.
- Cálculo de puntaje de salud (0–100) con desglose por categoría.
- Heurísticas de riesgo (nombres sospechosos, rutas temporales, firma digital, consumo de recursos, antivirus duplicados, etc.).
- Interfaz TUI interactiva con cinco pantallas y navegación por teclado.
- Arreglos seguros con confirmación y respaldo de entradas de arranque.
- Exportación de reportes `report.html` y `report.json`.
- Binario portable para Windows x64 sin dependencias externas.
- 38 tests automatizados sobre reglas y puntaje.
