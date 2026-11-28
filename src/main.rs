mod fixes;
mod model;
mod report;
mod rules;
mod scan;
mod score;
mod ui;

use anyhow::Result;
use model::{Finding, ScanResult, Score, human_bytes, human_duration};
use std::path::Path;

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();

    if args.iter().any(|a| a == "--help" || a == "-h") {
        print_help();
        return Ok(());
    }
    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!("pcbench {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }

    let export = args.iter().any(|a| a == "--export");
    let headless = export || args.iter().any(|a| a == "--no-tui");

    if !headless {
        println!("Escaneando el equipo… (unos segundos)");
    }

    let scan = scan::run();
    let findings = rules::analyze(&scan);
    let score = score::compute(&findings);

    if headless {
        print_summary(&scan, &findings, &score);
        if export {
            let report = report::build(&scan, &findings, &score);
            report::write_html(Path::new("report.html"), &report)?;
            report::write_json(Path::new("report.json"), &report)?;
            println!("\nInforme escrito en report.html y report.json.");
        }
        return Ok(());
    }

    ui::run(scan)
}

fn print_summary(scan: &ScanResult, findings: &[Finding], score: &Score) {
    let s = &scan.specs;
    println!("\n{}", s.hostname);
    println!("  CPU      {} · {} núcleos", s.cpu_brand, s.cpu_cores);
    println!(
        "  RAM      {} de {}",
        human_bytes(s.ram_used),
        human_bytes(s.ram_total)
    );
    println!("  GPU      {}", s.gpu);
    println!("  Sistema  {} · {}", s.os_name, s.os_version);
    println!("  Encendido hace {}", human_duration(s.uptime_secs));
    for disk in &s.disks {
        println!(
            "  Disco    {} {} libres de {}",
            disk.mount,
            human_bytes(disk.free),
            human_bytes(disk.total)
        );
    }
    println!(
        "\nProcesos: {} · Programas: {} · Arranque: {} · Servicios: {}",
        scan.processes.len(),
        scan.programs.len(),
        scan.startup.len(),
        scan.services.len()
    );

    println!("\nPuntaje: {}/100 · {}", score.total, score.grade());
    for category in model::Category::ALL {
        println!("  {:<10} {}", category.label(), score.of(category));
    }

    if findings.is_empty() {
        println!("\nNo se encontraron problemas.");
        return;
    }

    println!("\nQué hay que arreglar:");
    for (index, finding) in findings.iter().enumerate() {
        println!(
            "  {}. [{}] {} — {}",
            index + 1,
            finding.severity.label(),
            finding.title,
            finding.category.label()
        );
        if let Some(fix) = &finding.fix {
            println!("     → {}", fix.action_label());
        }
    }
}

fn print_help() {
    println!(
        "pcbench {version} — diagnóstico de rendimiento para Windows

USO:
  pcbench                 abre la interfaz interactiva
  pcbench --export        escanea y escribe report.html + report.json
  pcbench --no-tui        escanea e imprime el resumen en consola
  pcbench --help          esta ayuda

TECLAS (interfaz):
  1-5 / Tab   cambiar de sección
  ↑ ↓         mover la selección
  Enter       aplicar el arreglo o ver el detalle
  r           volver a escanear
  e           exportar report.html y report.json
  ?           ayuda
  q           salir

Los arreglos siempre piden confirmación. pcbench no borra archivos ni
desactiva servicios del sistema.",
        version = env!("CARGO_PKG_VERSION")
    );
}
