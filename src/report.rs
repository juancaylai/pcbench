//! Exportación del informe a HTML (para leer) y JSON (para procesar).

use crate::model::*;
use anyhow::{Context, Result};
use serde::Serialize;
use std::fmt::Write as _;
use std::path::Path;

#[derive(Serialize)]
pub struct Report<'a> {
    pub generated_at: String,
    pub hostname: String,
    pub score: &'a Score,
    pub findings: &'a [Finding],
    pub scan: &'a ScanResult,
}

pub fn build<'a>(scan: &'a ScanResult, findings: &'a [Finding], score: &'a Score) -> Report<'a> {
    Report {
        generated_at: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        hostname: scan.specs.hostname.clone(),
        score,
        findings,
        scan,
    }
}

pub fn write_json(path: &Path, report: &Report) -> Result<()> {
    let json = serde_json::to_string_pretty(report)?;
    std::fs::write(path, json).with_context(|| format!("No se pudo escribir {}", path.display()))
}

pub fn write_html(path: &Path, report: &Report) -> Result<()> {
    let html = render_html(report);
    std::fs::write(path, html).with_context(|| format!("No se pudo escribir {}", path.display()))
}

fn render_html(report: &Report) -> String {
    let mut h = String::with_capacity(16 * 1024);
    let score = report.score;

    let _ = write!(
        h,
        r#"<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>pcbench · {host}</title>
<style>
  :root {{ color-scheme: dark; }}
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; padding: 32px; font: 15px/1.55 "Segoe UI", system-ui, sans-serif;
         background: #0f1115; color: #e6e8ee; }}
  .wrap {{ max-width: 980px; margin: 0 auto; }}
  h1 {{ font-size: 24px; margin: 0 0 4px; }}
  .sub {{ color: #8b93a7; margin-bottom: 28px; }}
  .hero {{ display: flex; gap: 24px; align-items: center; background: #171a21;
           border: 1px solid #242936; border-radius: 14px; padding: 24px; margin-bottom: 24px; }}
  .big {{ font-size: 64px; font-weight: 700; line-height: 1; }}
  .grade {{ font-size: 18px; color: #9aa3b8; }}
  .bars {{ flex: 1; display: grid; gap: 10px; }}
  .bar {{ display: grid; grid-template-columns: 110px 1fr 44px; gap: 10px; align-items: center;
          font-size: 13px; color: #aab2c5; }}
  .track {{ height: 8px; background: #232838; border-radius: 99px; overflow: hidden; }}
  .fill {{ height: 100%; border-radius: 99px; }}
  h2 {{ font-size: 16px; text-transform: uppercase; letter-spacing: .08em; color: #8b93a7;
        margin: 32px 0 12px; }}
  .card {{ background: #171a21; border: 1px solid #242936; border-radius: 12px;
           padding: 16px 18px; margin-bottom: 10px; }}
  .card h3 {{ margin: 0 0 6px; font-size: 15px; }}
  .sev {{ display: inline-block; font-size: 11px; font-weight: 700; text-transform: uppercase;
          letter-spacing: .06em; padding: 2px 8px; border-radius: 99px; margin-right: 8px;
          vertical-align: 2px; }}
  .sev.critical {{ background: #3d1418; color: #ff6b6b; }}
  .sev.high     {{ background: #3a2210; color: #ffa94d; }}
  .sev.medium   {{ background: #33300f; color: #ffd43b; }}
  .sev.low      {{ background: #142a33; color: #4dabf7; }}
  .detail {{ color: #aab2c5; margin: 4px 0 0; }}
  .ev {{ margin: 8px 0 0; padding: 8px 10px; background: #10131a; border-radius: 8px;
         font: 12px/1.5 Consolas, monospace; color: #7f8aa3; word-break: break-all; }}
  .fix {{ margin-top: 8px; font-size: 13px; color: #51cf66; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th, td {{ text-align: left; padding: 7px 10px; border-bottom: 1px solid #222736; }}
  th {{ color: #8b93a7; font-weight: 600; }}
  td.mono {{ font-family: Consolas, monospace; color: #9aa3b8; word-break: break-all; }}
  .ok {{ color: #51cf66; }}
</style>
</head>
<body><div class="wrap">
<h1>Informe pcbench</h1>
<div class="sub">{host} · {when}</div>
"#,
        host = escape(&report.hostname),
        when = escape(&report.generated_at),
    );

    // Puntaje global + barras por categoría.
    let _ = write!(
        h,
        r#"<div class="hero">
  <div>
    <div class="big" style="color:{score_color}">{total}</div>
    <div class="grade">{grade} / 100</div>
  </div>
  <div class="bars">"#,
        score_color = score_color(score.total),
        total = score.total,
        grade = escape(score.grade()),
    );
    for category in Category::ALL {
        let value = score.of(category);
        let _ = write!(
            h,
            r#"<div class="bar"><span>{label}</span>
      <span class="track"><span class="fill" style="width:{value}%;background:{color}"></span></span>
      <span>{value}</span></div>"#,
            label = category.label(),
            value = value,
            color = score_color(value),
        );
    }
    h.push_str("</div></div>");

    // Especificaciones.
    let s = &report.scan.specs;
    h.push_str("<h2>Equipo</h2><table>");
    let rows = [
        (
            "Procesador",
            format!("{} ({} núcleos)", s.cpu_brand, s.cpu_cores),
        ),
        (
            "Memoria",
            format!(
                "{} de {} usados",
                human_bytes(s.ram_used),
                human_bytes(s.ram_total)
            ),
        ),
        ("Gráficos", s.gpu.clone()),
        ("Sistema", format!("{} · {}", s.os_name, s.os_version)),
        ("Encendido", human_duration(s.uptime_secs)),
        (
            "Discos",
            s.disks
                .iter()
                .map(|d| {
                    format!(
                        "{} {} libres de {}",
                        d.mount,
                        human_bytes(d.free),
                        human_bytes(d.total)
                    )
                })
                .collect::<Vec<_>>()
                .join(" · "),
        ),
    ];
    for (key, value) in rows {
        let _ = write!(
            h,
            "<tr><th style=\"width:140px\">{}</th><td>{}</td></tr>",
            key,
            escape(&value)
        );
    }
    h.push_str("</table>");

    // Hallazgos.
    let _ = write!(
        h,
        "<h2>Qué hay que arreglar ({})</h2>",
        report.findings.len()
    );
    if report.findings.is_empty() {
        h.push_str("<div class=\"card\"><p class=\"ok\">No se encontraron problemas. El equipo está en buen estado.</p></div>");
    }
    for finding in report.findings {
        let _ = write!(
            h,
            r#"<div class="card">
  <h3><span class="sev {sev}">{sev_label}</span>{title}</h3>
  <p class="detail">{detail}</p>"#,
            sev = severity_class(finding.severity),
            sev_label = finding.severity.label(),
            title = escape(&finding.title),
            detail = escape(&finding.detail),
        );
        for evidence in &finding.evidence {
            let _ = write!(h, "<div class=\"ev\">{}</div>", escape(evidence));
        }
        if let Some(fix) = &finding.fix {
            let _ = write!(
                h,
                "<div class=\"fix\">Acción sugerida: {}</div>",
                escape(&fix.action_label())
            );
        }
        h.push_str("</div>");
    }

    // Programas de arranque.
    if !report.scan.startup.is_empty() {
        let _ = write!(
            h,
            "<h2>Arranque automático ({})</h2><table><tr><th>Nombre</th><th>Origen</th><th>Comando</th></tr>",
            report.scan.startup.len()
        );
        for entry in &report.scan.startup {
            let _ = write!(
                h,
                "<tr><td>{}</td><td>{}</td><td class=\"mono\">{}</td></tr>",
                escape(&entry.name),
                escape(&entry.source),
                escape(&entry.command)
            );
        }
        h.push_str("</table>");
    }

    // Procesos con más consumo.
    let mut top: Vec<&ProcInfo> = report.scan.processes.iter().collect();
    top.sort_by_key(|p| std::cmp::Reverse(p.memory));
    top.truncate(15);
    let _ = write!(
        h,
        "<h2>Procesos con más consumo ({} en total)</h2><table><tr><th>Proceso</th><th>PID</th><th>RAM</th><th>CPU</th><th>Firma</th></tr>",
        report.scan.processes.len()
    );
    for proc in top {
        let _ = write!(
            h,
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{:.0}%</td><td>{}</td></tr>",
            escape(&proc.name),
            proc.pid,
            human_bytes(proc.memory),
            proc.cpu,
            proc.signature.label()
        );
    }
    h.push_str("</table>");

    if !report.scan.warnings.is_empty() {
        h.push_str("<h2>Avisos del escaneo</h2>");
        for warning in &report.scan.warnings {
            let _ = write!(h, "<div class=\"ev\">{}</div>", escape(warning));
        }
    }

    h.push_str("</div></body></html>");
    h
}

fn score_color(score: u32) -> &'static str {
    match score {
        90..=100 => "#51cf66",
        75..=89 => "#94d82d",
        55..=74 => "#ffd43b",
        35..=54 => "#ffa94d",
        _ => "#ff6b6b",
    }
}

fn severity_class(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical => "critical",
        Severity::High => "high",
        Severity::Medium => "medium",
        Severity::Low => "low",
    }
}

fn escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_html_specials() {
        assert_eq!(
            escape(r#"<a href="x">&'"#),
            "&lt;a href=&quot;x&quot;&gt;&amp;&#39;"
        );
    }

    #[test]
    fn html_contains_score_and_findings() {
        let scan = ScanResult {
            specs: Specs {
                hostname: "PC-TEST".into(),
                cpu_brand: "CPU".into(),
                os_name: "Windows 11".into(),
                ..Default::default()
            },
            ..Default::default()
        };
        let findings = vec![Finding::new(
            "x",
            Category::System,
            Severity::High,
            "Título <raro>",
            "Detalle",
        )];
        let score = crate::score::compute(&findings);
        let report = build(&scan, &findings, &score);
        let html = render_html(&report);
        assert!(html.contains("PC-TEST"));
        assert!(html.contains("Título &lt;raro&gt;"));
        assert!(html.contains("88"));
    }
}
