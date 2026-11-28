//! Render de todas las pantallas con ratatui.

use super::app::{App, Screen};
use crate::model::*;
use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span, Text};
use ratatui::widgets::{
    Block, Cell, Clear, Gauge, List, ListItem, Paragraph, Row, Table, Tabs, Wrap,
};

const BG: Color = Color::Rgb(15, 17, 21);
const PANEL: Color = Color::Rgb(23, 26, 33);
const BORDER: Color = Color::Rgb(40, 45, 60);
const TEXT: Color = Color::Rgb(230, 232, 238);
const MUTED: Color = Color::Rgb(139, 147, 167);
const ACCENT: Color = Color::Rgb(120, 170, 255);
const GREEN: Color = Color::Rgb(81, 207, 102);
const RED: Color = Color::Rgb(255, 107, 107);
const ORANGE: Color = Color::Rgb(255, 169, 77);
const YELLOW: Color = Color::Rgb(255, 212, 59);
const BLUE: Color = Color::Rgb(77, 171, 247);

pub fn draw(frame: &mut Frame, app: &mut App) {
    let area = frame.area();
    frame.render_widget(Block::new().style(Style::default().bg(BG).fg(TEXT)), area);

    let [header, body, footer] = Layout::vertical([
        Constraint::Length(3),
        Constraint::Min(0),
        Constraint::Length(2),
    ])
    .areas(area);

    draw_header(frame, app, header);

    match app.screen {
        Screen::Dashboard => draw_dashboard(frame, app, body),
        Screen::Processes => draw_processes(frame, app, body),
        Screen::Programs => draw_programs(frame, app, body),
        Screen::Startup => draw_startup(frame, app, body),
        Screen::Fixes => draw_fixes(frame, app, body),
    }

    draw_footer(frame, app, footer);

    if let Some(fix) = app.confirm.clone() {
        draw_confirm(frame, &fix, area);
    }
    if app.help {
        draw_help(frame, area);
    }
}

// ---------------------------------------------------------------------------
// Cabecera y pie
// ---------------------------------------------------------------------------

fn draw_header(frame: &mut Frame, app: &App, area: Rect) {
    let [tabs_area, score_area] =
        Layout::horizontal([Constraint::Min(0), Constraint::Length(28)]).areas(area);

    let titles: Vec<Line> = Screen::ALL
        .iter()
        .enumerate()
        .map(|(i, screen)| Line::from(format!(" {} {} ", i + 1, screen.title())))
        .collect();

    let tabs = Tabs::new(titles)
        .select(app.screen.index())
        .style(Style::default().fg(MUTED))
        .highlight_style(Style::default().fg(ACCENT).add_modifier(Modifier::BOLD))
        .divider(Span::styled("│", Style::default().fg(BORDER)));
    frame.render_widget(tabs, tabs_area);

    let badge = Paragraph::new(Line::from(vec![
        Span::styled("salud ", Style::default().fg(MUTED)),
        Span::styled(
            format!("{}", app.score.total),
            Style::default()
                .fg(score_color(app.score.total))
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!("/100 · {}", app.score.grade()),
            Style::default().fg(MUTED),
        ),
    ]))
    .alignment(ratatui::layout::Alignment::Right);
    frame.render_widget(badge, score_area);
}

fn draw_footer(frame: &mut Frame, app: &App, area: Rect) {
    let hints = if app.confirm.is_some() {
        "s / Enter = sí    cualquier otra tecla = no"
    } else {
        "↑↓ mover · Enter aplicar · Tab sección · r reescanear · e exportar · ? ayuda · q salir"
    };

    let lines = vec![
        Line::from(Span::styled(
            app.status.clone().unwrap_or_default(),
            Style::default().fg(GREEN),
        )),
        Line::from(Span::styled(hints, Style::default().fg(MUTED))),
    ];
    frame.render_widget(Paragraph::new(Text::from(lines)), area);
}

// ---------------------------------------------------------------------------
// Pantallas
// ---------------------------------------------------------------------------

fn draw_dashboard(frame: &mut Frame, app: &mut App, area: Rect) {
    let [top, middle, rest] = Layout::vertical([
        Constraint::Length(8),
        Constraint::Length(7),
        Constraint::Min(0),
    ])
    .areas(area);

    let [score_area, specs_area] =
        Layout::horizontal([Constraint::Percentage(34), Constraint::Percentage(66)]).areas(top);

    draw_score(frame, app, score_area);
    draw_specs(frame, app, specs_area);
    draw_categories(frame, app, middle);
    draw_findings(frame, app, rest);
}

fn draw_score(frame: &mut Frame, app: &App, area: Rect) {
    let gauge = Gauge::default()
        .block(panel("Puntaje de salud"))
        .gauge_style(
            Style::default()
                .fg(score_color(app.score.total))
                .bg(Color::Rgb(32, 36, 48)),
        )
        .ratio(app.score.total as f64 / 100.0)
        .label(Span::styled(
            format!("{} / 100 · {}", app.score.total, app.score.grade()),
            Style::default().fg(TEXT).add_modifier(Modifier::BOLD),
        ));
    frame.render_widget(gauge, area);
}

fn draw_specs(frame: &mut Frame, app: &App, area: Rect) {
    let s = &app.scan.specs;
    let mut lines = vec![
        kv("Equipo", &s.hostname),
        kv("CPU", &format!("{} · {} núcleos", s.cpu_brand, s.cpu_cores)),
        kv(
            "RAM",
            &format!(
                "{} de {} ({:.0}% en uso)",
                human_bytes(s.ram_used),
                human_bytes(s.ram_total),
                s.ram_used_ratio() * 100.0
            ),
        ),
        kv("GPU", &s.gpu),
        kv("Sistema", &format!("{} · {}", s.os_name, s.os_version)),
        kv(
            "Encendido",
            &format!("hace {}", human_duration(s.uptime_secs)),
        ),
    ];

    if let Some(disk) = s.system_disk() {
        lines.push(kv(
            "Disco",
            &format!(
                "{} · {} libres de {}",
                disk.mount,
                human_bytes(disk.free),
                human_bytes(disk.total)
            ),
        ));
    }
    if !s.is_admin {
        lines.push(Line::from(Span::styled(
            "sin permisos de administrador: algunos datos pueden faltar",
            Style::default().fg(YELLOW),
        )));
    }

    frame.render_widget(
        Paragraph::new(Text::from(lines))
            .block(panel("Equipo"))
            .wrap(Wrap { trim: true }),
        area,
    );
}

fn draw_categories(frame: &mut Frame, app: &App, area: Rect) {
    let lines: Vec<Line> = Category::ALL
        .iter()
        .map(|&category| {
            let value = app.score.of(category);
            Line::from(vec![
                Span::styled(
                    format!("{:<10}", category.label()),
                    Style::default().fg(MUTED),
                ),
                Span::styled(bar(value), Style::default().fg(score_color(value))),
                Span::styled(
                    format!(" {value:>3}"),
                    Style::default().fg(score_color(value)),
                ),
            ])
        })
        .collect();

    frame.render_widget(
        Paragraph::new(Text::from(lines)).block(panel("Por categoría")),
        area,
    );
}

fn draw_findings(frame: &mut Frame, app: &mut App, area: Rect) {
    let block = panel(&format!("Qué hay que arreglar ({})", app.findings.len()));

    if app.findings.is_empty() {
        frame.render_widget(
            Paragraph::new(Line::from(Span::styled(
                "No se encontraron problemas. El equipo está en buen estado.",
                Style::default().fg(GREEN),
            )))
            .block(block)
            .wrap(Wrap { trim: true }),
            area,
        );
        return;
    }

    let items: Vec<ListItem> = app
        .findings
        .iter()
        .map(|finding| {
            let action = finding
                .fix
                .as_ref()
                .map(|f| format!("  →  {}", f.action_label()))
                .unwrap_or_default();
            ListItem::new(Line::from(vec![
                Span::styled(
                    format!(" {:<8}", finding.severity.label()),
                    Style::default()
                        .fg(severity_color(finding.severity))
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    format!("[{}] ", finding.category.label()),
                    Style::default().fg(MUTED),
                ),
                Span::styled(finding.title.clone(), Style::default().fg(TEXT)),
                Span::styled(action, Style::default().fg(GREEN)),
            ]))
        })
        .collect();

    let list = List::new(items)
        .block(block)
        .highlight_style(Style::default().bg(PANEL).add_modifier(Modifier::BOLD))
        .highlight_symbol("›");

    frame.render_stateful_widget(list, area, &mut app.list);
}

fn draw_processes(frame: &mut Frame, app: &mut App, area: Rect) {
    let block = panel(&format!(
        "Procesos activos ({}) · ordenados por RAM",
        app.scan.processes.len()
    ));

    if app.scan.processes.is_empty() {
        frame.render_widget(
            Paragraph::new("No se pudieron leer los procesos.").block(block),
            area,
        );
        return;
    }

    let header = Row::new(["PID", "Proceso", "CPU", "RAM", "Firma", "Ruta"])
        .style(Style::default().fg(MUTED).add_modifier(Modifier::BOLD));

    let rows = app.scan.processes.iter().map(|proc| {
        let cpu_color = if proc.cpu > 30.0 { RED } else { TEXT };
        let sig_color = match proc.signature {
            SignatureStatus::Signed | SignatureStatus::Catalog => GREEN,
            SignatureStatus::Unsigned => ORANGE,
            SignatureStatus::NotApplicable | SignatureStatus::Unknown => MUTED,
        };
        let path = proc
            .path
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "(oculta)".to_string());

        Row::new(vec![
            Cell::from(proc.pid.to_string()),
            Cell::from(proc.name.clone()),
            Cell::from(Span::styled(
                format!("{:.0}%", proc.cpu),
                Style::default().fg(cpu_color),
            )),
            Cell::from(human_bytes(proc.memory)),
            Cell::from(Span::styled(
                proc.signature.label(),
                Style::default().fg(sig_color),
            )),
            Cell::from(Span::styled(path, Style::default().fg(MUTED))),
        ])
    });

    let table = Table::new(
        rows,
        [
            Constraint::Length(7),
            Constraint::Length(22),
            Constraint::Length(6),
            Constraint::Length(9),
            Constraint::Length(10),
            Constraint::Min(10),
        ],
    )
    .header(header)
    .block(block)
    .row_highlight_style(Style::default().bg(PANEL).add_modifier(Modifier::BOLD))
    .highlight_symbol("›");

    frame.render_stateful_widget(table, area, &mut app.table);
}

fn draw_programs(frame: &mut Frame, app: &mut App, area: Rect) {
    let block = panel(&format!(
        "Programas instalados ({})",
        app.scan.programs.len()
    ));

    if app.scan.programs.is_empty() {
        frame.render_widget(
            Paragraph::new("No se encontraron programas.").block(block),
            area,
        );
        return;
    }

    let header = Row::new(["Programa", "Versión", "Editor"])
        .style(Style::default().fg(MUTED).add_modifier(Modifier::BOLD));

    let rows = app.scan.programs.iter().map(|program| {
        Row::new(vec![
            Cell::from(program.name.clone()),
            Cell::from(Span::styled(
                if program.version.is_empty() {
                    "?".to_string()
                } else {
                    program.version.clone()
                },
                Style::default().fg(MUTED),
            )),
            Cell::from(Span::styled(
                program.publisher.clone(),
                Style::default().fg(MUTED),
            )),
        ])
    });

    let table = Table::new(
        rows,
        [
            Constraint::Length(44),
            Constraint::Length(14),
            Constraint::Min(10),
        ],
    )
    .header(header)
    .block(block)
    .row_highlight_style(Style::default().bg(PANEL).add_modifier(Modifier::BOLD))
    .highlight_symbol("›");

    frame.render_stateful_widget(table, area, &mut app.table);
}

fn draw_startup(frame: &mut Frame, app: &mut App, area: Rect) {
    let block = panel(&format!("Arranque automático ({})", app.scan.startup.len()));

    if app.scan.startup.is_empty() {
        frame.render_widget(
            Paragraph::new("Nada arranca automáticamente. Excelente.").block(block),
            area,
        );
        return;
    }

    let header = Row::new(["Nombre", "Origen", "Comando"])
        .style(Style::default().fg(MUTED).add_modifier(Modifier::BOLD));

    let rows = app.scan.startup.iter().map(|entry| {
        let source = match entry.hive.as_str() {
            "HKLM" => "Registro (equipo)",
            "HKLM32" => "Registro (32 bits)",
            "HKCU" => "Registro (usuario)",
            _ => "Carpeta de inicio",
        };
        Row::new(vec![
            Cell::from(entry.name.clone()),
            Cell::from(Span::styled(source.to_string(), Style::default().fg(MUTED))),
            Cell::from(Span::styled(
                entry.command.clone(),
                Style::default().fg(MUTED),
            )),
        ])
    });

    let table = Table::new(
        rows,
        [
            Constraint::Length(30),
            Constraint::Length(20),
            Constraint::Min(10),
        ],
    )
    .header(header)
    .block(block)
    .row_highlight_style(Style::default().bg(PANEL).add_modifier(Modifier::BOLD))
    .highlight_symbol("›");

    frame.render_stateful_widget(table, area, &mut app.table);
}

fn draw_fixes(frame: &mut Frame, app: &mut App, area: Rect) {
    let count = app.fixable_count();
    let block = panel(&format!("Arreglos disponibles ({count})"));

    if count == 0 {
        frame.render_widget(
            Paragraph::new(Line::from(Span::styled(
                "No hay arreglos automáticos pendientes.",
                Style::default().fg(GREEN),
            )))
            .block(block),
            area,
        );
        return;
    }

    let items: Vec<ListItem> = app
        .findings
        .iter()
        .filter(|f| f.fix.is_some())
        .map(|finding| {
            let fix = finding.fix.as_ref().expect("filtrado");
            ListItem::new(Text::from(vec![
                Line::from(vec![
                    Span::styled(
                        format!(" {:<8}", finding.severity.label()),
                        Style::default()
                            .fg(severity_color(finding.severity))
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(finding.title.clone(), Style::default().fg(TEXT)),
                ]),
                Line::from(Span::styled(
                    format!("          →  {}", fix.action_label()),
                    Style::default().fg(GREEN),
                )),
            ]))
        })
        .collect();

    let list = List::new(items)
        .block(block)
        .highlight_style(Style::default().bg(PANEL).add_modifier(Modifier::BOLD))
        .highlight_symbol("›");

    frame.render_stateful_widget(list, area, &mut app.list);
}

// ---------------------------------------------------------------------------
// Modales
// ---------------------------------------------------------------------------

fn draw_confirm(frame: &mut Frame, fix: &FixKind, area: Rect) {
    let popup = centered(area, 68, 9);
    frame.render_widget(Clear, popup);

    let text = Text::from(vec![
        Line::from(Span::styled(fix.confirm_text(), Style::default().fg(TEXT))),
        Line::from(""),
        Line::from(Span::styled(
            "s / Enter = sí      cualquier otra tecla = no",
            Style::default().fg(YELLOW).add_modifier(Modifier::BOLD),
        )),
    ]);

    frame.render_widget(
        Paragraph::new(text)
            .block(panel("Confirmar acción").border_style(Style::default().fg(YELLOW)))
            .wrap(Wrap { trim: true }),
        popup,
    );
}

fn draw_help(frame: &mut Frame, area: Rect) {
    let popup = centered(area, 60, 16);
    frame.render_widget(Clear, popup);

    let lines = vec![
        Line::from(Span::styled(
            "Teclas",
            Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
        Line::from("↑ ↓ / j k     mover la selección"),
        Line::from("PgUp / PgDn   saltar 10 filas"),
        Line::from("Enter         aplicar el arreglo / ver detalle"),
        Line::from("1 – 5 / Tab   cambiar de sección"),
        Line::from("r             volver a escanear"),
        Line::from("e             exportar report.html y report.json"),
        Line::from("?             esta ayuda"),
        Line::from("q             salir"),
        Line::from(""),
        Line::from(Span::styled(
            "Cualquier tecla cierra esta ayuda.",
            Style::default().fg(MUTED),
        )),
    ];

    frame.render_widget(
        Paragraph::new(Text::from(lines)).block(panel("Ayuda")),
        popup,
    );
}

// ---------------------------------------------------------------------------
// Utilidades
// ---------------------------------------------------------------------------

fn panel(title: &str) -> Block<'static> {
    Block::bordered()
        .title(Span::styled(
            format!(" {title} "),
            Style::default().fg(MUTED),
        ))
        .border_style(Style::default().fg(BORDER))
        .style(Style::default().bg(PANEL))
}

fn kv(key: &str, value: &str) -> Line<'static> {
    Line::from(vec![
        Span::styled(format!("{key:<9}"), Style::default().fg(MUTED)),
        Span::styled(value.to_string(), Style::default().fg(TEXT)),
    ])
}

fn bar(value: u32) -> String {
    let filled = (value as usize * 24) / 100;
    format!("{}{}", "█".repeat(filled), "░".repeat(24 - filled))
}

fn score_color(score: u32) -> Color {
    match score {
        90..=100 => GREEN,
        75..=89 => Color::Rgb(148, 216, 45),
        55..=74 => YELLOW,
        35..=54 => ORANGE,
        _ => RED,
    }
}

fn severity_color(severity: Severity) -> Color {
    match severity {
        Severity::Critical => RED,
        Severity::High => ORANGE,
        Severity::Medium => YELLOW,
        Severity::Low => BLUE,
    }
}

fn centered(area: Rect, width: u16, height: u16) -> Rect {
    let width = width.min(area.width);
    let height = height.min(area.height);
    Rect {
        x: area.x + (area.width - width) / 2,
        y: area.y + (area.height - height) / 2,
        width,
        height,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::app::{App, Screen};
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;
    use std::path::PathBuf;

    fn fixture() -> App {
        let mut scan = ScanResult::default();
        scan.specs.hostname = "PC-TEST".into();
        scan.specs.cpu_brand = "CPU de prueba".into();
        scan.specs.os_name = "Windows 11 Pro".into();
        scan.specs.disks.push(DiskInfo {
            mount: "C:\\".into(),
            total: 500 * 1024 * 1024 * 1024,
            free: 100 * 1024 * 1024 * 1024,
            ..Default::default()
        });
        scan.processes.push(ProcInfo {
            pid: 42,
            name: "raro.exe".into(),
            cpu: 2.0,
            memory: 10 * 1024 * 1024,
            path: Some(PathBuf::from(r"C:\Users\a\AppData\Local\Temp\raro.exe")),
            parent: None,
            signature: SignatureStatus::Unsigned,
        });
        scan.programs.push(ProgramInfo {
            name: "App de prueba".into(),
            version: "1.0".into(),
            ..Default::default()
        });
        scan.startup.push(StartupEntry {
            name: "App".into(),
            command: r"C:\Program Files\App\app.exe".into(),
            source: "Registro".into(),
            hive: "HKCU".into(),
            key: "Run".into(),
            enabled: true,
        });
        App::new(scan)
    }

    #[test]
    fn every_screen_renders_at_common_sizes() {
        for (width, height) in [(120, 40), (80, 24)] {
            for screen in Screen::ALL {
                let mut app = fixture();
                app.screen = screen;
                app.table.select(Some(0));
                app.list.select(Some(0));

                let mut terminal =
                    Terminal::new(TestBackend::new(width, height)).expect("terminal de prueba");
                terminal
                    .draw(|frame| draw(frame, &mut app))
                    .unwrap_or_else(|e| panic!("pantalla {screen:?} a {width}x{height}: {e}"));
            }
        }
    }

    #[test]
    fn confirm_and_help_modals_render() {
        let mut app = fixture();
        app.confirm = Some(FixKind::KillProcess {
            pid: 42,
            name: "raro.exe".into(),
        });
        let mut terminal = Terminal::new(TestBackend::new(100, 30)).unwrap();
        terminal.draw(|frame| draw(frame, &mut app)).unwrap();

        app.confirm = None;
        app.help = true;
        terminal.draw(|frame| draw(frame, &mut app)).unwrap();
    }

    #[test]
    fn empty_scan_renders_every_screen() {
        let mut app = App::new(ScanResult::default());
        for screen in Screen::ALL {
            app.screen = screen;
            let mut terminal = Terminal::new(TestBackend::new(90, 24)).unwrap();
            terminal.draw(|frame| draw(frame, &mut app)).unwrap();
        }
    }
}
