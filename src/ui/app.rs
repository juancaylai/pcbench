//! Estado de la TUI y manejo de teclas.

use crate::fixes;
use crate::model::*;
use crate::rules;
use crate::score;
use ratatui::crossterm::event::{KeyCode, KeyEvent};
use ratatui::widgets::{ListState, TableState};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Screen {
    Dashboard,
    Processes,
    Programs,
    Startup,
    Fixes,
}

impl Screen {
    pub const ALL: [Screen; 5] = [
        Screen::Dashboard,
        Screen::Processes,
        Screen::Programs,
        Screen::Startup,
        Screen::Fixes,
    ];

    pub fn title(self) -> &'static str {
        match self {
            Screen::Dashboard => "Resumen",
            Screen::Processes => "Procesos",
            Screen::Programs => "Programas",
            Screen::Startup => "Arranque",
            Screen::Fixes => "Arreglos",
        }
    }

    pub fn index(self) -> usize {
        Screen::ALL.iter().position(|s| *s == self).unwrap_or(0)
    }
}

pub struct App {
    pub scan: ScanResult,
    pub findings: Vec<Finding>,
    pub score: Score,
    pub screen: Screen,
    pub table: TableState,
    pub list: ListState,
    pub confirm: Option<FixKind>,
    pub status: Option<String>,
    pub help: bool,
    pub quit: bool,
    pub generated_at: String,
}

impl App {
    pub fn new(scan: ScanResult) -> Self {
        let findings = rules::analyze(&scan);
        let score = score::compute(&findings);
        let mut table = TableState::default();
        table.select(Some(0));
        let mut list = ListState::default();
        list.select(Some(0));
        Self {
            scan,
            findings,
            score,
            screen: Screen::Dashboard,
            table,
            list,
            confirm: None,
            status: None,
            help: false,
            quit: false,
            generated_at: chrono::Local::now().format("%H:%M:%S").to_string(),
        }
    }

    // -----------------------------------------------------------------------
    // Teclado
    // -----------------------------------------------------------------------

    pub fn handle_key(&mut self, key: KeyEvent) {
        if self.help {
            self.help = false;
            return;
        }

        if self.confirm.is_some() {
            match key.code {
                KeyCode::Char('s') | KeyCode::Char('y') | KeyCode::Enter => self.confirm_now(),
                _ => {
                    self.confirm = None;
                    self.status = Some("Cancelado. No se cambió nada.".to_string());
                }
            }
            return;
        }

        match key.code {
            KeyCode::Char('q') => self.quit = true,
            KeyCode::Tab => self.change_screen(1),
            KeyCode::BackTab => self.change_screen(-1),
            KeyCode::Char(c @ '1'..='5') => {
                let index = (c as usize) - ('1' as usize);
                self.screen = Screen::ALL[index];
                self.reset_selection();
            }
            KeyCode::Down | KeyCode::Char('j') => self.move_selection(1),
            KeyCode::Up | KeyCode::Char('k') => self.move_selection(-1),
            KeyCode::PageDown => self.move_selection(10),
            KeyCode::PageUp => self.move_selection(-10),
            KeyCode::Enter => self.activate(),
            KeyCode::Char('r') => self.rescan(),
            KeyCode::Char('e') => self.export(),
            KeyCode::Char('?') | KeyCode::Char('h') => self.help = true,
            KeyCode::Esc => self.status = None,
            _ => {}
        }
    }

    fn change_screen(&mut self, delta: i32) {
        let count = Screen::ALL.len() as i32;
        let index = (self.screen.index() as i32 + delta).rem_euclid(count);
        self.screen = Screen::ALL[index as usize];
        self.reset_selection();
    }

    fn reset_selection(&mut self) {
        let rows = self.row_count();
        self.set_selected(if rows == 0 { None } else { Some(0) });
        self.status = None;
    }

    fn set_selected(&mut self, index: Option<usize>) {
        self.table.select(index);
        self.list.select(index);
    }

    fn move_selection(&mut self, delta: i32) {
        let rows = self.row_count();
        if rows == 0 {
            self.set_selected(None);
            return;
        }
        let current = self.selected() as i32;
        let next = (current + delta).clamp(0, rows as i32 - 1);
        self.set_selected(Some(next as usize));
    }

    pub fn row_count(&self) -> usize {
        match self.screen {
            Screen::Dashboard => self.findings.len(),
            Screen::Processes => self.scan.processes.len(),
            Screen::Programs => self.scan.programs.len(),
            Screen::Startup => self.scan.startup.len(),
            Screen::Fixes => self.fixable_count(),
        }
    }

    fn selected(&self) -> usize {
        match self.screen {
            Screen::Dashboard | Screen::Fixes => self.list.selected().unwrap_or(0),
            _ => self.table.selected().unwrap_or(0),
        }
    }

    pub fn fixable_count(&self) -> usize {
        self.findings.iter().filter(|f| f.fix.is_some()).count()
    }

    pub fn fixable(&self, index: usize) -> Option<&Finding> {
        self.findings.iter().filter(|f| f.fix.is_some()).nth(index)
    }

    // -----------------------------------------------------------------------
    // Acciones
    // -----------------------------------------------------------------------

    fn activate(&mut self) {
        let index = self.selected();
        match self.screen {
            Screen::Dashboard | Screen::Fixes => {
                let finding = if self.screen == Screen::Fixes {
                    self.fixable(index).cloned()
                } else {
                    self.findings.get(index).cloned()
                };
                match finding {
                    Some(f) => {
                        if let Some(fix) = f.fix {
                            self.confirm = Some(fix);
                        } else {
                            self.status = Some(format!("{}: {}", f.title, f.detail));
                        }
                    }
                    None => self.status = Some("No hay nada seleccionado.".to_string()),
                }
            }
            Screen::Processes => {
                let Some(proc) = self.scan.processes.get(index) else {
                    return;
                };
                if rules::is_protected(&proc.name.to_ascii_lowercase()) {
                    self.status = Some(format!(
                        "«{}» es un proceso del sistema y no se toca.",
                        proc.name
                    ));
                    return;
                }
                self.confirm = Some(FixKind::KillProcess {
                    pid: proc.pid,
                    name: proc.name.clone(),
                });
            }
            Screen::Programs => {
                let Some(program) = self.scan.programs.get(index) else {
                    return;
                };
                match &program.uninstall {
                    Some(command) => {
                        self.confirm = Some(FixKind::OpenUninstaller {
                            name: program.name.clone(),
                            command: command.clone(),
                        });
                    }
                    None => {
                        self.status = Some(format!(
                            "«{}» no declara un desinstalador. Probalo desde Configuración > Aplicaciones.",
                            program.name
                        ));
                    }
                }
            }
            Screen::Startup => {
                let Some(entry) = self.scan.startup.get(index) else {
                    return;
                };
                if entry.source == "Registro" {
                    self.confirm = Some(FixKind::DisableStartup {
                        hive: entry.hive.clone(),
                        key: entry.key.clone(),
                        value: entry.name.clone(),
                    });
                } else {
                    self.status = Some(format!(
                        "«{}» es un acceso directo de la carpeta de inicio. Se quita desde Configuración > Aplicaciones > Inicio.",
                        entry.name
                    ));
                }
            }
        }
    }

    fn confirm_now(&mut self) {
        let Some(fix) = self.confirm.take() else {
            return;
        };
        match fixes::apply(&fix) {
            Ok(message) => {
                self.status = Some(message);
                self.refresh_after_change();
            }
            Err(error) => {
                self.status = Some(format!("No se pudo: {error}"));
            }
        }
    }

    fn refresh_after_change(&mut self) {
        self.findings = rules::analyze(&self.scan);
        self.score = score::compute(&self.findings);
        let rows = self.row_count();
        if rows == 0 {
            self.set_selected(None);
        } else if self.selected() >= rows {
            self.set_selected(Some(rows - 1));
        }
    }

    pub fn rescan(&mut self) {
        self.status = Some("Reescaneando el equipo…".to_string());
        self.scan = crate::scan::run();
        self.findings = rules::analyze(&self.scan);
        self.score = score::compute(&self.findings);
        self.generated_at = chrono::Local::now().format("%H:%M:%S").to_string();
        self.reset_selection();
        self.status = Some("Escaneo actualizado.".to_string());
    }

    pub fn export(&mut self) {
        let report = crate::report::build(&self.scan, &self.findings, &self.score);
        let html = std::path::Path::new("report.html");
        let json = std::path::Path::new("report.json");
        let result = crate::report::write_html(html, &report)
            .and_then(|_| crate::report::write_json(json, &report));
        self.status = Some(match result {
            Ok(()) => format!(
                "Informe guardado en {} y {}.",
                html.display(),
                json.display()
            ),
            Err(error) => format!("No se pudo exportar: {error}"),
        });
    }
}
