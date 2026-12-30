//! `tokenfuse top` — a live, htop-style terminal view of running agents.
//!
//! Polls the gateway's `GET /v1/runs` and renders a table of runs with spend,
//! budget usage, and step counts. Keys: ↑/↓ or j/k select, `k`/Enter kill the
//! selected run, `r` refresh now, `q`/Esc quit.

use std::time::Duration;

use crossterm::event::{self, Event, KeyCode, KeyEventKind};
use ratatui::layout::{Constraint, Layout};
use ratatui::style::{Color, Modifier, Style, Stylize};
use ratatui::text::Line;
use ratatui::widgets::{Block, Cell, Paragraph, Row, Table, TableState};
use serde::Deserialize;

#[derive(Debug, Clone, Deserialize, Default)]
pub struct RunRow {
    pub run_id: String,
    pub budget_usd: f64,
    pub spent_usd: f64,
    #[serde(default)]
    pub reserved_usd: f64,
    pub steps: u32,
    pub pct_used: f64,
    pub killed: bool,
}

/// Format a USD amount compactly for the table.
pub fn fmt_usd(v: f64) -> String {
    if v >= 100.0 {
        format!("${v:.0}")
    } else if v >= 1.0 {
        format!("${v:.2}")
    } else {
        format!("${v:.4}")
    }
}

/// A text progress bar of `width` cells for a 0–100(+)% value.
pub fn bar(pct: f64, width: usize) -> String {
    let clamped = pct.clamp(0.0, 100.0) / 100.0;
    let filled = (clamped * width as f64).round() as usize;
    let filled = filled.min(width);
    let mut s = String::with_capacity(width);
    for i in 0..width {
        s.push(if i < filled { '█' } else { '░' });
    }
    s
}

fn pct_color(pct: f64, killed: bool) -> Color {
    if killed {
        Color::DarkGray
    } else if pct >= 100.0 {
        Color::Red
    } else if pct >= 85.0 {
        Color::Yellow
    } else {
        Color::Green
    }
}

/// How long the gateway may take over one question, and how much of its answer is held
/// (invariant 189): the keys are not read while the screen waits.
const ANSWER_LIMIT: Duration = Duration::from_secs(5);
const ANSWER_MAX_BYTES: usize = 64 * 1024 * 1024;

async fn fetch(
    client: &reqwest::Client,
    base: &str,
    limit: Duration,
) -> Result<Vec<RunRow>, String> {
    let answer = client
        .get(format!("{base}/v1/runs"))
        .timeout(limit)
        .send()
        .await
        .map_err(|e| crate::peer::why(e, limit))?;
    let body = crate::peer::read_capped(answer, ANSWER_MAX_BYTES, limit).await?;
    serde_json::from_slice(&body).map_err(|e| e.to_string())
}

/// Ask for `run_id` to be stopped, and say what came of it. No answer is not "killed": the
/// run may go on spending.
async fn kill(client: &reqwest::Client, base: &str, run_id: &str, limit: Duration) -> String {
    let url = format!("{base}/v1/runs/{run_id}/kill");
    match client.post(&url).timeout(limit).send().await {
        Ok(r) if r.status().is_success() => format!("killed {run_id}"),
        Ok(r) => format!("NOT killed {run_id}: the gateway answered {}", r.status()),
        Err(e) => format!(
            "kill of {run_id} not confirmed: {}",
            crate::peer::why(e, limit)
        ),
    }
}

/// Run the TUI against the gateway at `base_url` until the user quits.
pub async fn run(base_url: String) -> Result<(), Box<dyn std::error::Error>> {
    let client = crate::tls::client();
    let mut terminal = ratatui::init();
    let mut state = TableState::default();
    // `action` (last operator action) persists across refreshes; `conn` is
    // recomputed each loop from the fetch result.
    let mut action: Option<String> = None;

    let result = loop {
        let (runs, conn) = match fetch(&client, &base_url, ANSWER_LIMIT).await {
            Ok(r) => {
                let conn = format!("connected · {} run(s)", r.len());
                (r, conn)
            }
            Err(e) => (
                Vec::new(),
                format!(
                    "gateway unreachable at {}: {e}",
                    crate::peer::shown_url(&base_url)
                ),
            ),
        };

        // Keep the selection in range.
        if runs.is_empty() {
            state.select(None);
        } else {
            let sel = state.selected().unwrap_or(0).min(runs.len() - 1);
            state.select(Some(sel));
        }

        if let Err(e) =
            terminal.draw(|frame| draw(frame, &runs, &mut state, &conn, action.as_deref()))
        {
            break Err(e.into());
        }

        // Input with a poll timeout so the table refreshes ~2x/second.
        match event::poll(Duration::from_millis(500)) {
            Ok(true) => {
                if let Ok(Event::Key(key)) = event::read() {
                    if key.kind != KeyEventKind::Press {
                        continue;
                    }
                    match key.code {
                        KeyCode::Char('q') | KeyCode::Esc => break Ok(()),
                        KeyCode::Down | KeyCode::Char('j') => {
                            if !runs.is_empty() {
                                let next =
                                    state.selected().map(|i| (i + 1) % runs.len()).unwrap_or(0);
                                state.select(Some(next));
                            }
                        }
                        KeyCode::Up => {
                            if !runs.is_empty() {
                                let prev = state
                                    .selected()
                                    .map(|i| (i + runs.len() - 1) % runs.len())
                                    .unwrap_or(0);
                                state.select(Some(prev));
                            }
                        }
                        KeyCode::Char('k') | KeyCode::Enter => {
                            if let Some(i) = state.selected() {
                                if let Some(r) = runs.get(i) {
                                    action = Some(
                                        kill(&client, &base_url, &r.run_id, ANSWER_LIMIT).await,
                                    );
                                }
                            }
                        }
                        KeyCode::Char('r') => {} // loop refetches immediately
                        _ => {}
                    }
                }
            }
            Ok(false) => {}
            Err(e) => break Err(e.into()),
        }
    };

    ratatui::restore();
    result
}

fn draw(
    frame: &mut ratatui::Frame,
    runs: &[RunRow],
    state: &mut TableState,
    conn: &str,
    action: Option<&str>,
) {
    let areas = Layout::vertical([
        Constraint::Length(1),
        Constraint::Min(0),
        Constraint::Length(1),
    ])
    .split(frame.area());

    let total: f64 = runs.iter().map(|r| r.spent_usd).sum();
    let title = Line::from(format!(
        " tokenfuse top — {} run(s) · total spend {} ",
        runs.len(),
        fmt_usd(total)
    ))
    .bold();
    frame.render_widget(Paragraph::new(title), areas[0]);

    let header = Row::new(vec!["run", "spend / budget", "usage", "%", "steps", ""])
        .style(Style::default().add_modifier(Modifier::BOLD | Modifier::REVERSED));

    let rows: Vec<Row> = runs
        .iter()
        .map(|r| {
            let color = pct_color(r.pct_used, r.killed);
            let money = format!("{} / {}", fmt_usd(r.spent_usd), fmt_usd(r.budget_usd));
            let flag = if r.killed { "KILLED" } else { "" };
            Row::new(vec![
                Cell::from(r.run_id.clone()),
                Cell::from(money),
                Cell::from(bar(r.pct_used, 16)).style(Style::default().fg(color)),
                Cell::from(format!("{:.0}%", r.pct_used)),
                Cell::from(r.steps.to_string()),
                Cell::from(flag).style(Style::default().fg(Color::Red)),
            ])
        })
        .collect();

    let widths = [
        Constraint::Min(16),
        Constraint::Length(18),
        Constraint::Length(18),
        Constraint::Length(6),
        Constraint::Length(6),
        Constraint::Length(8),
    ];
    let table = Table::new(rows, widths)
        .header(header)
        .block(Block::bordered().title(" runs "))
        .row_highlight_style(Style::default().add_modifier(Modifier::REVERSED))
        .highlight_symbol("▶ ");
    frame.render_stateful_widget(table, areas[1], state);

    let action = action.map(|a| format!(" · {a}")).unwrap_or_default();
    let help = Line::from(format!(
        " {conn}{action}   │   ↑/↓ select · k/Enter kill · r refresh · q quit "
    ))
    .style(Style::default().fg(Color::DarkGray));
    frame.render_widget(Paragraph::new(help), areas[2]);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bar_fills_proportionally() {
        assert_eq!(bar(0.0, 4), "░░░░");
        assert_eq!(bar(100.0, 4), "████");
        assert_eq!(bar(50.0, 4), "██░░");
        // Over 100% clamps to full.
        assert_eq!(bar(250.0, 4), "████");
    }

    #[test]
    fn usd_scales_precision() {
        assert_eq!(fmt_usd(0.0105), "$0.0105");
        assert_eq!(fmt_usd(4.25), "$4.25");
        assert_eq!(fmt_usd(1847.0), "$1847");
    }

    #[test]
    fn color_thresholds() {
        assert_eq!(pct_color(10.0, false), Color::Green);
        assert_eq!(pct_color(90.0, false), Color::Yellow);
        assert_eq!(pct_color(120.0, false), Color::Red);
        assert_eq!(pct_color(50.0, true), Color::DarkGray);
    }

    #[test]
    fn run_row_parses_from_endpoint_json() {
        let json = r#"[{"run_id":"r1","budget_usd":5.0,"spent_usd":1.25,"reserved_usd":0.0,"remaining_usd":3.75,"steps":3,"pct_used":25.0,"killed":false}]"#;
        let rows: Vec<RunRow> = serde_json::from_str(json).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].run_id, "r1");
        assert_eq!(rows[0].steps, 3);
    }

    /// Invariant 189. A gateway that takes the connection and says nothing does not hold the
    /// screen, a kill it did not confirm is not called one, and a key in its URL is in no
    /// line of either.
    #[tokio::test]
    async fn a_silent_gateway_ends_the_wait_and_a_kill_is_not_claimed() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://u:MARK@{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((sock, _)) = listener.accept().await {
                held.push(sock);
            }
        });
        let client = crate::tls::client();
        let limit = Duration::from_millis(300);
        let (rows, killed) = tokio::time::timeout(Duration::from_secs(5), async {
            (
                fetch(&client, &base, limit).await,
                kill(&client, &base, "r1", limit).await,
            )
        })
        .await
        .expect("a limit ended both waits");
        assert_eq!(rows.err().unwrap(), "no answer within 300ms");
        assert_eq!(killed, "kill of r1 not confirmed: no answer within 300ms");
        // Nobody listens on port 1.
        let gone = kill(&client, "http://u:MARK@127.0.0.1:1", "r1", limit).await;
        assert!(gone.starts_with("kill of r1 not confirmed: "), "{gone}");
        assert!(!gone.contains("MARK"), "{gone}");
    }
}
