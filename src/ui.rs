//! Rendering.

use std::time::{Duration, Instant};

use ratatui::Frame;
use ratatui::layout::{Alignment, Constraint, Flex, Layout, Margin, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span, Text};
use ratatui::widgets::{
    Block, BorderType, Cell, Clear, List, ListItem, ListState, Paragraph, Row, Scrollbar, ScrollbarOrientation,
    ScrollbarState, Table, Wrap,
};

use crate::app::{App, Mode};
use crate::device::{Device, Sources, clean_instance_name, describe_service, looks_opaque};
use crate::kind;
use crate::scan::Task;

const ACCENT: Color = Color::Cyan;
const MUTED: Color = Color::DarkGray;
const SPINNER: &[&str] = &["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];

fn muted() -> Style {
    Style::new().fg(MUTED)
}

pub fn draw(f: &mut Frame, app: &mut App) {
    let [header, body, footer] =
        Layout::vertical([Constraint::Length(1), Constraint::Min(3), Constraint::Length(1)]).areas(f.area());

    draw_header(f, app, header);
    draw_footer(f, app, footer);

    if app.details {
        let lines = detail_lines(app);
        let (list, details) = if body.width >= 130 {
            let [l, d] = Layout::horizontal([Constraint::Min(60), Constraint::Length(52)]).areas(body);
            (l, d)
        } else {
            let height = to_u16(lines.len()).saturating_add(2).min(body.height / 2).max(5);
            let [l, d] = Layout::vertical([Constraint::Min(6), Constraint::Length(height)]).areas(body);
            (l, d)
        };
        draw_table(f, app, list);
        let block = Block::bordered()
            .border_type(BorderType::Rounded)
            .border_style(Style::new().fg(ACCENT))
            .title(Span::styled(" Details ", Style::new().bold()));
        f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }).block(block), details);
    } else {
        draw_table(f, app, body);
    }

    match &app.mode {
        Mode::Help => draw_help(f),
        Mode::Interfaces(cursor) => draw_interfaces(f, app, *cursor),
        Mode::Alias { ip, input, .. } => draw_alias(f, *ip, input),
        _ => {}
    }
}

fn draw_header(f: &mut Frame, app: &App, area: Rect) {
    let iface = app.current_iface();
    let left = Line::from(vec![
        // Reverse video: the badge is the accent colour with the terminal's own
        // background as its text, so it reads in light and dark themes alike.
        Span::styled(" giddy ", Style::new().fg(ACCENT).reversed().bold()),
        Span::styled(concat!(" v", env!("CARGO_PKG_VERSION"), "  "), muted()),
        Span::styled(iface.name.as_str(), Style::new().fg(ACCENT).bold()),
        Span::raw(" "),
        Span::raw(iface.cidr()),
    ]);

    let st = &app.status;
    let mut right: Vec<Span> = Vec::new();
    if st.busy() {
        right.push(Span::styled(SPINNER[app.frame % SPINNER.len()], Style::new().fg(ACCENT)));
        right.push(Span::raw(" "));
        let tasks: Vec<String> = st
            .running
            .iter()
            .map(|task| match task {
                Task::Sweep => {
                    let (done, total) = st.sweep.unwrap_or((0, 0));
                    format!("sweep {done}/{total}")
                }
                Task::Mdns => "mDNS".into(),
                Task::Ssdp => "SSDP".into(),
                Task::NetBios => "NetBIOS".into(),
                Task::Ubiquiti => "Ubiquiti".into(),
            })
            .collect();
        right.push(Span::raw(tasks.join(" · ")));
    } else if let Some(next) = st.next_at {
        let secs = next.saturating_duration_since(Instant::now()).as_secs();
        right.push(Span::styled(format!("● idle · next scan in {secs}s"), muted()));
    }
    right.push(Span::raw("  "));
    let count = app.devices.len();
    right.push(Span::styled(format!("{count} device{} ", if count == 1 { "" } else { "s" }), Style::new().bold()));
    let right = Line::from(right).alignment(Alignment::Right);

    f.render_widget(left, area);
    f.render_widget(right, area);
}

fn draw_footer(f: &mut Frame, app: &App, area: Rect) {
    let hints: &[(&str, &str)] = match app.mode {
        Mode::Filter => &[("type", "filter"), ("enter", "done"), ("esc", "clear")],
        Mode::Alias { .. } => &[("enter", "save (empty clears)"), ("esc", "cancel")],
        Mode::Interfaces(_) => &[("↑↓", "choose"), ("enter", "scan"), ("esc", "cancel")],
        Mode::Help => &[("any key", "close")],
        Mode::Normal => &[
            ("↑↓/jk", "move"),
            ("enter", "details"),
            ("/", "filter"),
            ("s", "sort"),
            ("a", "alias"),
            ("y/Y", "copy IP/MAC"),
            ("i", "interface"),
            ("r", "rescan"),
            ("?", "help"),
            ("q", "quit"),
        ],
    };
    let mut spans = vec![Span::raw(" ")];
    for (i, (key, label)) in hints.iter().enumerate() {
        if i > 0 {
            spans.push(Span::styled("  ", muted()));
        }
        spans.push(Span::styled(*key, Style::new().fg(ACCENT).bold()));
        spans.push(Span::styled(format!(" {label}"), muted()));
    }
    f.render_widget(Line::from(spans), area);

    if let Some((msg, _)) = &app.toast {
        let toast = Line::from(Span::styled(format!(" {msg} "), Style::new().fg(Color::Yellow).reversed()));
        // Display width, not char count, so wide characters size correctly.
        let width = to_u16(toast.width()).min(area.width);
        let toast_area = Rect { x: area.right() - width, width, ..area };
        f.render_widget(Clear, toast_area);
        f.render_widget(toast, toast_area);
    }
}

fn draw_table(f: &mut Frame, app: &mut App, area: Rect) {
    let total = app.devices.len();
    let mut title = vec![Span::styled(" Devices ", Style::new().bold())];
    if app.filter.is_empty() {
        title.push(Span::styled(format!("({total}) "), Style::new().fg(ACCENT)));
    } else {
        title.push(Span::styled(format!("({}/{total}) ", app.view.len()), Style::new().fg(ACCENT)));
    }
    if matches!(app.mode, Mode::Filter) || !app.filter.is_empty() {
        let cursor = if matches!(app.mode, Mode::Filter) { "▏" } else { "" };
        title.push(Span::styled("/", Style::new().fg(Color::Yellow).bold()));
        title.push(Span::styled(format!("{}{cursor} ", app.filter), Style::new().fg(Color::Yellow)));
    }
    let arrow = if app.sort_desc { "↓" } else { "↑" };
    let block = Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(muted())
        .title(Line::from(title))
        .title_top(Line::styled(format!(" sort: {} {arrow} ", app.sort.label()), muted()).right_aligned());

    let wide = area.width >= 110;
    let show_vendor = area.width >= 80;
    let show_type = area.width >= 95;
    let mut header = vec!["IP"];
    let mut widths = vec![Constraint::Length(15)];
    if show_type {
        header.push("Type");
        widths.push(Constraint::Length(10));
    }
    header.extend(["Name", "MAC"]);
    widths.extend([Constraint::Fill(3), Constraint::Length(17)]);
    if show_vendor {
        header.push("Manufacturer");
        widths.push(Constraint::Fill(2));
    }
    if wide {
        header.push("Via");
        widths.push(Constraint::Length(6));
    }
    header.push("Seen");
    widths.push(Constraint::Length(5));

    let stale_after = app.stale_after();
    let selected = app.table.selected();
    let rows = app.view.iter().enumerate().filter_map(|(i, ip)| app.devices.get(ip).map(|d| (i, d))).map(|(i, d)| {
        let stale = d.last_seen.elapsed() > stale_after;
        let mut cells = vec![Cell::from(d.ip.to_string())];
        if show_type {
            let label = kind::classify(d).map_or("", kind::Kind::label);
            cells.push(Cell::from(Span::styled(label, Style::new().fg(Color::Blue))));
        }
        cells.push(Cell::from(name_line(d)));
        cells.push(Cell::from(d.mac.map_or_default(|m| m.to_string())));
        if show_vendor {
            cells.push(Cell::from(vendor_span(d)));
        }
        if wide {
            cells.push(Cell::from(sources_line(d)));
        }
        cells.push(Cell::from(Line::from(ago(d.last_seen.elapsed())).right_aligned()));
        let mut row_style = if stale { muted() } else { Style::new() };
        // The selected row is drawn in reverse video, which reads in light and
        // dark terminal themes alike. It's set on the row, not as the table's
        // highlight style, so the marker below can switch it back off for
        // its own cell.
        if selected == Some(i) {
            row_style = row_style.add_modifier(Modifier::REVERSED);
        }
        Row::new(cells).style(row_style)
    });

    let table = Table::new(rows, widths)
        .header(Row::new(header).style(Style::new().fg(ACCENT).bold()).bottom_margin(0))
        .block(block)
        .column_spacing(2)
        .row_highlight_style(Style::new().add_modifier(Modifier::BOLD))
        .highlight_symbol(Span::styled("▌", Style::new().fg(ACCENT).not_reversed()));

    if app.view.is_empty() {
        f.render_widget(table, area);
        let msg = if !app.filter.is_empty() {
            "No devices match the filter".to_string()
        } else if app.status.busy() || app.status.cycles == 0 {
            format!("{} Discovering devices…", SPINNER[app.frame % SPINNER.len()])
        } else {
            "No devices found".to_string()
        };
        let inner = area.inner(Margin::new(1, 2));
        f.render_widget(Paragraph::new(msg).style(muted()).alignment(Alignment::Center), inner);
        return;
    }

    f.render_stateful_widget(table, area, &mut app.table);

    let visible = area.height.saturating_sub(3) as usize;
    if app.view.len() > visible {
        let mut sb = ScrollbarState::new(app.view.len().saturating_sub(visible)).position(app.table.offset());
        f.render_stateful_widget(
            Scrollbar::new(ScrollbarOrientation::VerticalRight).begin_symbol(None).end_symbol(None),
            area.inner(Margin::new(0, 1)),
            &mut sb,
        );
    }
}

fn name_line(d: &Device) -> Line<'_> {
    let mut spans = Vec::new();
    match d.display_name() {
        Some(name) if d.alias.is_some() => spans.push(Span::styled(name, Style::new().fg(Color::Yellow))),
        Some(name) => spans.push(Span::raw(name)),
        None => spans.push(Span::styled("—", muted())),
    }
    if d.is_gateway && !d.display_name().is_some_and(|n| n.to_lowercase().contains("gateway")) {
        spans.push(Span::styled(" gateway", Style::new().fg(Color::Magenta)));
    }
    if d.is_self {
        spans.push(Span::styled(" (this device)", Style::new().fg(Color::Green)));
    }
    Line::from(spans)
}

fn vendor_span(d: &Device) -> Span<'_> {
    match (d.manufacturer(), d.mac) {
        (Some(v), _) => Span::raw(v),
        (None, Some(m)) if m.is_local() => Span::styled("private address", muted().italic()),
        _ => Span::raw(""),
    }
}

/// Compact badges for the discovery mechanisms that saw a device.
fn sources_line(d: &Device) -> Line<'static> {
    let badge = |src: Sources, ch: &'static str, color: Color| {
        if d.sources.contains(src) { Span::styled(ch, Style::new().fg(color)) } else { Span::styled("·", muted()) }
    };
    Line::from(vec![
        badge(Sources::ARP, "A", Color::Blue),
        badge(Sources::MDNS, "M", Color::Green),
        badge(Sources::SSDP, "U", Color::Magenta),
        badge(Sources::TCP, "T", Color::Yellow),
        badge(Sources::NETBIOS, "N", Color::Red),
        badge(Sources::UBIQUITI, "D", Color::Cyan),
    ])
}

fn ago(d: Duration) -> String {
    let s = d.as_secs();
    match s {
        0..60 => format!("{s}s"),
        60..3600 => format!("{}m", s / 60),
        _ => format!("{}h", s / 3600),
    }
}

fn detail_lines(app: &App) -> Vec<Line<'static>> {
    let Some(d) = app.selected_device() else {
        return vec![Line::styled("No device selected", muted())];
    };

    let key = |k: &str| Span::styled(format!("{k:<13}"), muted());
    let mut lines: Vec<Line> = vec![
        Line::from(Span::styled(d.display_name().unwrap_or("Unnamed device").to_string(), Style::new().bold())),
        Line::raw(""),
    ];
    let mut field = |k: &str, v: Option<String>| {
        if let Some(v) = v.filter(|v| !v.is_empty()) {
            lines.push(Line::from(vec![key(k), Span::raw(v)]));
        }
    };
    field("IP", Some(d.ip.to_string()));
    field("MAC", d.mac.map(|m| if m.is_local() { format!("{m} (randomized)") } else { m.to_string() }));
    field("Type", kind::classify(d).map(|k| k.label().to_string()));
    field("Manufacturer", d.manufacturer().map(String::from));
    field("Model", d.model().map(String::from));
    field("mDNS host", d.mdns_host.as_ref().map(|h| format!("{h}.local")));
    field("NetBIOS name", d.netbios_name.clone());
    field("Workgroup", d.workgroup.clone());
    if let Some(ubnt) = &d.ubnt {
        field("UniFi name", ubnt.hostname.clone());
        field("Firmware", ubnt.firmware.clone());
    }
    field("DNS name", d.rdns.clone());
    if let Some(ssdp) = &d.ssdp {
        field("UPnP name", ssdp.friendly_name.clone());
        field("UPnP server", ssdp.server.clone());
    }
    if let Some(http) = &d.http {
        field("Web realm", http.realm.clone());
        field("Web title", http.title.clone());
        field("Web server", http.server.clone());
    }
    // "SSH-2.0-OpenSSH_9.6p1 Ubuntu…" -> "OpenSSH_9.6p1 Ubuntu…"
    field("SSH", d.ssh_banner.as_deref().map(|b| b.splitn(3, '-').nth(2).unwrap_or(b).to_string()));
    if !d.open_ports.is_empty() {
        let ports: Vec<String> = d.open_ports.iter().map(u16::to_string).collect();
        field("Open ports", Some(ports.join(", ")));
    }
    field("Seen via", Some(d.sources.labels().join(", ")));
    field("First seen", Some(format!("{} ago", ago(d.first_seen.elapsed()))));
    field("Last seen", Some(format!("{} ago", ago(d.last_seen.elapsed()))));

    if !d.services.is_empty() {
        lines.push(Line::raw(""));
        lines.push(Line::styled("Services", Style::new().fg(ACCENT).bold()));
        for (svc, instance) in &d.services {
            let mut spans = vec![Span::raw(format!("{:<20} ", describe_service(svc)))];
            let instance = clean_instance_name(instance);
            if !looks_opaque(&instance) {
                spans.push(Span::styled(instance, muted()));
            }
            lines.push(Line::from(spans));
        }
    }

    lines
}

/// Terminal dimensions are `u16`; saturate rather than wrap on huge counts.
fn to_u16(n: usize) -> u16 {
    u16::try_from(n).unwrap_or(u16::MAX)
}

fn popup(area: Rect, width: u16, height: u16) -> Rect {
    let [v] = Layout::vertical([Constraint::Length(height.min(area.height))]).flex(Flex::Center).areas(area);
    let [h] = Layout::horizontal([Constraint::Length(width.min(area.width))]).flex(Flex::Center).areas(v);
    h
}

fn popup_block(title: &str) -> Block<'_> {
    Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(Style::new().fg(ACCENT))
        .title(Span::styled(format!(" {title} "), Style::new().bold()))
}

fn draw_interfaces(f: &mut Frame, app: &App, cursor: usize) {
    let height = to_u16(app.ifaces.len()).saturating_add(2);
    let area = popup(f.area(), 56, height);
    let items: Vec<ListItem> = app
        .ifaces
        .iter()
        .enumerate()
        .map(|(i, iface)| {
            let mark = if i == app.iface { "● " } else { "  " };
            ListItem::new(Line::from(vec![
                Span::styled(mark, Style::new().fg(ACCENT)),
                Span::styled(format!("{:<18}", iface.name), Style::new().bold()),
                Span::raw(iface.cidr()),
            ]))
        })
        .collect();
    let list = List::new(items).block(popup_block("Interface")).highlight_style(Style::new().reversed().bold());
    let mut state = ListState::default().with_selected(Some(cursor));
    f.render_widget(Clear, area);
    f.render_stateful_widget(list, area, &mut state);
}

fn draw_alias(f: &mut Frame, ip: std::net::Ipv4Addr, input: &str) {
    let area = popup(f.area(), 50, 5);
    let text = Text::from(vec![
        Line::styled(format!("Name for {ip}:"), muted()),
        Line::from(vec![Span::raw(input), Span::styled("▏", Style::new().fg(ACCENT))]),
    ]);
    f.render_widget(Clear, area);
    f.render_widget(Paragraph::new(text).block(popup_block("Alias")), area);
}

fn draw_help(f: &mut Frame) {
    let keys: &[(&str, &str)] = &[
        ("↑ ↓  j k", "Move selection"),
        ("PgUp PgDn", "Page up / down"),
        ("g G", "First / last device"),
        ("Enter", "Toggle details panel"),
        ("/", "Filter by IP, name, MAC, vendor"),
        ("s  S", "Cycle sort column / reverse"),
        ("a", "Set alias for device (by MAC)"),
        ("y  Y", "Copy IP / MAC to clipboard"),
        ("i", "Choose network interface"),
        ("r", "Rescan now"),
        ("q  Ctrl-C", "Quit"),
    ];
    let mut lines: Vec<Line> = keys
        .iter()
        .map(|(k, v)| Line::from(vec![Span::styled(format!("{k:<12}"), Style::new().fg(ACCENT).bold()), Span::raw(*v)]))
        .collect();
    lines.push(Line::raw(""));
    lines.push(Line::styled("Via column:", muted()));
    lines.push(Line::from(vec![
        Span::styled("A", Style::new().fg(Color::Blue)),
        Span::styled(" ARP  ", muted()),
        Span::styled("M", Style::new().fg(Color::Green)),
        Span::styled(" mDNS  ", muted()),
        Span::styled("U", Style::new().fg(Color::Magenta)),
        Span::styled(" UPnP/SSDP  ", muted()),
        Span::styled("T", Style::new().fg(Color::Yellow)),
        Span::styled(" TCP  ", muted()),
        Span::styled("N", Style::new().fg(Color::Red)),
        Span::styled(" NetBIOS", muted()),
    ]));
    let area = popup(f.area(), 52, to_u16(lines.len()).saturating_add(2));
    f.render_widget(Clear, area);
    f.render_widget(Paragraph::new(lines).block(popup_block("Keys")), area);
}
