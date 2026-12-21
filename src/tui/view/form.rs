// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Public drafts live in their flow. Rebuild the visible rows after each change
//! so dependent choices never point at hidden controls.
use super::*;

pub(in crate::tui) trait Draft {
    fn title(&self) -> &'static str {
        ""
    }
    fn submit(&self) -> &'static str;
    fn submit_button(&self) -> bool {
        false
    }
    fn submit_hint(&self) -> &'static str {
        "Press Enter to continue."
    }
    fn fields(&mut self) -> Vec<Field<'_>>;
    /// Invalidate dependent selections after the field borrow ends.
    fn choice_changed(&mut self, _field: usize) {}
    fn summary(&self, _width: u16) -> Vec<Section> {
        Vec::new()
    }
    fn blocked(&self) -> Option<String> {
        None
    }
    fn details(&self) -> Option<&Screen> {
        None
    }
    fn uses_yubikey(&self) -> bool {
        false
    }
}

enum Value<'a> {
    Text(&'a mut String, fn(&str) -> Option<&'static str>),
    Choice(&'a mut usize, Vec<&'static str>),
    ReadOnlyChoice(&'static str),
    DisabledChoice(&'static str),
    Fixed(&'static str),
}

pub(in crate::tui) struct Field<'a> {
    group: Option<&'static str>,
    name: &'static str,
    hint: &'static str,
    value: Value<'a>,
}
#[implements("FR-007-AC-5")]
pub(in crate::tui) fn text<'a>(
    name: &'static str,
    value: &'a mut String,
    hint: &'static str,
) -> Field<'a> {
    Field {
        group: None,
        name,
        hint,
        value: Value::Text(value, |_| None),
    }
}
#[implements("FR-007-AC-5")]
pub(in crate::tui) fn choice<'a>(
    name: &'static str,
    index: &'a mut usize,
    options: impl IntoIterator<Item = &'static str>,
    hint: &'static str,
) -> Field<'a> {
    Field {
        group: None,
        name,
        hint,
        value: Value::Choice(index, options.into_iter().collect()),
    }
}
impl Field<'_> {
    #[implements("FR-007-AC-5")]
    pub(in crate::tui) fn group(mut self, title: &'static str) -> Self {
        self.group = Some(title);
        self
    }
    #[implements("FR-007-AC-5")]
    pub(in crate::tui) fn fixed(
        name: &'static str,
        value: &'static str,
        hint: &'static str,
    ) -> Self {
        Self {
            group: None,
            name,
            hint,
            value: Value::Fixed(value),
        }
    }
    #[implements("FR-007-AC-5")]
    pub(in crate::tui) fn read_only_choice(
        name: &'static str,
        value: &'static str,
        hint: &'static str,
        enabled: bool,
    ) -> Self {
        Self {
            value: if enabled {
                Value::ReadOnlyChoice(value)
            } else {
                Value::DisabledChoice(value)
            },
            ..Self::fixed(name, value, hint)
        }
    }
    #[implements("FR-007-AC-5")]
    pub(in crate::tui) fn check(mut self, validate: fn(&str) -> Option<&'static str>) -> Self {
        if let Value::Text(_, check) = &mut self.value {
            *check = validate;
        }
        self
    }
    #[implements("FR-007-AC-5")]
    pub(in crate::tui) fn atom(self) -> Self {
        self.check(|s| {
            crate::statement::validate_atom(s)
                .err()
                .map(|_| "Use 1-256 ASCII letters, digits or @ . _ : / + - without spaces.")
        })
    }
    #[implements("FR-007-AC-5")]
    pub(in crate::tui) fn fingerprint(self) -> Self {
        self.check(|s| {
            (!crate::statement::is_fingerprint(s))
                .then_some("Enter the full OpenSSH fingerprint beginning SHA256:")
        })
    }
    #[implements("FR-007-AC-5")]
    fn issue(&self) -> Option<String> {
        let Value::Text(value, validate) = &self.value else {
            return None;
        };
        if value.is_empty() {
            Some(format!("Enter {}.", self.name.to_lowercase()))
        } else {
            validate(value).map(String::from)
        }
    }
    #[implements("FR-007-AC-6")]
    fn value(&self, active: bool, width: usize) -> String {
        let option = match &self.value {
            Value::Fixed(value) => return value.to_string(),
            Value::ReadOnlyChoice(value) | Value::DisabledChoice(value) => *value,
            Value::Choice(index, options) => options[**index],
            Value::Text(value, _) => {
                let shown = safe_text(value);
                let start =
                    shown.floor_char_boundary(shown.len().saturating_sub(width.saturating_sub(2)));
                return format!(
                    "{}{}{}",
                    if start > 0 { "…" } else { "" },
                    &shown[start..],
                    if active { "▏" } else { "" }
                );
            }
        };
        if option.chars().count() + 4 > width {
            format!("‹{option}›")
        } else {
            format!("‹ {option} ›")
        }
    }
}

#[derive(Default)]
pub(in crate::tui) struct Editor {
    focus: usize,
    error: Option<String>,
    detail: bool,
}

impl Editor {
    #[implements("FR-007-AC-29")]
    pub(in crate::tui) fn shows_yubikey(&self, draft: &impl Draft) -> bool {
        !self.detail && draft.uses_yubikey()
    }

    #[implements("FR-007-AC-5", "FR-007-AC-6", "FR-007-AC-7", "FR-018-AC-2")]
    pub(in crate::tui) fn key(
        &mut self,
        draft: &mut impl Draft,
        app: &mut Dashboard,
        key: KeyCode,
    ) -> Interaction {
        if self.detail {
            if matches!(key, KeyCode::F(2) | KeyCode::Esc | KeyCode::Enter) {
                self.detail = false;
                app.scroll = 0;
            } else {
                app.scroll_key(key);
            }
            return Interaction::Pending;
        }
        if key == KeyCode::Esc {
            return Interaction::Back;
        }
        if key == KeyCode::F(2) {
            self.detail = draft.details().is_some();
            app.scroll = 0;
            return Interaction::Pending;
        }
        if app.scroll_key(key) {
            return Interaction::Pending;
        }
        app.scroll = 0;
        self.error = None;
        let mut fields = draft.fields();
        let count = fields.len();
        let next = |mut index: usize, step: usize| loop {
            index = (index + step) % (count + 1);
            // The submit action at count is always a stop.
            if index == count || !matches!(fields[index].value, Value::DisabledChoice(_)) {
                break index;
            }
        };
        match key {
            KeyCode::Up | KeyCode::BackTab => self.focus = next(self.focus, count),
            KeyCode::Down | KeyCode::Tab => self.focus = next(self.focus, 1),
            KeyCode::Enter if self.focus == count => {
                for (i, field) in fields.iter().enumerate() {
                    if let Some(issue) = field.issue() {
                        self.focus = i;
                        self.error = Some(issue);
                        return Interaction::Pending;
                    }
                }
                drop(fields);
                self.error = draft.blocked();
                if self.error.is_none() {
                    return Interaction::Submit;
                }
            }
            KeyCode::Enter => {
                self.error = fields[self.focus].issue();
                if self.error.is_none() {
                    self.focus = next(self.focus, 1);
                }
            }
            _ => {
                if let Some(field) = fields.get_mut(self.focus) {
                    match (&mut field.value, key) {
                        (Value::Text(s, _), KeyCode::Backspace) => {
                            s.pop();
                        }
                        (Value::Text(s, _), KeyCode::Char(c))
                            if (' '..='~').contains(&c) && s.len() < 4096 =>
                        {
                            s.push(c)
                        }
                        (Value::Choice(i, opts), KeyCode::Left | KeyCode::Right)
                            if opts.len() > 1 =>
                        {
                            let step = if key == KeyCode::Left {
                                opts.len() - 1
                            } else {
                                1
                            };
                            **i = (**i + step) % opts.len();
                            drop(fields);
                            draft.choice_changed(self.focus);
                        }
                        _ => {}
                    }
                }
            }
        }
        Interaction::Pending
    }

    #[implements(
        "FR-007-AC-1",
        "FR-007-AC-5",
        "FR-007-AC-6",
        "FR-007-AC-8",
        "FR-007-AC-26",
        "FR-007-AC-29"
    )]
    pub(in crate::tui) fn draw(
        &self,
        frame: &mut Frame<'_>,
        app: &Dashboard,
        draft: &mut impl Draft,
        usb: Option<UsbStatus>,
    ) {
        let palette = Palette { color: app.color };
        let area = frame.area();
        frame.render_widget(Block::default().style(palette.base()), area);
        if area.width < 20 || area.height < 7 {
            frame.render_widget(Paragraph::new("Enlarge terminal\nEsc goes back"), area);
            return;
        }
        let [header, body, footer] = Layout::vertical([
            Constraint::Length(2),
            Constraint::Min(1),
            Constraint::Length(2),
        ])
        .areas(area);
        let title = draft.title();
        let submit = draft.submit();
        let button = draft.submit_button();
        let has_details = draft.details().is_some();
        frame.render_widget(
            Paragraph::new(vec![
                wordmark(&palette),
                Line::styled(format!(" {title}"), palette.heading()),
            ]),
            header,
        );
        let body = body.inner(Margin::new(1, 0));
        if let Some(screen) = draft.details().filter(|_| self.detail) {
            let lines = section_lines(&screen.sections, &palette, body.width, false);
            details(frame, body, lines, &palette, app.scroll);
            let lines = key_lines(
                footer.width,
                vec![("PgUp/Dn", "Scroll"), ("Esc", "Return to setup")],
                palette.heading(),
            );
            let rows = u16::try_from(lines.len())
                .unwrap_or(footer.height)
                .min(footer.height);
            frame.render_widget(
                Paragraph::new(lines).style(palette.label()),
                Rect::new(footer.x, footer.bottom() - rows, footer.width, rows),
            );
            return;
        }
        let usb = usb.filter(|_| self.shows_yubikey(draft));
        let summary = draft.summary(body.width);
        let submit_hint = draft.submit_hint();
        let fields = draft.fields();
        let mut rows = Vec::new();
        let width = usize::from(body.width);
        let label_width = fields
            .iter()
            .map(|f| f.name.len())
            .max()
            .unwrap_or(0)
            .min(width / 2);
        let roomy = body.height >= 20;
        let mut selected = 0;
        let mut highlight = palette.selected();
        for (i, field) in fields.iter().enumerate() {
            if let Some(group) = field.group.filter(|_| roomy) {
                if i > 0 {
                    rows.push(ListItem::new(""));
                }
                rows.push(ListItem::new(group).style(palette.heading()));
            }
            if i == self.focus {
                selected = rows.len();
            }
            let gap = if width < 48 { " " } else { "  " };
            let value = field.value(
                i == self.focus,
                width.saturating_sub(label_width + 2 + gap.len()),
            );
            let name = field.name;
            let row = format!("{name:label_width$}{gap}{value}");
            let arrows = match field.value {
                Value::Choice(..) => {
                    Some(palette.ink(Color::Indexed(75)).add_modifier(Modifier::BOLD))
                }
                Value::ReadOnlyChoice(_) => Some(palette.label()),
                _ => None,
            };
            let lines = row
                .chars()
                .collect::<Vec<_>>()
                .chunks(width - 2)
                .map(|chunk| {
                    let Some(style) = arrows else {
                        return Line::raw(chunk.iter().collect::<String>());
                    };
                    let mut line = Line::default();
                    for part in
                        chunk.chunk_by(|a, b| !matches!(a, '‹' | '›') && !matches!(b, '‹' | '›'))
                    {
                        let text = part.iter().collect::<String>();
                        if matches!(part, ['‹'] | ['›']) {
                            line.push_span(Span::styled(text, style));
                        } else {
                            line.push_span(Span::raw(text));
                        }
                    }
                    line
                })
                .collect::<Vec<_>>();
            let mut item = ListItem::new(lines);
            if matches!(field.value, Value::DisabledChoice(_)) {
                item = item.style(if palette.color {
                    palette.ink(Color::Rgb(137, 149, 162))
                } else {
                    Style::default().add_modifier(Modifier::DIM)
                });
            } else if arrows.is_some() && i == self.focus {
                // A list highlight is applied after the spans and would erase the arrows' ink.
                item = item.style(highlight);
                highlight = Style::default();
            }
            rows.push(item);
        }
        if roomy {
            rows.push(ListItem::new(""));
        }
        if self.focus == fields.len() {
            selected = rows.len();
        }
        rows.push(if button {
            ListItem::new(format!("[ {submit} ]")).style(palette.tone(Tone::Positive).1)
        } else {
            ListItem::new(submit).style(palette.heading())
        });
        let mut state = ListState::default().with_selected(Some(selected));
        // Reserve the same space for every hint, including submission and errors.
        let rows_height =
            u16::try_from(rows.iter().map(ListItem::height).sum::<usize>()).unwrap_or(u16::MAX);
        let status_height = match body.height {
            24.. => 5,
            21.. => 4,
            12.. => 3,
            9.. => 2,
            _ => 1,
        };
        // Keep all six dual-key rows in view at 48×12, with a scrollable summary.
        let max_form = body.height.saturating_sub(status_height + 1).max(1);
        let height = rows_height.saturating_add(1).min(max_form);
        let [form, mut description, mut status] = Layout::vertical([
            Constraint::Length(height),
            Constraint::Min(0),
            Constraint::Length(status_height),
        ])
        .areas(body);
        // Keep the compact summary scrollable with one reserved guidance row.
        if status.height == 1 && description.height >= 2 {
            description.height -= 1;
            status.y -= 1;
        }
        frame.render_stateful_widget(
            List::new(rows)
                .highlight_symbol("› ")
                .style(palette.panel())
                .highlight_style(highlight),
            form,
            &mut state,
        );
        let hint = fields
            .get(self.focus)
            .map_or(submit_hint, |field| field.hint);
        let mut error = self.error.as_deref().map(|issue| format!("Check  {issue}"));
        if !summary.is_empty() {
            let padded = description.height >= 7;
            let vertical = u16::from(padded);
            let inset = if padded { 2 } else { 0 };
            let width = description.width.saturating_sub(inset * 2);
            let mut lines = section_lines(&summary, &palette, width, true);
            if let Some(status) = usb {
                // A compact summary can initially show only its heading. Keep
                // the observation visible there until the whole preview fits.
                let (label, tone) = usb_label(status);
                let tone = if status == UsbStatus::Observed(Usb::Absent) {
                    Tone::Negative
                } else {
                    tone
                };
                let (glyph, style) = palette.tone(tone);
                let badge = [
                    Span::styled(format!("{glyph} "), style),
                    Span::styled(
                        label,
                        if tone == Tone::Negative {
                            style
                        } else {
                            palette.label()
                        },
                    ),
                ];
                let compact =
                    lines.len() + 2 + usize::from(vertical) * 2 > usize::from(description.height);
                let row = lines.first_mut().filter(|_| compact);
                // Reserve the widest observation so hot-plug never reflows the list.
                let room = "   · YubiKey status unavailable".chars().count();
                if let Some(row) = row.filter(|row| row.width() + room <= usize::from(width)) {
                    row.push_span(Span::styled("   ", palette.label()));
                    row.spans.extend(badge);
                } else {
                    let mut badge_line = Line::raw("  ");
                    badge_line.spans.extend(badge);
                    if compact {
                        lines.insert(0, badge_line);
                    } else {
                        lines.push(Line::default());
                        lines.push(badge_line);
                    }
                }
            }
            let count = Paragraph::new(lines.clone())
                .wrap(Wrap { trim: false })
                .line_count(width);
            let padded_count = u16::try_from(count)
                .unwrap_or(u16::MAX)
                .saturating_add(2 * vertical);
            let gap = u16::from(padded && description.height > padded_count);
            // A compact, scrollable summary can hide the refusal. Keep the
            // submit error in the footer only when the summary may be clipped.
            if summary.iter().any(|section| {
                matches!(section, Section::Status {tone: Tone::Negative, value, ..} if Some(value) == self.error.as_ref())
            }) {
                error = self.error.clone().filter(|_| description.height < padded_count && app.scroll == 0);
            }
            let panel = Rect::new(
                description.x,
                description.y + gap,
                description.width,
                description.height.saturating_sub(gap).min(padded_count),
            );
            frame.render_widget(Block::default().style(palette.panel()), panel);
            details(
                frame,
                panel.inner(Margin::new(inset, vertical)),
                lines,
                &palette,
                app.scroll,
            );
        }
        let mut keys = vec![("↑↓", "Move")];
        if fields
            .get(self.focus)
            .is_some_and(|field| matches!(field.value, Value::Choice(..)))
        {
            keys.push(("←→", "Change"));
        }
        keys.push((
            "Enter",
            if self.focus == fields.len() {
                "Continue"
            } else {
                "Next"
            },
        ));
        if has_details {
            keys.push(("F2", "Details"));
        }
        keys.extend([("PgUp/Dn", "Scroll"), ("Esc", "Home")]);
        let shelf = footer_surface(
            frame,
            Rect::new(status.x, status.y, status.width, footer.bottom() - status.y),
            &palette,
            keys,
        );
        draw_status(frame, shelf, &palette, hint, error.as_deref(), app.scroll);
    }
}
#[implements("FR-007-AC-5", "FR-007-AC-6")]
fn draw_status(
    frame: &mut Frame<'_>,
    area: Rect,
    palette: &Palette,
    hint: &str,
    error: Option<&str>,
    offset: u16,
) {
    let (message, tone) = match error {
        Some(issue) => (format!("× {}", safe_text(issue)), Tone::Negative),
        None => (safe_text(hint), Tone::Neutral),
    };
    let mut inner = area;
    let style = if error.is_some() {
        palette.tone(tone).1
    } else {
        Style::default()
    };
    let text = Paragraph::new(message)
        .style(style)
        .wrap(Wrap { trim: true });
    let count = u16::try_from(text.line_count(inner.width)).unwrap_or(u16::MAX);
    if count < inner.height {
        inner.y += (inner.height - count) / 2;
        inner.height = count;
    }
    let max = count.saturating_sub(inner.height);
    let pos = offset.min(max);
    frame.render_widget(text.scroll((pos, 0)), inner);
    if max > 0 {
        let arrow = if pos == 0 {
            "↓"
        } else if pos == max {
            "↑"
        } else {
            "↕"
        };
        frame.render_widget(
            Paragraph::new(arrow).style(palette.heading()),
            Rect::new(inner.right(), inner.y, 1, 1),
        );
    }
}

#[implements("FR-007-AC-5", "FR-007-AC-6")]
fn details(
    frame: &mut Frame<'_>,
    area: Rect,
    lines: Vec<Line<'static>>,
    palette: &Palette,
    offset: u16,
) {
    if area.is_empty() {
        return;
    }
    let text = Paragraph::new(lines).wrap(Wrap { trim: false });
    let count = text.line_count(area.width);
    let mut body = area;
    let overflow = count > usize::from(area.height);
    let counter = overflow && area.height > 1;
    if counter {
        body.height -= 1;
    }
    let max = count.saturating_sub(usize::from(body.height));
    let pos = usize::from(offset).min(max);
    frame.render_widget(text.scroll((pos as u16, 0)), body);
    if counter {
        frame.render_widget(
            Paragraph::new(format!("PgUp/Dn  {}/{}", pos + 1, max + 1)).style(palette.label()),
            Rect::new(area.x, area.bottom() - 1, area.width, 1),
        );
    } else if overflow {
        // The form reserves a right gutter. Keep the only text row available.
        let arrow = if pos == 0 {
            "↓"
        } else if pos == max {
            "↑"
        } else {
            "↕"
        };
        frame.render_widget(
            Paragraph::new(arrow).style(palette.label()),
            Rect::new(area.right(), area.y, 1, 1),
        );
    }
}

#[cfg(test)]
mod tests;
