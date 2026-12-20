// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Public drafts live in their flow. Rebuild the visible rows after each change
//! so dependent choices never point at hidden controls.
use super::*;
use crate::tui::screens;

pub(in crate::tui) trait Draft {
    fn title(&self) -> &'static str;
    fn submit(&self) -> &'static str;
    fn fields(&mut self) -> Vec<Field<'_>>;
    /// Invalidate dependent selections after the field borrow ends.
    fn choice_changed(&mut self, _field: usize) {}
    fn summary(&self) -> Vec<Section> {
        Vec::new()
    }
    fn blocked(&self) -> Option<String> {
        None
    }
    fn details(&self) -> Option<&Screen> {
        None
    }
}

enum Value<'a> {
    Text(&'a mut String, fn(&str) -> Option<&'static str>),
    Choice(&'a mut usize, Vec<&'static str>),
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
        match &self.value {
            Value::Fixed(value) => value.to_string(),
            Value::Choice(index, options) => format!("‹ {} ›", options[**index]),
            Value::Text(value, _) => {
                let shown = safe_text(value);
                let start =
                    shown.floor_char_boundary(shown.len().saturating_sub(width.saturating_sub(2)));
                format!(
                    "{}{}{}",
                    if start > 0 { "…" } else { "" },
                    &shown[start..],
                    if active { "▏" } else { "" }
                )
            }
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
        match key {
            KeyCode::Up | KeyCode::BackTab => self.focus = (self.focus + count) % (count + 1),
            KeyCode::Down | KeyCode::Tab => self.focus = (self.focus + 1) % (count + 1),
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
                    self.focus += 1;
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

    #[implements("FR-007-AC-1", "FR-007-AC-5", "FR-007-AC-6", "FR-007-AC-8")]
    pub(in crate::tui) fn draw(
        &self,
        frame: &mut Frame<'_>,
        app: &Dashboard,
        draft: &mut impl Draft,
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
        let has_details = draft.details().is_some();
        let (orbit, _) = ORBIT[app.tick % ORBIT.len()];
        frame.render_widget(
            Paragraph::new(format!(" {orbit} S I G N E T  /  {title}")).style(palette.heading()),
            header,
        );
        let body = body.inner(ratatui::layout::Margin::new(1, 0));
        if let Some(screen) = draft.details().filter(|_| self.detail) {
            details(frame, body, &screen.sections, &palette, app.scroll);
            frame.render_widget(
                Paragraph::new(" PgUp/Dn Scroll   Esc Return to setup").style(palette.keycap()),
                footer,
            );
            return;
        }
        let mut summary = draft.summary();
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
            let value = field.value(i == self.focus, width.saturating_sub(label_width + 4));
            let name = field.name;
            let row = format!("{name:label_width$}  {value}");
            let lines = row
                .chars()
                .collect::<Vec<_>>()
                .chunks(width - 2)
                .map(|chunk| Line::raw(chunk.iter().collect::<String>()))
                .collect::<Vec<_>>();
            rows.push(ListItem::new(lines));
        }
        if roomy {
            rows.push(ListItem::new(""));
        }
        if self.focus == fields.len() {
            selected = rows.len();
        }
        rows.push(ListItem::new(submit).style(palette.heading()));
        let mut state = ListState::default().with_selected(Some(selected));
        let height = (rows.len() as u16 + 1)
            .min(body.height.saturating_sub(3))
            .max(1);
        let [form, description] =
            Layout::vertical([Constraint::Length(height), Constraint::Min(0)]).areas(body);
        frame.render_stateful_widget(
            List::new(rows)
                .highlight_symbol("› ")
                .style(palette.panel())
                .highlight_style(palette.selected()),
            form,
            &mut state,
        );
        if let Some(issue) = &self.error {
            summary.insert(0, screens::status("Check", issue, Tone::Negative));
        } else if let Some(field) = fields.get(self.focus) {
            summary.insert(0, Section::Note(field.hint.into()));
        }
        details(frame, description, &summary, &palette, app.scroll);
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
                "Submit"
            } else {
                "Next"
            },
        ));
        if has_details {
            keys.push(("F2", "Details"));
        }
        keys.extend([("PgUp/Dn", "Scroll"), ("Esc", "Home")]);
        draw_keys(frame, footer, keys, &palette);
    }
}
#[implements("FR-007-AC-5", "FR-007-AC-6")]
fn details(
    frame: &mut Frame<'_>,
    area: Rect,
    sections: &[Section],
    palette: &Palette,
    offset: u16,
) {
    let mut text = Paragraph::new(section_lines(sections, palette, area.width))
        .style(palette.base())
        .wrap(Wrap { trim: false });
    let count = text.line_count(area.width);
    let mut body = area;
    if count > usize::from(area.height) && area.height > 1 {
        body.height -= 1;
        let max = count - usize::from(body.height);
        let pos = usize::from(offset).min(max);
        text = text.scroll((pos as u16, 0));
        frame.render_widget(
            Paragraph::new(format!("PgUp/Dn  {}/{}", pos + 1, max + 1)).style(palette.label()),
            Rect::new(area.x, area.bottom() - 1, area.width, 1),
        );
    }
    frame.render_widget(text, body);
}

#[cfg(test)]
mod tests;
