//! `neptune-defi-wallet-cli ui`: the screens of `defi_screens`, drawn in the
//! terminal.
//!
//! An [`App`] holds what the user sees. It answers the terminal's events with
//! [`Effect`]s, which the command-line client carries out, and it touches neither
//! the terminal nor the network itself, so that tests drive it directly.
//!
//! A long value is shown with its middle replaced by `...`, but it is the whole
//! value that a double-click or the arrow keys highlight and that Ctrl+C copies.
//! Every key works under GNU screen and tmux: none is Ctrl-A or Ctrl-B, which
//! they take, nor a function key or an Alt combination, which they may garble,
//! and Esc, which they delay, has Ctrl-G beside it.

pub mod clipboard;

use std::collections::BTreeMap;
use std::collections::HashMap;
use std::time::Duration;
use std::time::Instant;

use neptune_primitives::network::Network;
use neptune_primitives::timestamp::Timestamp;
use neptune_rpc_api::model::common::RpcNativeCurrencyAmount;
use ratatui::crossterm::event::Event;
use ratatui::crossterm::event::KeyCode;
use ratatui::crossterm::event::KeyEvent;
use ratatui::crossterm::event::KeyEventKind;
use ratatui::crossterm::event::KeyModifiers;
use ratatui::crossterm::event::MouseButton;
use ratatui::crossterm::event::MouseEvent;
use ratatui::crossterm::event::MouseEventKind;
use ratatui::layout::Margin;
use ratatui::layout::Rect;
use ratatui::style::Modifier;
use ratatui::style::Style;
use ratatui::symbols::border;
use ratatui::text::Line;
use ratatui::text::Span;
use ratatui::widgets::Block;
use ratatui::widgets::Paragraph;
use ratatui::Frame;
use serde_json::json;
use serde_json::Value;
use tasm_lib::prelude::Digest;
use zeroize::Zeroizing;

use super::api;
use super::daemon::Failure;
use super::methods::entries;
use super::methods::plain;
use super::methods::Entry;
use super::methods::Field;
use super::methods::FieldType;
use super::methods::Method;
use super::methods::MethodResult;
use super::methods::Typed;
use super::screens::Screen;
use super::session::CallError;

/// The longest time between the two clicks of a double-click.
pub const DOUBLE_CLICK: Duration = Duration::from_millis(400);

/// The width of the menu, its border included.
const MENU_WIDTH: u16 = 20;

/// Borders of ASCII characters, which every terminal shows.
const ASCII: border::Set = border::Set {
    top_left: "+",
    top_right: "+",
    bottom_left: "+",
    bottom_right: "+",
    vertical_left: "|",
    vertical_right: "|",
    horizontal_top: "-",
    horizontal_bottom: "-",
};

/// What the client does for the app.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Effect {
    /// Call `neptune-defi-wallet`, and hand the answer to [`App::answered`].
    Call(Request),

    /// Put the text on the clipboard.
    Copy(String),

    Quit,
}

/// A call of `neptune-defi-wallet`, and what its answer is for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub method: String,
    pub params: Value,

    /// The password that the user typed, if the call is to prove knowledge of
    /// it.
    pub password: Option<Zeroizing<String>>,
    pub purpose: Purpose,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Purpose {
    /// The view of the open screen.
    View,

    /// An action of the open screen.
    Action(Method),

    /// Finding the transaction `id`, which an action asked for, among those that
    /// wait for approval.
    FindPending(Digest),

    /// Approving a transaction.
    Approve,
}

/// The part of the screen that takes the keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Focus {
    Menu,
    Values,
    Actions,
    Form,
    Password,
    Approval,
}

/// A form for an action's parameters.
#[derive(Debug, Clone)]
struct Form {
    method: Method,
    fields: Vec<FormField>,
    cursor: usize,
}

#[derive(Debug, Clone)]
struct FormField {
    param: String,

    /// For a parameter that is a list: the row, and the field of the row.
    row: Option<(usize, String)>,
    optional: bool,
    text: String,
}

impl FormField {
    fn label(&self) -> String {
        let optional = if self.optional { " (optional)" } else { "" };
        match &self.row {
            None => format!("{}{optional}", self.param),
            Some((row, name)) => format!("{} #{} {name}{optional}", self.param, row + 1),
        }
    }
}

/// One line of the screen's body.
#[derive(Debug, Clone, PartialEq, Eq)]
enum BodyLine {
    Text(String),

    /// The entry of this index among the screen's entries.
    Entry(usize),

    /// The action of this index.
    Action(usize),

    /// The form's field of this index.
    Field(usize),
}

/// The terminal client's state.
#[derive(Debug)]
pub struct App {
    title: String,
    network: Network,
    account: u32,
    screens: Vec<Screen>,

    /// The terminal's size.
    area: Rect,

    /// The screen that is open; the one after the last is Quit.
    menu: usize,
    focus: Focus,

    /// The lines of the view's result.
    view: Vec<Entry>,

    /// The last action's name, and the lines of its result.
    outcome: Option<(String, Vec<Entry>)>,

    /// The highlighted entry, among the view's and then the outcome's.
    highlighted: Option<usize>,
    action: usize,
    form: Option<Form>,

    /// A call refused for the password, and what the user typed so far.
    password: Option<(Request, Zeroizing<String>)>,
    approval: Option<api::Pending>,
    status: String,

    /// The time of the last click on an entry, and the entry.
    click: Option<(Instant, usize)>,
}

impl App {
    /// The app for the account `account` of a wallet on the network `network`,
    /// whose screens are `screens`, in a terminal of the size `area`. `title` is
    /// shown above the screens.
    pub fn new(
        title: String,
        network: Network,
        account: u32,
        screens: Vec<Screen>,
        area: Rect,
    ) -> Self {
        Self {
            title,
            network,
            account,
            screens,
            area,
            menu: 0,
            focus: Focus::Menu,
            view: vec![],
            outcome: None,
            highlighted: None,
            action: 0,
            form: None,
            password: None,
            approval: None,
            status: String::new(),
            click: None,
        }
    }

    /// What to do first: open the first screen.
    pub fn start(&mut self) -> Vec<Effect> {
        self.open(0)
    }

    /// The text of the status line.
    pub fn status(&self) -> &str {
        &self.status
    }

    pub fn set_status(&mut self, status: String) {
        self.status = status;
    }

    fn screen(&self) -> Option<&Screen> {
        self.screens.get(self.menu)
    }

    /// The entries of the view's result, then those of the last action's.
    fn entries(&self) -> Vec<&Entry> {
        let outcome = self.outcome.iter().flat_map(|(_, entries)| entries);
        self.view.iter().chain(outcome).collect()
    }

    /// Open the screen of index `index`, or quit after the last.
    fn open(&mut self, index: usize) -> Vec<Effect> {
        if index >= self.screens.len() {
            return vec![Effect::Quit];
        }
        self.menu = index;
        self.view.clear();
        self.outcome = None;
        self.highlighted = None;
        self.action = 0;
        self.form = None;
        self.approval = None;
        self.focus = match self.screens[index].view {
            Some(_) => Focus::Values,
            None => Focus::Actions,
        };
        self.refresh()
    }

    /// Call the open screen's view again.
    fn refresh(&mut self) -> Vec<Effect> {
        let Some(view) = self.screen().and_then(|screen| screen.view.clone()) else {
            return vec![];
        };
        let typed = view.filled(self.account, None);
        match view.read(&typed, self.network) {
            Ok(params) => vec![self.call(&view, params, Purpose::View)],
            Err(error) => {
                self.status = error;
                vec![]
            }
        }
    }

    /// The call of `method`, of the open screen, with `params`.
    fn call(&self, method: &Method, params: Value, purpose: Purpose) -> Effect {
        let dapp = self.screen().and_then(|screen| screen.dapp.clone());
        let (name, params) = match dapp {
            None => (method.name.clone(), params),
            Some(dapp) => {
                let request = api::AskDappRequest {
                    dapp,
                    account: self.account,
                    method: method.name.clone(),
                    params,
                };
                ("defi_askDapp".to_owned(), json!(request))
            }
        };
        Effect::Call(Request {
            method: name,
            params,
            password: None,
            purpose,
        })
    }

    /// Start the action of index `index`: open its form, or call it if it takes
    /// nothing that the user types.
    fn start_action(&mut self, index: usize) -> Vec<Effect> {
        let Some(method) = self.screen().and_then(|screen| screen.actions.get(index)) else {
            return vec![];
        };
        let method = method.clone();
        self.action = index;
        let entries = self.entries();
        let row = self
            .highlighted
            .and_then(|index| entries.get(index))
            .map(|entry| &entry.row);
        let filled = method.filled(self.account, row);
        let mut fields = vec![];
        for param in &method.params {
            match &param.field_type {
                FieldType::Rows(row_fields) => fields.extend(row_of(&param.name, row_fields, 0)),
                _ => fields.push(FormField {
                    param: param.name.clone(),
                    row: None,
                    optional: param.optional,
                    text: match filled.get(&param.name) {
                        Some(Typed::Text(text)) => text.clone(),
                        _ => String::new(),
                    },
                }),
            }
        }
        let form = Form {
            method,
            fields,
            cursor: 0,
        };
        let typed_by_user = |field: &FormField| field.param != "account";
        if form.fields.iter().any(typed_by_user) {
            self.form = Some(form);
            self.focus = Focus::Form;
            vec![]
        } else {
            self.submit(form)
        }
    }

    /// Call the form's method with what the user typed.
    fn submit(&mut self, form: Form) -> Vec<Effect> {
        let mut typed = HashMap::new();
        let mut rows: HashMap<String, BTreeMap<usize, HashMap<String, String>>> = HashMap::new();
        for field in &form.fields {
            match &field.row {
                None => {
                    typed.insert(field.param.clone(), Typed::Text(field.text.clone()));
                }
                Some((row, name)) => {
                    let row = rows.entry(field.param.clone()).or_default().entry(*row);
                    row.or_default().insert(name.clone(), field.text.clone());
                }
            }
        }
        for (param, rows) in rows {
            let rows = rows
                .into_values()
                .filter(|row| row.values().any(|text| !text.is_empty()));
            typed.insert(param, Typed::Rows(rows.collect()));
        }
        match form.method.read(&typed, self.network) {
            Ok(params) => {
                self.status = format!("Calling {}...", form.method.name);
                let call = self.call(&form.method, params, Purpose::Action(form.method.clone()));
                self.form = Some(form);
                vec![call]
            }
            Err(error) => {
                self.status = error;
                self.form = Some(form);
                self.focus = Focus::Form;
                vec![]
            }
        }
    }

    /// Hand the app the answer to `request`.
    pub fn answered(&mut self, request: Request, answer: Result<Value, CallError>) -> Vec<Effect> {
        let result = match answer {
            Err(CallError::Refused(failure))
                if failure.code() == Failure::PASSWORD_NEEDED && request.password.is_none() =>
            {
                self.status = "This takes the password; Enter sends it.".to_owned();
                self.password = Some((request, Zeroizing::new(String::new())));
                self.focus = Focus::Password;
                return vec![];
            }
            Err(error) => {
                self.status = plain(&error.to_string());
                if matches!(request.purpose, Purpose::Action(_)) && self.form.is_some() {
                    self.focus = Focus::Form;
                }
                return vec![];
            }
            Ok(result) => result,
        };
        match request.purpose {
            Purpose::View => {
                if let Some(view) = self.screen().and_then(|screen| screen.view.as_ref()) {
                    match entries(&view.result, &result) {
                        Ok(entries) => {
                            self.view = entries;
                            let count = self.entries().len();
                            self.highlighted = self.highlighted.filter(|index| *index < count);
                        }
                        Err(error) => self.status = error,
                    }
                }
            }
            Purpose::Action(method) => {
                self.form = None;
                self.focus = Focus::Values;
                if method.result == MethodResult::Transaction {
                    return match serde_json::from_value::<api::Asked>(result) {
                        Ok(api::Asked { id }) => vec![Effect::Call(Request {
                            method: "defi_pending".to_owned(),
                            params: json!([]),
                            password: None,
                            purpose: Purpose::FindPending(id),
                        })],
                        Err(error) => {
                            self.status = error.to_string();
                            vec![]
                        }
                    };
                }
                self.show_outcome(&method.name, &method.result, &result);
                return self.refresh();
            }
            Purpose::FindPending(id) => {
                let pending: Vec<api::Pending> = serde_json::from_value(result).unwrap_or_default();
                match pending.into_iter().find(|pending| pending.id == id) {
                    Some(pending) => {
                        self.approval = Some(pending);
                        self.focus = Focus::Approval;
                    }
                    None => {
                        self.status =
                            "It needs no approval; History shows how far it is.".to_owned();
                    }
                }
            }
            Purpose::Approve => {
                self.approval = None;
                self.focus = Focus::Values;
                let sent = MethodResult::Record(vec![
                    Field::new("id", FieldType::Hash),
                    Field::new("fee", FieldType::Amount),
                    Field::new("retirement", FieldType::Date),
                ]);
                self.show_outcome("defi_approve", &sent, &result);
                return self.refresh();
            }
        }
        vec![]
    }

    /// Show the result `result` of the action `name`, and highlight its first
    /// value.
    fn show_outcome(&mut self, name: &str, result_type: &MethodResult, result: &Value) {
        match entries(result_type, result) {
            Ok(outcome) => {
                let first = outcome.iter().position(|entry| entry.value.is_some());
                self.highlighted = first.map(|first| self.view.len() + first);
                self.outcome = Some((name.to_owned(), outcome));
                self.status = match self.highlighted {
                    Some(_) => format!("{name} is done. Ctrl+C copies the highlighted value."),
                    None => format!("{name} is done."),
                };
            }
            Err(error) => self.status = error,
        }
    }

    /// Answer the terminal's event `event`, which came at `now`.
    pub fn handle(&mut self, event: Event, now: Instant) -> Vec<Effect> {
        match event {
            Event::Key(key) if key.kind == KeyEventKind::Press => {
                self.status.clear();
                self.key(key)
            }
            Event::Paste(text) => {
                self.status.clear();
                let text: String = text
                    .chars()
                    .filter(|character| !character.is_control())
                    .collect();
                self.type_text(&text);
                vec![]
            }
            Event::Mouse(mouse) => self.mouse(mouse, now),
            Event::Resize(width, height) => {
                self.area = Rect::new(0, 0, width, height);
                vec![]
            }
            _ => vec![],
        }
    }

    /// Add `text` to the focused field, if a field has the focus.
    fn type_text(&mut self, text: &str) {
        match self.focus {
            Focus::Form => {
                if let Some(form) = &mut self.form {
                    form.fields[form.cursor].text.push_str(text);
                }
            }
            Focus::Password => {
                if let Some((_, typed)) = &mut self.password {
                    typed.push_str(text);
                }
            }
            _ => {}
        }
    }

    fn key(&mut self, key: KeyEvent) -> Vec<Effect> {
        let control = key.modifiers.contains(KeyModifiers::CONTROL);
        if control && key.code == KeyCode::Char('c') {
            return self.copy();
        }
        if key.code == KeyCode::Esc || (control && key.code == KeyCode::Char('g')) {
            self.back();
            return vec![];
        }
        match self.focus {
            Focus::Form => self.form_key(key, control),
            Focus::Password => self.password_key(key),
            Focus::Approval => self.approval_key(key),
            Focus::Menu | Focus::Values | Focus::Actions => self.browse_key(key, control),
        }
    }

    /// Copy the highlighted value, if one is.
    fn copy(&mut self) -> Vec<Effect> {
        let entries = self.entries();
        let value = self
            .highlighted
            .filter(|_| self.focus == Focus::Values)
            .and_then(|index| entries.get(index))
            .and_then(|entry| entry.value.clone());
        match value {
            Some(value) => vec![Effect::Copy(value)],
            None => {
                self.status = "Nothing is highlighted; a double-click or the arrow keys \
                               highlight a value."
                    .to_owned();
                vec![]
            }
        }
    }

    /// Leave what has the focus for what is around it.
    fn back(&mut self) {
        self.focus = match self.focus {
            Focus::Password if self.form.is_some() => Focus::Form,
            Focus::Form | Focus::Password | Focus::Approval => {
                self.form = None;
                self.approval = None;
                Focus::Values
            }
            Focus::Values | Focus::Actions | Focus::Menu => Focus::Menu,
        };
        self.password = None;
    }

    /// The keys in the menu, the values and the actions.
    fn browse_key(&mut self, key: KeyEvent, control: bool) -> Vec<Effect> {
        let values = self.value_indices();
        let actions = self.screen().map_or(0, |screen| screen.actions.len());
        match (self.focus, key.code) {
            (_, KeyCode::Char('q')) if !control => return vec![Effect::Quit],
            (_, KeyCode::Char('r')) if control => return self.refresh(),
            (Focus::Menu, KeyCode::Up) => self.menu = self.menu.saturating_sub(1),
            (Focus::Menu, KeyCode::Down) => self.menu = (self.menu + 1).min(self.screens.len()),
            (Focus::Menu, KeyCode::Enter | KeyCode::Right | KeyCode::Tab) => {
                return self.open(self.menu)
            }
            (Focus::Values, KeyCode::Up | KeyCode::Down) => {
                let position = self
                    .highlighted
                    .and_then(|highlighted| values.iter().position(|index| *index == highlighted));
                let position = match (key.code, position) {
                    (KeyCode::Up, Some(position)) => position.saturating_sub(1),
                    (KeyCode::Down, Some(position)) => (position + 1).min(values.len() - 1),
                    _ => 0,
                };
                self.highlighted = values.get(position).copied();
            }
            (Focus::Values, KeyCode::Enter) => return self.enter_value(),
            (Focus::Values, KeyCode::Tab) if actions > 0 => self.focus = Focus::Actions,
            (Focus::Values, KeyCode::BackTab | KeyCode::Left) => self.focus = Focus::Menu,
            (Focus::Actions, KeyCode::Up) => self.action = self.action.saturating_sub(1),
            (Focus::Actions, KeyCode::Down) => {
                self.action = (self.action + 1).min(actions.saturating_sub(1));
            }
            (Focus::Actions, KeyCode::Enter) => return self.start_action(self.action),
            (Focus::Actions, KeyCode::Tab | KeyCode::Left) => self.focus = Focus::Menu,
            (Focus::Actions, KeyCode::BackTab) => self.focus = Focus::Values,
            _ => {}
        }
        vec![]
    }

    /// The indices of the entries that have a value.
    fn value_indices(&self) -> Vec<usize> {
        let entries = self.entries();
        (0..entries.len())
            .filter(|index| entries[*index].value.is_some())
            .collect()
    }

    /// Enter on a highlighted value: on the screen of the transactions that wait
    /// for approval, show the one of its row.
    fn enter_value(&mut self) -> Vec<Effect> {
        let is_approvals = self.screen().is_some_and(|screen| {
            let view = screen.view.as_ref().map(|view| view.name.as_str());
            screen.dapp.is_none() && view == Some("defi_pending")
        });
        let entries = self.entries();
        let row = self.highlighted.and_then(|index| entries.get(index));
        let pending = row.and_then(|entry| serde_json::from_value(json!(entry.row)).ok());
        if let (true, Some(pending)) = (is_approvals, pending) {
            self.approval = Some(pending);
            self.focus = Focus::Approval;
        }
        vec![]
    }

    fn form_key(&mut self, key: KeyEvent, control: bool) -> Vec<Effect> {
        let Some(form) = &mut self.form else {
            return vec![];
        };
        let last = form.fields.len().saturating_sub(1);
        match key.code {
            KeyCode::Tab | KeyCode::Down => form.cursor = (form.cursor + 1).min(last),
            KeyCode::BackTab | KeyCode::Up => form.cursor = form.cursor.saturating_sub(1),
            KeyCode::Backspace => {
                form.fields[form.cursor].text.pop();
            }
            KeyCode::Enter => {
                let form = self.form.take().unwrap();
                return self.submit(form);
            }
            KeyCode::Char('n') if control => add_row(form),
            KeyCode::Char(character) if !control => form.fields[form.cursor].text.push(character),
            _ => {}
        }
        vec![]
    }

    fn password_key(&mut self, key: KeyEvent) -> Vec<Effect> {
        let control = key.modifiers.contains(KeyModifiers::CONTROL);
        match key.code {
            KeyCode::Enter => {
                let Some((request, typed)) = self.password.take() else {
                    return vec![];
                };
                self.focus = Focus::Values;
                self.status = format!("Calling {}...", request.method);
                return vec![Effect::Call(Request {
                    password: Some(typed),
                    ..request
                })];
            }
            KeyCode::Backspace => {
                if let Some((_, typed)) = &mut self.password {
                    typed.pop();
                }
            }
            KeyCode::Char(character) if !control => self.type_text(&character.to_string()),
            _ => {}
        }
        vec![]
    }

    fn approval_key(&mut self, key: KeyEvent) -> Vec<Effect> {
        let Some(pending) = &self.approval else {
            return vec![];
        };
        if key.code != KeyCode::Enter {
            return vec![];
        }
        let request = api::ApproveRequest {
            id: pending.id,
            mast_hash: pending.mast_hash,
        };
        self.status = "Approving...".to_owned();
        vec![Effect::Call(Request {
            method: "defi_approve".to_owned(),
            params: json!(request),
            password: None,
            purpose: Purpose::Approve,
        })]
    }

    fn mouse(&mut self, mouse: MouseEvent, now: Instant) -> Vec<Effect> {
        let layout = Layout::of(self.area);
        let up = KeyEvent::new(KeyCode::Up, KeyModifiers::NONE);
        let down = KeyEvent::new(KeyCode::Down, KeyModifiers::NONE);
        match mouse.kind {
            MouseEventKind::ScrollUp => return self.key(up),
            MouseEventKind::ScrollDown => return self.key(down),
            MouseEventKind::Down(MouseButton::Left) => {}
            _ => return vec![],
        }
        let at = (mouse.column, mouse.row).into();
        if layout.menu.contains(at) {
            let index = usize::from(mouse.row - layout.menu.y);
            if index <= self.screens.len() {
                return self.open(index);
            }
            return vec![];
        }
        if !layout.body.contains(at) {
            return vec![];
        }
        let lines = self.body();
        let offset = self.offset(&lines, layout.body.height);
        let line = lines.get(offset + usize::from(mouse.row - layout.body.y));
        match line {
            Some(BodyLine::Entry(index)) => {
                let index = *index;
                let is_double = self
                    .click
                    .is_some_and(|(then, clicked)| clicked == index && now - then <= DOUBLE_CLICK);
                self.click = Some((now, index));
                if is_double && self.entries()[index].value.is_some() {
                    self.highlighted = Some(index);
                    self.focus = Focus::Values;
                    self.status = "Ctrl+C copies the highlighted value.".to_owned();
                }
            }
            Some(BodyLine::Action(index)) => return self.start_action(*index),
            Some(BodyLine::Field(index)) => {
                if let Some(form) = &mut self.form {
                    form.cursor = *index;
                    self.focus = Focus::Form;
                }
            }
            _ => {}
        }
        vec![]
    }

    /// The lines of the screen's body.
    fn body(&self) -> Vec<BodyLine> {
        let text = |text: String| BodyLine::Text(text);
        let mut lines = vec![];
        if let (Focus::Approval, Some(pending)) = (self.focus, &self.approval) {
            lines.push(text(
                "A dapp's transaction waits for your approval:".to_owned(),
            ));
            lines.extend(
                pending_lines(pending)
                    .into_iter()
                    .map(|line| text(plain(&line))),
            );
            lines.push(text(String::new()));
            lines.push(text(
                "Enter approves it. Esc leaves it waiting; defi_cancel rejects it.".to_owned(),
            ));
            return lines;
        }
        if let (Focus::Password, Some((request, typed))) = (self.focus, &self.password) {
            lines.push(text(format!("{} takes the password.", request.method)));
            lines.push(text(format!(
                "password: {}",
                "*".repeat(typed.chars().count())
            )));
            return lines;
        }
        if let (Focus::Form, Some(form)) = (self.focus, &self.form) {
            lines.push(text(format!("{}: {}", form.method.name, form.method.help)));
            lines.push(text(String::new()));
            lines.extend((0..form.fields.len()).map(BodyLine::Field));
            lines.push(text(String::new()));
            let rows = form.fields.iter().any(|field| field.row.is_some());
            let more = if rows { "  Ctrl-N another row" } else { "" };
            lines.push(text(format!("Enter sends it{more}")));
            return lines;
        }
        let Some(screen) = self.screen() else {
            return lines;
        };
        lines.push(text(screen.help.clone()));
        lines.push(text(String::new()));
        lines.extend((0..self.view.len()).map(BodyLine::Entry));
        if let Some((name, outcome)) = &self.outcome {
            lines.push(text(String::new()));
            lines.push(text(format!("Result of {name}:")));
            let first = self.view.len();
            lines.extend((first..first + outcome.len()).map(BodyLine::Entry));
        }
        if !screen.actions.is_empty() {
            lines.push(text(String::new()));
            lines.push(text("Actions:".to_owned()));
            lines.extend((0..screen.actions.len()).map(BodyLine::Action));
        }
        lines
    }

    /// The first of `lines` shown in a body of the height `height`, so that the
    /// line with the focus is shown.
    fn offset(&self, lines: &[BodyLine], height: u16) -> usize {
        let focused = match self.focus {
            Focus::Values => self.highlighted.map(BodyLine::Entry),
            Focus::Actions => Some(BodyLine::Action(self.action)),
            Focus::Form => self.form.as_ref().map(|form| BodyLine::Field(form.cursor)),
            _ => None,
        };
        let line = focused.and_then(|focused| lines.iter().position(|line| *line == focused));
        (line.unwrap_or(0) + 1).saturating_sub(usize::from(height))
    }

    /// The keys that work where the focus is.
    fn hints(&self) -> &'static str {
        match self.focus {
            Focus::Menu => "Up/Down choose  Enter open  q quit",
            Focus::Values => {
                "Up/Down highlight  Ctrl+C copy  Tab actions  Ctrl-R refresh  Esc menu"
            }
            Focus::Actions => "Up/Down choose  Enter start  Shift-Tab values  Esc menu",
            Focus::Form => "Tab next field  Shift-Tab back  Enter send  Esc or Ctrl-G cancel",
            Focus::Password => "Enter send  Esc or Ctrl-G cancel",
            Focus::Approval => "Enter approve  Esc or Ctrl-G back",
        }
    }
}

/// The fields of the row `row` of the list parameter `param`.
fn row_of(param: &str, fields: &[Field], row: usize) -> Vec<FormField> {
    let field = |field: &Field| FormField {
        param: param.to_owned(),
        row: Some((row, field.name.clone())),
        optional: field.optional,
        text: String::new(),
    };
    fields.iter().map(field).collect()
}

/// Add a row to the list that the cursor is in, or else to the form's first list.
fn add_row(form: &mut Form) {
    let in_list = |field: &FormField| field.row.is_some();
    let current = &form.fields[form.cursor];
    let param = match in_list(current) {
        true => current.param.clone(),
        false => match form.fields.iter().find(|field| in_list(field)) {
            Some(field) => field.param.clone(),
            None => return,
        },
    };
    let Some(Field {
        field_type: FieldType::Rows(fields),
        ..
    }) = form.method.params.iter().find(|field| field.name == param)
    else {
        return;
    };
    let last = form
        .fields
        .iter()
        .rposition(|field| field.param == param)
        .unwrap();
    let rows = form.fields[last].row.as_ref().map_or(0, |(row, _)| row + 1);
    form.cursor = last + 1;
    form.fields
        .splice(last + 1..last + 1, row_of(&param, fields, rows));
}

/// Where the parts of the screen are.
struct Layout {
    title: Rect,
    menu: Rect,
    body: Rect,
    status: Rect,
    menu_box: Rect,
    body_box: Rect,
}

impl Layout {
    fn of(area: Rect) -> Self {
        let boxes = area.height.saturating_sub(2);
        let menu_width = MENU_WIDTH.min(area.width);
        let menu_box = Rect::new(0, 1, menu_width, boxes);
        let body_box = Rect::new(menu_width, 1, area.width - menu_width, boxes);
        let inside = Margin::new(1, 1);
        Self {
            title: Rect::new(0, 0, area.width, area.height.min(1)),
            menu: menu_box.inner(inside),
            body: body_box.inner(inside),
            status: Rect::new(
                0,
                area.height.saturating_sub(1),
                area.width,
                area.height.min(1),
            ),
            menu_box,
            body_box,
        }
    }
}

/// `text` in `width` characters at most: whole if it fits, and else its first and
/// last characters with `...` between them.
pub fn fit(text: &str, width: usize) -> String {
    let characters: Vec<char> = text.chars().collect();
    if characters.len() <= width {
        return text.to_owned();
    }
    if width < 5 {
        return characters[..width].iter().collect();
    }
    let tail = (width - 3) / 2;
    let head = width - 3 - tail;
    let head: String = characters[..head].iter().collect();
    let tail: String = characters[characters.len() - tail..].iter().collect();
    format!("{head}...{tail}")
}

/// The first `width` characters of `text`, for text that is read from its start
/// rather than copied, such as help.
fn cut(text: &str, width: usize) -> String {
    text.chars().take(width).collect()
}

/// Draw `app` on `frame`.
pub fn draw(app: &App, frame: &mut Frame) {
    let layout = Layout::of(frame.area());
    let reversed = Style::new().add_modifier(Modifier::REVERSED);
    let bold = Style::new().add_modifier(Modifier::BOLD);

    frame.render_widget(Paragraph::new(app.title.as_str()).style(bold), layout.title);

    let mut menu: Vec<Line> = vec![];
    let names = app.screens.iter().map(|screen| plain(&screen.name));
    for (index, name) in names.chain(["Quit".to_owned()]).enumerate() {
        let marker = if index == app.menu { ">" } else { " " };
        let style = match (index == app.menu, app.focus == Focus::Menu) {
            (true, true) => reversed,
            (true, false) => bold,
            (false, _) => Style::new(),
        };
        menu.push(Line::styled(format!("{marker}{name}"), style));
    }
    let menu_block = Block::bordered().border_set(ASCII).title("Menu");
    frame.render_widget(Paragraph::new(menu).block(menu_block), layout.menu_box);

    let lines = app.body();
    let offset = app.offset(&lines, layout.body.height);
    let width = usize::from(layout.body.width);
    let entries = app.entries();
    let actions = app
        .screen()
        .map(|screen| &screen.actions[..])
        .unwrap_or(&[]);
    let mut shown = vec![];
    for line in lines.iter().skip(offset) {
        shown.push(match line {
            BodyLine::Text(text) => Line::raw(cut(text, width)),
            BodyLine::Entry(index) => {
                let entry = entries[*index];
                let label = entry.label();
                let room = width.saturating_sub(label.chars().count());
                let value = fit(entry.value.as_deref().unwrap_or(""), room);
                let style = match app.highlighted == Some(*index) {
                    true => reversed,
                    false => Style::new(),
                };
                Line::from(vec![Span::raw(label), Span::styled(value, style)])
            }
            BodyLine::Action(index) => {
                let action = &actions[*index];
                let text = cut(&format!("{}  {}", action.name, action.help), width);
                let style = match (app.focus == Focus::Actions, *index == app.action) {
                    (true, true) => reversed,
                    _ => Style::new(),
                };
                Line::styled(text, style)
            }
            BodyLine::Field(index) => {
                let Some(form) = &app.form else {
                    continue;
                };
                let field = &form.fields[*index];
                let label = format!("{}: ", field.label());
                let room = width.saturating_sub(label.chars().count() + 2);
                let style = match *index == form.cursor {
                    true => reversed,
                    false => Style::new(),
                };
                let text = format!("[{}]", fit(&field.text, room));
                Line::from(vec![Span::raw(label), Span::styled(text, style)])
            }
        });
    }
    let title = app
        .screen()
        .map_or("Quit".to_owned(), |screen| plain(&screen.name));
    let body_block = Block::bordered().border_set(ASCII).title(title);
    frame.render_widget(Paragraph::new(shown).block(body_block), layout.body_box);

    let status = match app.status.is_empty() {
        true => app.hints().to_owned(),
        false => app.status.clone(),
    };
    let status = cut(&status, usize::from(layout.status.width));
    frame.render_widget(Paragraph::new(status), layout.status);
}

/// An amount of NPT, as the user reads it.
pub fn npt(amount: RpcNativeCurrencyAmount) -> String {
    format!("{} NPT", api::exact(amount.0))
}

/// A time, or "never".
pub fn date(timestamp: Option<Timestamp>) -> String {
    timestamp.map_or("never".to_owned(), |timestamp| timestamp.standard_format())
}

/// The coins besides NPT, each after a comma.
pub fn others(coins: &[api::OtherCoins]) -> String {
    coins
        .iter()
        .map(|coins| match &coins.description {
            Some(description) => format!(", {}", plain(description)),
            None => format!(", coins of type script {}", coins.type_script_hash.to_hex()),
        })
        .collect()
}

/// What a dapp's transaction does, in `neptune-defi-wallet`'s fixed words. Only
/// the last line and the descriptions of coins are the dapp's words, and they are
/// shown without control and reordering characters, even if
/// `neptune-defi-wallet` left some in.
pub fn pending_lines(pending: &api::Pending) -> Vec<String> {
    let summary = &pending.summary;
    let mut lines = vec![
        pending.id.to_hex(),
        format!("  by:       {}", pending.dapp),
        format!("  account:  {}", pending.account),
        format!("  expires:  {}", date(Some(pending.expires))),
        format!("  costs:    {}", npt(summary.net_npt)),
        format!("  fee:      {}", npt(summary.fee)),
    ];
    if !summary.spent.is_empty() {
        let spent = others(&summary.spent);
        lines.push(format!("  spends:   {}", spent.trim_start_matches(", ")));
    }
    if !summary.returned.is_empty() {
        let returned = others(&summary.returned);
        lines.push(format!("  returns:  {}", returned.trim_start_matches(", ")));
    }
    for input in &summary.foreign_inputs {
        lines.push(format!(
            "  spends what is not yours: {}{}",
            npt(input.amount),
            others(&input.other_coins)
        ));
    }
    for output in &summary.outputs {
        let whither = match (&output.address, output.returns) {
            (_, true) => "to this account".to_owned(),
            (Some(address), false) => format!("to {address}"),
            (None, false) => "leaves this account".to_owned(),
        };
        let lock = output
            .release_date
            .map_or_else(String::new, |release_date| {
                format!(", locked until {}", release_date.standard_format())
            });
        lines.push(format!(
            "  output:   {}{}{lock}, {whither}",
            npt(output.amount),
            others(&output.other_coins)
        ));
    }
    if let Some(note) = &pending.note {
        lines.push(format!("  the dapp says: {}", plain(note)));
    }
    lines
}

#[cfg(test)]
mod tests {
    use neptune_consensus::type_scripts::native_currency_amount::NativeCurrencyAmount;
    use neptune_wallet::address::generation_address::GenerationSpendingKey;
    use ratatui::backend::TestBackend;
    use ratatui::Terminal;

    use super::*;
    use crate::standing_swap_order::sofun;
    use crate::wallet::screens::dapp_screen;
    use crate::wallet::screens::wallet_screens;

    const NETWORK: Network = Network::RegTest;

    fn key(code: KeyCode) -> Event {
        Event::Key(KeyEvent::new(code, KeyModifiers::NONE))
    }

    fn control(character: char) -> Event {
        Event::Key(KeyEvent::new(
            KeyCode::Char(character),
            KeyModifiers::CONTROL,
        ))
    }

    fn address() -> String {
        let key = GenerationSpendingKey::derive_from_seed(Digest::default());
        key.to_address().to_bech32m(NETWORK).unwrap()
    }

    fn app() -> App {
        let sofun = api::ConnectedDapp {
            dapp: "sofun".to_owned(),
            account: 0,
            type_scripts: vec![],
            methods: sofun::service::methods(),
            always_allowed: false,
        };
        let screens = [wallet_screens(), vec![dapp_screen(&sofun)]].concat();
        let title = " neptune-defi-wallet - RegTest - account 0".to_owned();
        App::new(title, NETWORK, 0, screens, Rect::new(0, 0, 80, 24))
    }

    /// The call among `effects`, which must be the only effect.
    fn the_call(effects: Vec<Effect>) -> Request {
        match <[Effect; 1]>::try_from(effects) {
            Ok([Effect::Call(request)]) => request,
            other => panic!("not one call: {other:?}"),
        }
    }

    /// Open the screen of index `index`, and answer its view with `result`.
    fn open(app: &mut App, index: usize, result: Value) {
        let request = the_call(app.open(index));
        assert_eq!(Purpose::View, request.purpose);
        assert!(app.answered(request, Ok(result)).is_empty());
    }

    fn balance() -> Value {
        let amount = |coins| {
            json!(RpcNativeCurrencyAmount::from(NativeCurrencyAmount::coins(
                coins
            )))
        };
        json!({
            "available": amount(12),
            "timeLocked": amount(0),
            "unconfirmed": amount(1),
            "withOtherCoins": amount(0),
            "otherCoins": [{
                "typeScriptHash": Digest::default(),
                "states": [],
                "description": "12.5 vNPT",
            }],
        })
    }

    /// Ask the open Balance screen for a receiving address, and answer with
    /// `address`.
    fn receive(app: &mut App, address: &str) {
        app.focus = Focus::Actions;
        let request = the_call(app.handle(key(KeyCode::Enter), Instant::now()));
        assert_eq!("defi_receivingAddress", request.method);
        let refresh = the_call(app.answered(request, Ok(json!({ "address": address }))));
        assert_eq!(Purpose::View, refresh.purpose);
    }

    /// The terminal's position of the entry `index`.
    fn position(app: &App, index: usize) -> (u16, u16) {
        let layout = Layout::of(app.area);
        let lines = app.body();
        let offset = app.offset(&lines, layout.body.height);
        let line = lines
            .iter()
            .position(|line| *line == BodyLine::Entry(index));
        let row = line.unwrap() - offset;
        (
            layout.body.x + 20,
            layout.body.y + u16::try_from(row).unwrap(),
        )
    }

    fn click(app: &mut App, (column, row): (u16, u16), at: Instant) -> Vec<Effect> {
        let mouse = MouseEvent {
            kind: MouseEventKind::Down(MouseButton::Left),
            column,
            row,
            modifiers: KeyModifiers::NONE,
        };
        app.handle(Event::Mouse(mouse), at)
    }

    fn drawn(app: &App) -> Vec<String> {
        let mut terminal = Terminal::new(TestBackend::new(80, 24)).unwrap();
        terminal.draw(|frame| draw(app, frame)).unwrap();
        let buffer = terminal.backend().buffer();
        (0..24)
            .map(|y| (0..80).map(|x| buffer[(x, y)].symbol()).collect::<String>())
            .collect()
    }

    /// A value that fits is shown whole, and a longer one in exactly the width,
    /// with its ends.
    #[test]
    fn a_long_value_is_shown_with_its_ends() {
        assert_eq!("abc", fit("abc", 3));
        assert_eq!("abcdefgh", fit("abcdefgh", 10));
        assert_eq!("abcd...hij", fit("abcdefghij0hij", 10));
        assert_eq!("ab...j", fit("abcdefghij", 6));
        assert_eq!("abcd", fit("abcdefghij", 4));
        assert_eq!("", fit("abcdefghij", 0));
        let address = address();
        assert!(address.len() > 1000);
        let shown = fit(&address, 50);
        assert_eq!(50, shown.chars().count());
        assert!(
            shown.starts_with(&address[..20]) && shown.ends_with(&address[address.len() - 23..])
        );
    }

    /// Fixed screens and a fixed result draw a fixed screen.
    #[test]
    fn the_balance_draws_a_fixed_screen() {
        let mut app = app();
        open(&mut app, 1, balance());
        let expected = [
            " neptune-defi-wallet - RegTest - account 0                                      ",
            "+Menu--------------++Balance---------------------------------------------------+",
            "| Accounts         ||What the account holds                                    |",
            "|>Balance          ||                                                          |",
            "| Send             ||available:      12                                        |",
            "| History          ||timeLocked:     0                                         |",
            "| Approvals        ||unconfirmed:    1                                         |",
            "| Dapps            ||withOtherCoins: 0                                         |",
            "| Status           ||otherCoins:                                               |",
            "| sofun            ||  description:    12.5 vNPT                               |",
            "| Quit             ||  typeScriptHash: 0000000000000000000...000000000000000000|",
            "|                  ||                                                          |",
            "|                  ||Actions:                                                  |",
            "|                  ||defi_receivingAddress  Show an address to receive a paymen|",
            "|                  ||defi_consolidate  Join the account's UTXOs into one       |",
        ];
        let blank =
            "|                  ||                                                          |";
        let expected: Vec<String> = expected
            .into_iter()
            .chain([blank; 7])
            .chain([
                "+------------------++----------------------------------------------------------+",
                "Up/Down highlight  Ctrl+C copy  Tab actions  Ctrl-R refresh  Esc menu           ",
            ])
            .map(str::to_owned)
            .collect();
        assert_eq!(expected, drawn(&app));
    }

    /// A dapp's text is drawn without its control and reordering characters.
    #[test]
    fn a_dapps_text_draws_without_control_characters() {
        let mut app = app();
        let sofun = app.screens.len() - 1;
        let row = json!([{ "bid": 1, "status": "\u{1b}[2Jopen\u{202e}ed", "offersVnpt": "0" }]);
        open(&mut app, sofun, row);
        let drawn = drawn(&app).concat();
        assert!(drawn.contains("[2Jopened"), "{drawn}");
        assert!(!drawn.contains(['\u{1b}', '\u{202e}']));
    }

    /// The words of a waiting transaction, which the line client prints as
    /// they are, hold no control or reordering character of the dapp's, even
    /// if `neptune-defi-wallet` left some in.
    #[test]
    fn a_dapps_words_in_a_waiting_transaction_are_plain() {
        let raw = "\u{1b}[31mred\u{202e}ed\u{7}";
        let coins = api::OtherCoins {
            type_script_hash: Digest::default(),
            states: vec![],
            description: Some(raw.to_owned()),
        };
        let pending = api::Pending {
            id: Digest::default(),
            mast_hash: Digest::default(),
            dapp: "neptune-sofun".to_owned(),
            account: 0,
            expires: Timestamp::now(),
            summary: api::Summary {
                net_npt: NativeCurrencyAmount::coins(1).into(),
                fee: NativeCurrencyAmount::coins(1).into(),
                spent: vec![coins],
                returned: vec![],
                outputs: vec![],
                foreign_inputs: vec![],
            },
            note: Some(raw.to_owned()),
        };
        let lines = pending_lines(&pending).concat();
        assert_eq!(2, lines.matches("[31mreded").count(), "{lines}");
        assert!(!lines.contains(['\u{1b}', '\u{202e}', '\u{7}']));
    }

    /// A double-click on a value highlights it, and Ctrl+C copies the whole
    /// value, though only its ends are shown. Two clicks too far apart in time,
    /// or on two values, highlight nothing.
    #[test]
    fn a_double_click_and_ctrl_c_copy_a_whole_value() {
        let mut app = app();
        open(&mut app, 1, balance());
        let address = address();
        receive(&mut app, &address);
        let at_address = app.view.len();
        assert_eq!(Some(at_address), app.highlighted);
        assert!(drawn(&app).concat().contains("..."));
        assert_eq!(
            vec![Effect::Copy(address.clone())],
            app.handle(control('c'), Instant::now())
        );

        let available = position(&app, 0);
        let unconfirmed = position(&app, 2);
        let now = Instant::now();
        let after = |milliseconds| now + Duration::from_millis(milliseconds);
        click(&mut app, available, now);
        click(&mut app, available, after(500));
        click(&mut app, unconfirmed, after(600));
        click(&mut app, available, after(700));
        assert_eq!(Some(at_address), app.highlighted);
        click(&mut app, available, after(800));
        assert_eq!(Some(0), app.highlighted);

        let at = position(&app, at_address);
        click(&mut app, at, after(1000));
        click(&mut app, at, after(1300));
        assert_eq!(Some(at_address), app.highlighted);
        assert_eq!(vec![Effect::Copy(address)], app.handle(control('c'), now));
    }

    /// The arrow keys highlight values one after the other, and Ctrl+C copies
    /// the highlighted one; with none highlighted it does nothing.
    #[test]
    fn the_arrow_keys_and_ctrl_c_copy_a_value() {
        let mut app = app();
        open(&mut app, 1, balance());
        assert!(app.handle(control('c'), Instant::now()).is_empty());
        assert!(app.status().starts_with("Nothing is highlighted"));

        let now = Instant::now();
        let mut copied = vec![];
        for arrow in [
            KeyCode::Down,
            KeyCode::Down,
            KeyCode::Down,
            KeyCode::Up,
            KeyCode::Up,
        ] {
            app.handle(key(arrow), now);
            copied.extend(app.handle(control('c'), now));
        }
        let expected = ["12", "0", "1", "0", "12"].map(|value| Effect::Copy(value.to_owned()));
        assert_eq!(expected.to_vec(), copied);
    }

    /// In a form, letters, digits and pasted text are typed, not taken as
    /// commands; the typed values give the parameters that the method's
    /// description reads, and an empty row is left out.
    #[test]
    fn a_form_reads_what_was_typed_and_pasted() {
        let mut app = app();
        let now = Instant::now();
        assert!(app.open(2).is_empty());
        assert_eq!(Focus::Actions, app.focus);
        assert!(app.handle(key(KeyCode::Enter), now).is_empty());
        assert_eq!(Focus::Form, app.focus);

        let address = address();
        app.handle(Event::Paste(format!("{address}\n")), now);
        app.handle(key(KeyCode::Tab), now);
        for typed in [
            key(KeyCode::Char('q')),
            key(KeyCode::Char('1')),
            control('r'),
        ] {
            assert!(app.handle(typed, now).is_empty());
        }
        assert_eq!("q1", app.form.as_ref().unwrap().fields[1].text);
        app.handle(key(KeyCode::Backspace), now);
        app.handle(key(KeyCode::Backspace), now);
        app.handle(key(KeyCode::Char('2')), now);
        app.handle(control('n'), now);
        let form = app.form.as_ref().unwrap();
        let labels: Vec<_> = form.fields.iter().map(FormField::label).collect();
        let expected = [
            "payments #1 address",
            "payments #1 amount",
            "payments #2 address",
            "payments #2 amount",
            "fee (optional)",
            "account",
        ];
        assert_eq!(expected.to_vec(), labels);
        assert_eq!(2, form.cursor);

        let request = the_call(app.handle(key(KeyCode::Enter), now));
        assert_eq!("defi_send", request.method);
        let amount = json!(RpcNativeCurrencyAmount::from(NativeCurrencyAmount::coins(
            2
        )));
        let expected = json!({
            "payments": [{ "address": address, "amount": amount }],
            "account": 0,
        });
        assert_eq!(expected, request.params);
    }

    /// A call refused for the password is made again with the password that the
    /// user typed.
    #[test]
    fn a_call_that_takes_the_password_is_made_again_with_it() {
        let mut app = app();
        let now = Instant::now();
        app.open(2);
        app.handle(key(KeyCode::Enter), now);
        app.handle(Event::Paste(address()), now);
        app.handle(key(KeyCode::Tab), now);
        app.handle(key(KeyCode::Char('1')), now);
        let request = the_call(app.handle(key(KeyCode::Enter), now));

        let refused = Failure::new(Failure::PASSWORD_NEEDED, "this takes the password");
        assert!(app
            .answered(request.clone(), Err(CallError::Refused(refused)))
            .is_empty());
        assert_eq!(Focus::Password, app.focus);
        app.handle(Event::Paste("sec".to_owned()), now);
        for character in "ret".chars() {
            app.handle(key(KeyCode::Char(character)), now);
        }
        assert!(drawn(&app).concat().contains("password: ******"));
        let again = the_call(app.handle(key(KeyCode::Enter), now));
        let expected = Request {
            password: Some(Zeroizing::new("secret".to_owned())),
            ..request
        };
        assert_eq!(expected, again);
    }

    /// A dapp's action that asks for a transaction shows the transaction in the
    /// wallet's fixed words, and Enter approves it.
    #[test]
    fn a_dapps_transaction_is_shown_before_it_is_approved() {
        let mut app = app();
        let now = Instant::now();
        let sofun = app.screens.len() - 1;
        open(&mut app, sofun, json!([{ "bid": 7 }]));
        app.handle(key(KeyCode::Down), now);
        app.handle(key(KeyCode::Tab), now);
        app.handle(key(KeyCode::Down), now);
        assert!(app.handle(key(KeyCode::Enter), now).is_empty());
        let form = app.form.as_ref().unwrap();
        assert_eq!("bid_cancel", form.method.name);
        assert_eq!("7", form.fields[0].text);

        let request = the_call(app.handle(key(KeyCode::Enter), now));
        assert_eq!("defi_askDapp", request.method);
        assert_eq!(json!({ "bid": 7 }), request.params["params"]);
        let id = Digest::default();
        let find = the_call(app.answered(request, Ok(json!({ "id": id }))));
        assert_eq!(Purpose::FindPending(id), find.purpose);

        let pending = api::Pending {
            id,
            mast_hash: Digest::new([7u64.into(); 5]),
            dapp: "sofun".to_owned(),
            account: 0,
            expires: Timestamp::now(),
            summary: api::Summary {
                net_npt: NativeCurrencyAmount::coins(1).into(),
                fee: NativeCurrencyAmount::coins(1).into(),
                spent: vec![],
                returned: vec![],
                outputs: vec![],
                foreign_inputs: vec![],
            },
            note: Some("cancel bid 7".to_owned()),
        };
        assert!(app.answered(find, Ok(json!([pending]))).is_empty());
        assert_eq!(Focus::Approval, app.focus);
        let drawn = drawn(&app).concat();
        for line in pending_lines(&pending) {
            assert!(drawn.contains(cut(&line, 58).as_str()), "{line}");
        }
        let approve = the_call(app.handle(key(KeyCode::Enter), now));
        assert_eq!("defi_approve", approve.method);
        let expected = api::ApproveRequest {
            id,
            mast_hash: pending.mast_hash,
        };
        assert_eq!(json!(expected), approve.params);
    }

    /// The keys that GNU screen and tmux take or garble do nothing.
    #[test]
    fn keys_that_screen_and_tmux_take_do_nothing() {
        let mut app = app();
        open(&mut app, 1, balance());
        let now = Instant::now();
        app.handle(key(KeyCode::Down), now);
        for focus in [Focus::Menu, Focus::Values, Focus::Actions] {
            app.focus = focus;
            let before = (app.menu, app.highlighted, app.action, app.focus);
            for event in [
                control('a'),
                control('b'),
                key(KeyCode::F(1)),
                key(KeyCode::F(5)),
                Event::Key(KeyEvent::new(KeyCode::Char('x'), KeyModifiers::ALT)),
            ] {
                assert!(app.handle(event, now).is_empty());
                assert_eq!(before, (app.menu, app.highlighted, app.action, app.focus));
            }
        }
    }
}
