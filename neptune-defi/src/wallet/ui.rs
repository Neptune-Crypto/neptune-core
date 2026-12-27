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
use std::num::NonZeroU16;
use std::time::Duration;
use std::time::Instant;

use neptune_primitives::network::Network;
use neptune_primitives::timestamp::Timestamp;
use neptune_rpc_api::model::common::RpcNativeCurrencyAmount;
use ratatui::buffer::Buffer;
use ratatui::buffer::CellDiffOption;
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
use ratatui::style::Color;
use ratatui::style::Modifier;
use ratatui::style::Style;
use ratatui::symbols::border;
use ratatui::text::Line;
use ratatui::text::Span;
use ratatui::widgets::Block;
use ratatui::widgets::Clear;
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
use super::methods::show_record;
use super::methods::words;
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

/// How many characters of an address an overview shows: its start and its end,
/// with `...` between them. An address has thousands, and both ends are what a
/// user compares.
const SHOWN_ADDRESS: usize = 50;

/// The actions that send a transaction of the wallet's own, which the user sees
/// an overview of, and confirms, first. A dapp's transaction waits for approval
/// instead.
const PREVIEWED: [&str; 2] = ["defi_send", "defi_consolidate"];

/// How many dapps the menu lists at most: those opened most recently. The
/// others are opened from the Dapps screen.
const MENU_DAPPS: usize = 10;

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
    Call(Box<Request>),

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

    /// What the action, which sends a transaction, would do. The action is
    /// called with the same parameters once the user confirms.
    Preview(Method, Value),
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

    /// The user reads what a transaction would do, and confirms it.
    Confirm,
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

    /// The coin that the amount counts, if the parameter names one.
    unit: Option<String>,

    /// Whether the field is a box to tick, for a parameter that is a boolean.
    /// Its text is then `true` or `false`, and Space changes it.
    checkbox: bool,
}

impl FormField {
    fn label(&self) -> String {
        let unit = self.unit.as_ref().map(|unit| format!(" ({unit})"));
        let suffix = unit.unwrap_or_default() + if self.optional { " (optional)" } else { "" };
        match &self.row {
            None => format!("{}{suffix}", words(&self.param)),
            Some((row, name)) => format!(
                "{} #{} {}{suffix}",
                words(&self.param),
                row + 1,
                words(name)
            ),
        }
    }
}

/// One line of the screen's body.
#[derive(Debug, Clone, PartialEq, Eq)]
enum BodyLine {
    Text(String),

    /// The heading of a part of the screen, drawn as in Markdown.
    Heading(String),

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

    /// The transaction that the user is asked to confirm: the action, its
    /// parameters, and what it would do.
    preview: Option<(Method, Value, Vec<String>)>,
    status: String,

    /// The time of the last click on an entry, and the entry.
    click: Option<(Instant, usize)>,

    /// The dapps' screens, the one opened most recently first.
    recent: Vec<usize>,

    /// Whether the user was asked to confirm quitting with Enter.
    quitting: bool,

    /// The first row of the body shown, and the first column.
    top: usize,
    left: usize,

    /// Whether the user paged away from the line with the focus, which is
    /// then no longer kept in sight.
    paged: bool,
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
        let recent = (0..screens.len())
            .filter(|index| screens[*index].dapp.is_some())
            .collect();
        Self {
            title,
            network,
            account,
            screens,
            recent,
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
            preview: None,
            status: String::new(),
            click: None,
            quitting: false,
            top: 0,
            left: 0,
            paged: false,
        }
    }

    /// The screens that the menu lists, in its order, then Quit: the wallet's,
    /// with the dapps opened most recently, at most [`MENU_DAPPS`], under Dapps.
    /// The dapps keep the order of the screens, so that opening one moves
    /// none.
    fn menu_items(&self) -> Vec<usize> {
        let shown = &self.recent[..self.recent.len().min(MENU_DAPPS)];
        let dapps = (0..self.screens.len()).filter(|index| shown.contains(index));
        let mut items: Vec<usize> = (0..self.screens.len())
            .filter(|index| self.screens[*index].dapp.is_none())
            .collect();
        let after_dapps = items
            .iter()
            .position(|index| is_dapps(&self.screens[*index]))
            .map_or(items.len(), |at| at + 1);
        items.splice(after_dapps..after_dapps, dapps);
        items.push(self.screens.len());
        items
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
            return self.quit();
        }
        if self.screens[index].dapp.is_some() {
            self.recent.retain(|recent| *recent != index);
            self.recent.insert(0, index);
        }
        let effects = self.show(index);
        self.focus = match self.screens[index].view {
            Some(_) => Focus::Values,
            None => Focus::Actions,
        };
        effects
    }

    /// Show the screen of index `index`, or nothing for Quit, and leave the
    /// focus where it is.
    fn show(&mut self, index: usize) -> Vec<Effect> {
        self.menu = index;
        self.view.clear();
        self.outcome = None;
        self.highlighted = None;
        self.action = 0;
        self.form = None;
        self.approval = None;
        (self.top, self.left, self.paged) = (0, 0, false);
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
        Effect::Call(Box::new(Request {
            method: name,
            params,
            password: None,
            purpose,
        }))
    }

    /// Start the action of index `index`: open its form, or call it if it takes
    /// nothing that the user types.
    fn start_action(&mut self, index: usize) -> Vec<Effect> {
        let Some(method) = self.screen().and_then(|screen| screen.actions.get(index)) else {
            return vec![];
        };
        let method = method.clone();
        self.action = index;
        // A form is filled from the screen's own rows, never from the result of
        // the last action, whose fee, say, is no choice for the next one.
        let row = self
            .highlighted
            .and_then(|index| self.view.get(index))
            .map(|entry| &entry.row);
        let filled = method.filled(self.account, row);
        let mut fields = vec![];
        for param in &method.params {
            match &param.field_type {
                FieldType::Rows(row_fields) => fields.extend(row_of(&param.name, row_fields, 0)),
                // A box to tick starts ticked.
                field_type => fields.push(FormField {
                    param: param.name.clone(),
                    row: None,
                    optional: param.optional,
                    unit: param.unit.clone(),
                    text: match (filled.get(&param.name), field_type) {
                        (Some(Typed::Text(text)), _) => text.clone(),
                        (_, FieldType::Boolean) => "true".to_owned(),
                        _ => String::new(),
                    },
                    checkbox: *field_type == FieldType::Boolean,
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
            Ok(mut params) if PREVIEWED.contains(&form.method.name.as_str()) => {
                self.status = format!("Working out what {} does...", words(&form.method.name));
                let purpose = Purpose::Preview(form.method.clone(), params.clone());
                params["preview"] = json!(true);
                let call = self.call(&form.method, params, purpose);
                self.form = Some(form);
                vec![call]
            }
            Ok(params) if self.preview_of(&form.method).is_some() => {
                self.status = format!("Working out what {} does...", words(&form.method.name));
                let purpose = Purpose::Preview(form.method.clone(), params.clone());
                let preview = self.preview_of(&form.method).unwrap().clone();
                let call = self.call(&preview, params, purpose);
                self.form = Some(form);
                vec![call]
            }
            Ok(params) => {
                self.status = format!("Calling {}...", words(&form.method.name));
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

    /// Whether `method` shows what it would do before it is called.
    fn is_previewed(&self, method: &Method) -> bool {
        PREVIEWED.contains(&method.name.as_str()) || self.preview_of(method).is_some()
    }

    /// The action of the open screen that says what the dapp's method `method`
    /// would do, if `method` names one.
    fn preview_of(&self, method: &Method) -> Option<&Method> {
        let name = method.preview.as_ref()?;
        let screen = self.screen()?;
        let mut methods = screen.actions.iter().chain(&screen.previews);
        methods.find(|method| method.name == *name)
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
                            // A screen opened with the focus on its values
                            // shows where the focus is: on the first value, or
                            // on the actions if it has none.
                            let values = self.value_indices();
                            let actions = self.screen().map_or(0, |screen| screen.actions.len());
                            if self.focus == Focus::Values && self.highlighted.is_none() {
                                match values.first() {
                                    Some(first) => self.highlighted = Some(*first),
                                    None if actions > 0 => self.focus = Focus::Actions,
                                    None => {}
                                }
                            }
                        }
                        Err(error) => self.status = error,
                    }
                }
            }
            Purpose::Action(method) => {
                self.form = None;
                self.focus = Focus::Values;
                if method.result == MethodResult::Transaction {
                    // The result of an earlier action is not this one's.
                    self.outcome = None;
                    self.highlighted = None;
                    return match serde_json::from_value::<api::Asked>(result) {
                        Ok(api::Asked { id }) => vec![Effect::Call(Box::new(Request {
                            method: "defi_pending".to_owned(),
                            params: json!([]),
                            password: None,
                            purpose: Purpose::FindPending(id),
                        }))],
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
                        self.status = format!("No approval needed. {SENT}");
                    }
                }
            }
            Purpose::Preview(method, params) => {
                let lines = match self.preview_of(&method) {
                    Some(Method {
                        result: MethodResult::Record(fields),
                        ..
                    }) => show_record(fields, &result)
                        .map(|text| text.lines().map(|line| format!("  {line}")).collect()),
                    _ => serde_json::from_value::<api::Summary>(result)
                        .map(|summary| summary_lines(&summary))
                        .map_err(|error| error.to_string()),
                };
                match lines {
                    Ok(lines) => {
                        self.preview = Some((method, params, lines));
                        self.focus = Focus::Confirm;
                        self.status = String::new();
                    }
                    Err(error) => self.status = error,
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
                    _ if SENDS.contains(&name) => SENT.to_owned(),
                    Some(_) => format!(
                        "{} is done. Ctrl+C copies the highlighted value.",
                        words(name)
                    ),
                    None => format!("{} is done.", words(name)),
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
                if !matches!(key.code, KeyCode::PageUp | KeyCode::PageDown) {
                    self.paged = false;
                }
                let effects = self.key(key);
                self.settle();
                effects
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
            Event::Mouse(mouse) => {
                let effects = self.mouse(mouse, now);
                self.settle();
                effects
            }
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

    /// Ask the user to confirm quitting.
    fn quit(&mut self) -> Vec<Effect> {
        self.quitting = true;
        self.status = "Quit? Enter quits; any other key stays.".to_owned();
        vec![]
    }

    fn key(&mut self, key: KeyEvent) -> Vec<Effect> {
        if std::mem::take(&mut self.quitting) {
            return match key.code {
                KeyCode::Enter => vec![Effect::Quit],
                _ => vec![],
            };
        }
        let control = key.modifiers.contains(KeyModifiers::CONTROL);
        if control && key.code == KeyCode::Char('c') {
            return self.copy();
        }
        if key.code == KeyCode::Esc || (control && key.code == KeyCode::Char('g')) {
            // On Quit there is nothing to go back to, so it quits.
            if self.screen().is_none() {
                return self.quit();
            }
            self.back();
            return vec![];
        }
        match self.focus {
            Focus::Form => self.form_key(key, control),
            Focus::Password => self.password_key(key),
            Focus::Approval => self.approval_key(key),
            Focus::Confirm => self.confirm_key(key),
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
            // Back from the overview is the form, to change what it sends.
            Focus::Confirm => {
                self.preview = None;
                Focus::Form
            }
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
            (_, KeyCode::Char('q')) if !control => return self.quit(),
            (_, KeyCode::Char('r')) if control => return self.refresh(),
            (_, KeyCode::PageUp | KeyCode::PageDown) => self.page(key.code == KeyCode::PageDown),
            (Focus::Values, KeyCode::Right) => {
                let (width, _) = self.body_size();
                let room = self.widest().saturating_sub(width);
                self.left = (self.left + SIDE_STEP).min(room);
            }
            (Focus::Values, KeyCode::Left) if self.left > 0 => {
                self.left = self.left.saturating_sub(SIDE_STEP);
            }
            (Focus::Menu, KeyCode::Up | KeyCode::Down) => {
                let items = self.menu_items();
                let at = items.iter().position(|item| *item == self.menu);
                let at = at.unwrap_or(0);
                let to = match key.code {
                    KeyCode::Up => at.saturating_sub(1),
                    _ => (at + 1).min(items.len() - 1),
                };
                if items[to] != self.menu {
                    return self.show(items[to]);
                }
            }
            // Tab and Right move into a screen; on Quit there is none, and
            // only Enter, or Esc, quits.
            (Focus::Menu, KeyCode::Right | KeyCode::Tab) if self.screen().is_none() => {}
            (Focus::Menu, KeyCode::Enter | KeyCode::Right | KeyCode::Tab) => {
                return self.open(self.menu)
            }
            (Focus::Values, KeyCode::Up | KeyCode::Down) => {
                let position = self
                    .highlighted
                    .and_then(|highlighted| values.iter().position(|index| *index == highlighted));
                // Down from the last value goes on to the first action.
                let position = match (key.code, position) {
                    (KeyCode::Down, Some(position)) if position + 1 == values.len() => {
                        if actions > 0 {
                            self.focus = Focus::Actions;
                            self.action = 0;
                        }
                        position
                    }
                    (KeyCode::Up, Some(position)) => position.saturating_sub(1),
                    (KeyCode::Down, Some(position)) => position + 1,
                    _ => 0,
                };
                self.highlighted = values.get(position).copied();
            }
            (Focus::Values, KeyCode::Enter) => return self.enter_value(),
            (Focus::Values, KeyCode::Tab) if actions > 0 => self.focus = Focus::Actions,
            (Focus::Values, KeyCode::BackTab | KeyCode::Left) => self.focus = Focus::Menu,
            // Up from the first action goes back to the last value.
            (Focus::Actions, KeyCode::Up) if self.action == 0 && !values.is_empty() => {
                self.focus = Focus::Values;
                self.highlighted = values.last().copied();
            }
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
        if self.screen().is_some_and(is_dapps) {
            return self.open_dapp();
        }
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

    /// Open the screen of the dapp of the highlighted connection, on the Dapps
    /// screen.
    fn open_dapp(&mut self) -> Vec<Effect> {
        let entries = self.entries();
        let row = self.highlighted.and_then(|index| entries.get(index));
        let Some(row) = row.map(|entry| &entry.row) else {
            return vec![];
        };
        let dapp = row.get("dapp").and_then(Value::as_str).unwrap_or_default();
        let account = row.get("account").and_then(Value::as_u64);
        let screen = self
            .screens
            .iter()
            .position(|screen| screen.dapp.as_deref() == Some(dapp));
        match (screen, account) {
            (Some(index), _) => self.open(index),
            (None, Some(account)) => {
                self.status = format!(
                    "{} is connected to account {account}; open it with --account {account}.",
                    plain(dapp)
                );
                vec![]
            }
            (None, None) => vec![],
        }
    }

    fn form_key(&mut self, key: KeyEvent, control: bool) -> Vec<Effect> {
        let Some(form) = &mut self.form else {
            return vec![];
        };
        let last = form.fields.len().saturating_sub(1);
        match key.code {
            KeyCode::Tab | KeyCode::Down => form.cursor = (form.cursor + 1).min(last),
            KeyCode::BackTab | KeyCode::Up => form.cursor = form.cursor.saturating_sub(1),
            KeyCode::Char(' ') if form.fields[form.cursor].checkbox => {
                let field = &mut form.fields[form.cursor];
                let ticked = field.text == "true";
                field.text = (!ticked).to_string();
            }
            KeyCode::Char(_) | KeyCode::Backspace
                if !control && form.fields[form.cursor].checkbox => {}
            KeyCode::Backspace => {
                form.fields[form.cursor].text.pop();
            }
            KeyCode::Enter => {
                let form = self.form.take().unwrap();
                return self.submit(form);
            }
            KeyCode::Char('n') if control => add_row(form),
            // A pasted address is too long to take back with Backspace.
            KeyCode::Char('u') if control => form.fields[form.cursor].text.clear(),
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
                return vec![Effect::Call(Box::new(Request {
                    password: Some(typed),
                    ..request
                }))];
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

    /// Enter sends the transaction that the user read about.
    fn confirm_key(&mut self, key: KeyEvent) -> Vec<Effect> {
        if key.code != KeyCode::Enter {
            return vec![];
        }
        let Some((method, params, _)) = self.preview.take() else {
            return vec![];
        };
        self.status = format!("Calling {}...", method.name);
        let purpose = Purpose::Action(method.clone());
        vec![self.call(&method, params, purpose)]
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
        vec![Effect::Call(Box::new(Request {
            method: "defi_approve".to_owned(),
            params: json!(request),
            password: None,
            purpose: Purpose::Approve,
        }))]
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
            let row = usize::from(mouse.row - layout.menu.y);
            return match self.menu_items().get(row) {
                Some(index) => self.open(*index),
                None => vec![],
            };
        }
        if !layout.body.contains(at) {
            return vec![];
        }
        let lines = self.rows(usize::from(layout.body.width));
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
    /// The lines of the body as drawn in `width` columns: a text wider than
    /// that is broken into rows of it.
    fn rows(&self, width: usize) -> Vec<BodyLine> {
        let mut rows = vec![];
        let actions = self.screen().map_or(&[][..], |screen| &screen.actions[..]);
        for line in self.body() {
            match line {
                BodyLine::Text(text) => {
                    rows.extend(wrap(&text, width).into_iter().map(BodyLine::Text))
                }
                // An action's help that does not fit beside its button goes on
                // in rows below it, indented.
                BodyLine::Action(index) => {
                    rows.push(line);
                    let help = &actions[index].help;
                    let beside = wrap(help, help_room(&actions[index], width));
                    let rest = beside[1..].join(" ");
                    if !rest.is_empty() {
                        let indented = wrap(&rest, width.saturating_sub(4));
                        rows.extend(
                            indented
                                .into_iter()
                                .map(|row| BodyLine::Text(format!("    {row}"))),
                        );
                    }
                }
                line => rows.push(line),
            }
        }
        rows
    }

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
        if let (Focus::Confirm, Some((method, _, preview))) = (self.focus, &self.preview) {
            lines.push(text(format!("What {} does:", words(&method.name))));
            lines.extend(preview.iter().map(|line| text(plain(line))));
            lines.push(text(String::new()));
            lines.push(text(
                "Enter sends it. Esc goes back to the form.".to_owned(),
            ));
            return lines;
        }
        if let (Focus::Password, Some((request, typed))) = (self.focus, &self.password) {
            lines.push(text(format!(
                "{} takes the password.",
                words(&request.method)
            )));
            lines.push(text(format!(
                "password: {}",
                "*".repeat(typed.chars().count())
            )));
            return lines;
        }
        if let (Focus::Form, Some(form)) = (self.focus, &self.form) {
            lines.push(text(format!(
                "{}: {}",
                words(&form.method.name),
                form.method.help
            )));
            lines.push(text(String::new()));
            lines.extend((0..form.fields.len()).map(BodyLine::Field));
            lines.push(text(String::new()));
            let rows = form.fields.iter().any(|field| field.row.is_some());
            let more = if rows { "  Ctrl-N another row" } else { "" };
            let enter = match self.is_previewed(&form.method) {
                true => "Enter shows what it does",
                false => "Enter sends it",
            };
            lines.push(text(format!("{enter}{more}")));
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
            lines.push(BodyLine::Heading(format!("Result of {}", words(name))));
            let first = self.view.len();
            lines.extend((first..first + outcome.len()).map(BodyLine::Entry));
        }
        if !screen.actions.is_empty() {
            lines.push(text(String::new()));
            lines.push(BodyLine::Heading("Actions".to_owned()));
            lines.extend((0..screen.actions.len()).map(BodyLine::Action));
        }
        lines
    }

    /// The first of `lines` shown in a body of the height `height`: the first
    /// row shown before, moved as little as it takes to show the line with the
    /// focus, unless the user paged away from it.
    fn offset(&self, lines: &[BodyLine], height: u16) -> usize {
        let height = usize::from(height).max(1);
        let top = self.top.min(lines.len().saturating_sub(height));
        let focused = match self.focus {
            Focus::Values => self.highlighted.map(BodyLine::Entry),
            Focus::Actions => Some(BodyLine::Action(self.action)),
            Focus::Form => self.form.as_ref().map(|form| BodyLine::Field(form.cursor)),
            _ => None,
        };
        let line = focused.and_then(|focused| lines.iter().position(|line| *line == focused));
        match line {
            _ if self.paged => top,
            Some(line) if line < top => line,
            Some(line) if line >= top + height => line + 1 - height,
            _ => top,
        }
    }

    /// The width and the height of the body.
    fn body_size(&self) -> (usize, u16) {
        let body = Layout::of(self.area).body;
        (usize::from(body.width), body.height)
    }

    /// Remember the first row shown, so that the body moves only as it must.
    fn settle(&mut self) {
        let (width, height) = self.body_size();
        self.top = self.offset(&self.rows(width), height);
    }

    /// Move the body by half its height, down if `down`.
    fn page(&mut self, down: bool) {
        let (width, height) = self.body_size();
        let rows = self.rows(width);
        let top = self.offset(&rows, height);
        let half = usize::from(height / 2).max(1);
        let last = rows.len().saturating_sub(usize::from(height));
        self.top = match down {
            true => (top + half).min(last),
            false => top.saturating_sub(half),
        };
        self.paged = true;
    }

    /// The width of the widest row of the body, as drawn in its width.
    fn widest(&self) -> usize {
        let (width, _) = self.body_size();
        let entries = self.entries();
        let entry_width = |index: usize| {
            let (label, value) = entry_text(entries[index], width);
            label.chars().count() + value.chars().count()
        };
        let rows = self.rows(width);
        let widths = rows.iter().map(|row| match row {
            BodyLine::Entry(index) => entry_width(*index),
            _ => width,
        });
        widths.max().unwrap_or(0)
    }

    /// The keys that work where the focus is.
    fn hints(&self) -> String {
        let (width, height) = self.body_size();
        let mut hints = match self.focus {
            Focus::Values if self.widest() > width => {
                "Up/Down highlight  Left/Right scroll  Ctrl+C copy  Tab actions  Ctrl-R refresh  \
                 Esc menu"
            }
            Focus::Form
                if self
                    .form
                    .as_ref()
                    .is_some_and(|form| self.is_previewed(&form.method)) =>
            {
                "Tab next  Shift-Tab back  Ctrl-U clear  Enter preview  Esc cancel"
            }
            _ => self.focus_hints(),
        }
        .to_owned();
        let browsing = matches!(self.focus, Focus::Menu | Focus::Values | Focus::Actions);
        if browsing && self.rows(width).len() > usize::from(height) {
            hints += "  PgUp/PgDn page";
        }
        hints
    }

    /// The keys that work where the focus is, besides those that scroll.
    fn focus_hints(&self) -> &'static str {
        match self.focus {
            Focus::Menu => "Up/Down choose  Enter open  q quit",
            Focus::Values => {
                "Up/Down highlight  Ctrl+C copy  Tab actions  Ctrl-R refresh  Esc menu"
            }
            Focus::Actions => "Up/Down choose  Enter start  Shift-Tab values  Esc menu",
            Focus::Form => "Tab next  Shift-Tab back  Ctrl-U clear  Enter send  Esc cancel",
            Focus::Password => "Enter send  Esc or Ctrl-G cancel",
            Focus::Approval => "Enter approve  Esc or Ctrl-G back",
            Focus::Confirm => "Enter send  Esc or Ctrl-G back to the form",
        }
    }
}

/// The fields of the row `row` of the list parameter `param`.
fn row_of(param: &str, fields: &[Field], row: usize) -> Vec<FormField> {
    let field = |field: &Field| FormField {
        param: param.to_owned(),
        row: Some((row, field.name.clone())),
        optional: field.optional,
        unit: field.unit.clone(),
        text: String::new(),
        checkbox: false,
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

/// The label and the value of `entry`, as drawn in a body `width` wide. A value
/// beside a label too wide for the body is fitted into [`WIDE_VALUE`]
/// characters, and the user scrolls to it.
fn entry_text(entry: &Entry, width: usize) -> (String, String) {
    let label = entry.label();
    let room = width.saturating_sub(label.chars().count()).max(WIDE_VALUE);
    let value = fit(entry.value.as_deref().unwrap_or(""), room);
    (label, value)
}

/// The first `width` characters of `text`, for text that is read from its start
/// rather than copied, such as help.
fn cut(text: &str, width: usize) -> String {
    text.chars().take(width).collect()
}

/// Whether `screen` is the wallet's Dapps screen, which lists the connections.
fn is_dapps(screen: &Screen) -> bool {
    let view = screen.view.as_ref().map(|view| view.name.as_str());
    screen.dapp.is_none() && view == Some("defi_connections")
}

/// Draw `app` on `frame`.
pub fn draw(app: &App, frame: &mut Frame) {
    let layout = Layout::of(frame.area());
    let reversed = Style::new().add_modifier(Modifier::REVERSED);
    let bold = Style::new().add_modifier(Modifier::BOLD);

    frame.render_widget(Paragraph::new(app.title.as_str()).style(bold), layout.title);

    let mut menu: Vec<Line> = vec![];
    for index in app.menu_items() {
        let name = match app.screens.get(index) {
            Some(Screen {
                dapp: Some(_),
                name,
                ..
            }) => format!("  {}", plain(name)),
            Some(screen) => plain(&screen.name),
            None => "Quit".to_owned(),
        };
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

    let lines = app.rows(usize::from(layout.body.width));
    let offset = app.offset(&lines, layout.body.height);
    let width = usize::from(layout.body.width);
    let entries = app.entries();
    let actions = app
        .screen()
        .map(|screen| &screen.actions[..])
        .unwrap_or(&[]);
    let mut shown: Vec<Line> = vec![];
    for line in lines.iter().skip(offset) {
        shown.push(match line {
            BodyLine::Text(text) => Line::raw(text.clone()),
            BodyLine::Heading(heading) => Line::styled(cut(&format!("## {heading}"), width), bold),
            BodyLine::Entry(index) => {
                let (label, value) = entry_text(entries[*index], width);
                let style = match app.highlighted == Some(*index) {
                    true => reversed,
                    false => Style::new(),
                };
                Line::from(vec![Span::raw(label), Span::styled(value, style)])
            }
            BodyLine::Action(index) => {
                // An action is drawn as a button, its name in brackets on a
                // background, so that it stands apart from the values.
                let action = &actions[*index];
                // Each action is an item of a list, as in Markdown.
                let button = cut(
                    &format!("[ {} ]", words(&action.name)),
                    width.saturating_sub(2),
                );
                let room = help_room(action, width);
                let style = match (app.focus == Focus::Actions, *index == app.action) {
                    (true, true) => Style::new().fg(Color::Black).bg(Color::Yellow).bold(),
                    _ => Style::new().fg(Color::Black).bg(Color::Gray),
                };
                Line::from(vec![
                    Span::raw("- "),
                    Span::styled(button, style),
                    Span::raw(format!("  {}", wrap(&action.help, room)[0])),
                ])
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
                let text = match (field.checkbox, field.text.as_str()) {
                    (true, "true") => "[x]".to_owned(),
                    (true, _) => "[ ]".to_owned(),
                    (false, text) => format!("[{}]", fit(text, room)),
                };
                Line::from(vec![Span::raw(label), Span::styled(text, style)])
            }
        });
    }
    let title = app.screen().map_or("Quit".to_owned(), |screen| {
        // A screen about one account names it.
        let methods = screen.view.iter().chain(&screen.actions);
        let mut params = methods.flat_map(|method| &method.params);
        match screen.dapp.is_some() || params.any(|param| param.name == "account") {
            true => format!("{} - account {}", plain(&screen.name), app.account),
            false => plain(&screen.name),
        }
    });
    let mut body_block = Block::bordered().border_set(ASCII).title(title);
    // The top border says which way there is more to see. The bottom one may
    // be under a long status.
    let more_left = app.left > 0;
    let more_right = app.left + width < app.widest();
    let more_below = lines.len() > offset + usize::from(layout.body.height);
    let mut more = vec![];
    if more_left {
        more.push("<- more");
    }
    if more_below {
        more.push("more below");
    }
    if more_right {
        more.push("more ->");
    }
    if !more.is_empty() {
        let more = Line::from(format!(" {} ", more.join(" | "))).right_aligned();
        body_block = body_block.title_top(more);
    }
    let scroll = u16::try_from(app.left).unwrap_or(u16::MAX);
    let body = Paragraph::new(shown).block(body_block).scroll((0, scroll));
    frame.render_widget(body, layout.body_box);

    let status = match app.status.is_empty() {
        true => app.hints(),
        false => app.status.clone(),
    };
    // A long message, such as a refusal, takes the rows it needs above the
    // last one, over the bottom of the boxes, so that all of it is read.
    let rows = wrap(&status, usize::from(layout.status.width));
    let height = u16::try_from(rows.len())
        .unwrap_or(u16::MAX)
        .clamp(1, frame.area().height.max(1));
    let area = Rect::new(
        0,
        frame.area().height.saturating_sub(height),
        layout.status.width,
        height,
    );
    let rows: Vec<Line> = rows.into_iter().map(Line::raw).collect();
    frame.render_widget(Clear, area);
    frame.render_widget(Paragraph::new(rows), area);
}

/// The width beside the button of `action`, in a body `width` wide, for the
/// start of its help.
fn help_room(action: &Method, width: usize) -> usize {
    let button = format!("[ {} ]", words(&action.name)).chars().count();
    width.saturating_sub(button.min(width.saturating_sub(2)) + 4)
}

/// `text` in lines of `width` characters at most, broken between words where
/// it can be and else inside a word; at least one line.
fn wrap(text: &str, width: usize) -> Vec<String> {
    let width = width.max(1);
    let mut lines = vec![String::new()];
    for (index, word) in text.split(' ').enumerate() {
        let last = lines.last_mut().expect("there is a line");
        let length = last.chars().count();
        // A space between two words stays, unless the line breaks there.
        if index > 0 && length + 1 + word.chars().count() > width && length > 0 {
            lines.push(String::new());
        } else if index > 0 {
            if length == width {
                lines.push(String::new());
            }
            lines.last_mut().expect("there is a line").push(' ');
        }
        let mut word: Vec<char> = word.chars().collect();
        loop {
            let last = lines.last_mut().expect("there is a line");
            let room = width - last.chars().count();
            if word.len() <= room {
                last.extend(word);
                break;
            }
            last.extend(word.drain(..room));
            lines.push(String::new());
        }
    }
    lines
}

/// An amount of NPT, as the user reads it.
pub fn npt(amount: RpcNativeCurrencyAmount) -> String {
    format!("{} NPT", api::rounded(amount.0))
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
    let mut lines = vec![
        pending.id.to_hex(),
        format!("  by:       {}", pending.dapp),
        format!("  account:  {}", pending.account),
        format!("  expires:  {}", date(Some(pending.expires))),
    ];
    lines.extend(summary_lines(&pending.summary));
    if let Some(note) = &pending.note {
        lines.push(format!("  the dapp says: {}", plain(note)));
    }
    lines
}

/// Where lustration is explained.
pub const LUSTRATION_DOCS: &str =
    "https://docs.neptune.cash/consensus/transaction.html#nomenclature";

/// Make each word in `buffer` that starts with "lustrat" a link to
/// [`LUSTRATION_DOCS`]. Terminals that show links (OSC 8) show it as one, and
/// others show the word alone.
pub fn link_lustration(buffer: &mut Buffer) {
    let area = buffer.area;
    for y in area.top()..area.bottom() {
        let symbols: Vec<String> = (area.left()..area.right())
            .map(|x| buffer[(x, y)].symbol().to_owned())
            .collect();
        let is_letter = |at: usize| {
            symbols.get(at).is_some_and(|symbol| {
                symbol.chars().count() == 1 && symbol.chars().all(char::is_alphabetic)
            })
        };
        let mut at = 0;
        while at < symbols.len() {
            let starts = "lustrat".chars().enumerate().all(|(k, letter)| {
                symbols
                    .get(at + k)
                    .is_some_and(|s| *s == letter.to_string())
            });
            if !starts || (at > 0 && is_letter(at - 1)) {
                at += 1;
                continue;
            }
            let mut end = at;
            while is_letter(end) {
                end += 1;
            }
            let word = symbols[at..end].concat();
            let x = area.left() + u16::try_from(at).unwrap_or(u16::MAX);
            let width =
                NonZeroU16::new(u16::try_from(end - at).unwrap_or(1)).unwrap_or(NonZeroU16::MIN);
            // The escape sequences take no columns, which the cell's width
            // says, and the cells after it are drawn by this one.
            buffer[(x, y)]
                .set_symbol(&format!("\x1b]8;;{LUSTRATION_DOCS}\x07{word}\x1b]8;;\x07"))
                .set_diff_option(CellDiffOption::ForcedWidth(width));
            for skipped in x + 1..x + width.get() {
                buffer[(skipped, y)].set_diff_option(CellDiffOption::Skip);
            }
            at = end;
        }
    }
}

/// `text` with each word that starts with "lustrat" a link to
/// [`LUSTRATION_DOCS`], for printing to a terminal.
pub fn link_lustration_text(text: &str) -> String {
    let mut linked = String::new();
    let mut rest = text;
    while let Some(start) = rest.find("lustrat") {
        let (before, word) = rest.split_at(start);
        let end = word
            .find(|c: char| !c.is_alphabetic())
            .unwrap_or(word.len());
        linked += before;
        linked += &format!("\x1b]8;;{LUSTRATION_DOCS}\x07{}\x1b]8;;\x07", &word[..end]);
        rest = &word[end..];
    }
    linked + rest
}

/// How many columns Left and Right scroll the body by.
const SIDE_STEP: usize = 8;

/// How many characters a value beside a label too wide for the body is fitted
/// into.
const WIDE_VALUE: usize = 24;

/// The methods whose result is a transaction queued for proving.
const SENDS: [&str; 3] = ["defi_send", "defi_consolidate", "defi_approve"];

/// What the status line says once a transaction is queued for proving.
const SENT: &str = "Queued for proving; History tracks it. If no block includes it \
                    by its retirement, it is dropped and its inputs are free again.";

/// The lines that say what a transaction does, as `summary` gives it.
pub fn summary_lines(summary: &api::Summary) -> Vec<String> {
    let mut lines = vec![
        format!("  costs:    {}", npt(summary.net_npt)),
        format!("  fee:      {}", npt(summary.fee)),
    ];
    if !summary.lustrated.is_empty() {
        lines.push("  lustrates some of its inputs".to_owned());
    }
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
            (_, true) => "back to this account".to_owned(),
            (Some(address), false) => format!("to {}", fit(address, SHOWN_ADDRESS)),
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
            help: None,
        };
        let screens = [wallet_screens(), vec![dapp_screen(&sofun)]].concat();
        let title = " neptune-defi-wallet - RegTest - account 0".to_owned();
        App::new(title, NETWORK, 0, screens, Rect::new(0, 0, 80, 24))
    }

    /// The index of the screen named `name`.
    fn screen(app: &App, name: &str) -> usize {
        app.screens
            .iter()
            .position(|screen| screen.name == name)
            .unwrap()
    }

    /// The call among `effects`, which must be the only effect.
    fn the_call(effects: Vec<Effect>) -> Request {
        match <[Effect; 1]>::try_from(effects) {
            Ok([Effect::Call(request)]) => *request,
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
            "unconfirmed": amount(1),
            "constrained": [],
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
        let lines = app.rows(usize::from(layout.body.width));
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
        let index = screen(&app, "Balance");
        open(&mut app, index, balance());
        let expected = [
            " neptune-defi-wallet - RegTest - account 0                                      ",
            "+Menu--------------++Balance - account 0---------------------------------------+",
            "| Overview         ||What the account holds                                    |",
            "| Accounts         ||                                                          |",
            "|>Balance          ||available:   12                                           |",
            "| Send             ||unconfirmed: 1                                            |",
            "| History          ||constrained:                                              |",
            "| Approvals        ||  none                                                    |",
            "| Dapps            ||other coins:                                              |",
            "|   sofun          ||  description  type script hash                           |",
            "| Quit             ||  12.5 vNPT    00000000000000000000...00000000000000000000|",
            "|                  ||                                                          |",
            "|                  ||## Actions                                                |",
            "|                  ||- [ receiving address ]  Show an address to receive a     |",
            "|                  ||    payment                                               |",
            "|                  ||- [ consolidate ]  Join the account's UTXOs into one      |",
        ];
        let blank =
            "|                  ||                                                          |";
        let expected: Vec<String> = expected
            .into_iter()
            .chain([blank; 6])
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
                lustrated: vec![],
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
        let index = screen(&app, "Balance");
        open(&mut app, index, balance());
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
        let index = screen(&app, "Balance");
        open(&mut app, index, balance());
        // The first value is highlighted when the screen opens.
        assert_eq!(
            vec![Effect::Copy("12".to_owned())],
            app.handle(control('c'), Instant::now())
        );
        app.highlighted = None;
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
        let hash = "0".repeat(80);
        let expected = ["12", "1", &hash, "1", "12"].map(|value| Effect::Copy(value.to_owned()));
        assert_eq!(expected.to_vec(), copied);
    }

    /// In a form, letters, digits and pasted text are typed, not taken as
    /// commands; the typed values give the parameters that the method's
    /// description reads, and an empty row is left out.
    #[test]
    fn a_form_reads_what_was_typed_and_pasted() {
        let mut app = app();
        let now = Instant::now();
        let index = screen(&app, "Send");
        assert!(app.open(index).is_empty());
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
            "allow lustration (optional)",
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
            "allowLustration": true,
            "preview": true,
        });
        assert_eq!(expected, request.params);
    }

    /// A call refused for the password is made again with the password that the
    /// user typed.
    #[test]
    fn a_call_that_takes_the_password_is_made_again_with_it() {
        let mut app = app();
        let now = Instant::now();
        let index = screen(&app, "Send");
        app.open(index);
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
        // The bid is highlighted when the screen opens.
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
                lustrated: vec![],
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
        let index = screen(&app, "Balance");
        open(&mut app, index, balance());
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

    /// The app with the wallet's screens and those of `count` dapps, named
    /// dapp-0 and on.
    fn app_with_dapps(count: usize) -> App {
        let dapps = (0..count).map(|number| {
            dapp_screen(&api::ConnectedDapp {
                dapp: format!("dapp-{number}"),
                account: 0,
                type_scripts: vec![],
                methods: sofun::service::methods(),
                always_allowed: false,
                help: None,
            })
        });
        let screens = [wallet_screens(), dapps.collect()].concat();
        let title = " neptune-defi-wallet - RegTest - account 0".to_owned();
        App::new(title, NETWORK, 0, screens, Rect::new(0, 0, 80, 24))
    }

    /// The names that the menu lists, in its order.
    fn menu_names(app: &App) -> Vec<String> {
        let names = app.menu_items().into_iter();
        let names = names.map(|index| app.screens.get(index).map_or("Quit", |s| &s.name));
        names.map(str::to_owned).collect()
    }

    /// `defi_send` first asks what the transaction would do, shows it, and
    /// sends it, with the same parameters, only on Enter. Esc goes back to the
    /// form.
    #[test]
    fn a_send_is_shown_before_it_is_sent() {
        let mut app = app();
        let index = screen(&app, "Send");
        app.open(index);
        let mut form = app.form.clone().unwrap_or_else(|| {
            assert!(app.start_action(0).is_empty());
            app.form.clone().unwrap()
        });
        let address = GenerationSpendingKey::derive_from_seed(Digest::default())
            .to_address()
            .to_bech32m(NETWORK)
            .unwrap();
        form.fields[0].text = address;
        form.fields[1].text = "12".to_owned();
        let preview = the_call(app.submit(form));
        assert_eq!(json!(true), preview.params["preview"]);
        let summary = api::Summary {
            net_npt: NativeCurrencyAmount::coins(12).into(),
            fee: NativeCurrencyAmount::coins(0).into(),
            lustrated: vec![],
            spent: vec![],
            returned: vec![],
            outputs: vec![],
            foreign_inputs: vec![],
        };
        assert!(app.answered(preview.clone(), Ok(json!(summary))).is_empty());
        assert_eq!(Focus::Confirm, app.focus);
        assert!(drawn(&app)
            .iter()
            .any(|line| line.contains("costs:    12 NPT")));

        app.handle(key(KeyCode::Esc), Instant::now());
        assert_eq!(Focus::Form, app.focus);
        assert!(app.answered(preview.clone(), Ok(json!(summary))).is_empty());
        let sent = the_call(app.handle(key(KeyCode::Enter), Instant::now()));
        assert_eq!("defi_send", sent.method);
        assert_eq!(None, sent.params.get("preview"));
        assert_eq!(
            Purpose::Action(app.screens[index].actions[0].clone()),
            sent.purpose
        );
    }

    /// A boolean parameter is a box to tick, ticked at first; Space unticks
    /// it, and typing does not change it.
    #[test]
    fn a_boolean_is_a_box_ticked_at_first() {
        let mut app = app();
        let index = screen(&app, "Send");
        app.open(index);
        assert!(app.start_action(0).is_empty());
        let form = app.form.as_mut().unwrap();
        let tick = form.fields.iter().position(|field| field.checkbox).unwrap();
        assert_eq!("allowLustration", form.fields[tick].param);
        form.cursor = tick;
        assert!(drawn(&app)
            .iter()
            .any(|line| line.contains("allow lustration (optional): [x]")));
        for typed in [key(KeyCode::Char('a')), key(KeyCode::Char(' '))] {
            app.handle(typed, Instant::now());
        }
        assert!(drawn(&app)
            .iter()
            .any(|line| line.contains("allow lustration (optional): [ ]")));
    }

    /// The overview says whether the transaction lustrates inputs, and shows an
    /// address by its two ends.
    #[test]
    fn the_overview_says_what_is_lustrated() {
        let summary = |lustrated| api::Summary {
            net_npt: NativeCurrencyAmount::coins(1).into(),
            fee: NativeCurrencyAmount::coins(0).into(),
            lustrated,
            spent: vec![],
            returned: vec![],
            outputs: vec![],
            foreign_inputs: vec![],
        };
        let none = summary_lines(&summary(vec![]));
        assert!(
            !none.iter().any(|line| line.contains("lustrat")),
            "{none:?}"
        );
        let address = "a".repeat(100) + "z";
        let mut paying = summary(vec![]);
        paying.outputs.push(api::SummaryOutput {
            amount: NativeCurrencyAmount::coins(1).into(),
            other_coins: vec![],
            address: Some(address),
            release_date: None,
            returns: false,
        });
        let output = summary_lines(&paying).pop().unwrap();
        let shown = output.split("to ").nth(1).unwrap();
        assert_eq!(SHOWN_ADDRESS, shown.chars().count(), "{output}");
        assert!(shown.starts_with("aaa") && shown.contains("...") && shown.ends_with('z'));
        let some = summary_lines(&summary(vec![NativeCurrencyAmount::coins(3).into()]));
        assert!(
            some.contains(&"  lustrates some of its inputs".to_owned()),
            "{some:?}"
        );
    }

    /// The arrows go from the last value on to the first action, and back.
    #[test]
    fn the_arrows_go_from_the_values_to_the_actions_and_back() {
        let mut app = app();
        let index = screen(&app, "Balance");
        open(&mut app, index, balance());
        let last = *app.value_indices().last().unwrap();
        app.highlighted = Some(last);
        app.handle(key(KeyCode::Down), Instant::now());
        assert_eq!((Focus::Actions, 0), (app.focus, app.action));
        app.handle(key(KeyCode::Up), Instant::now());
        assert_eq!((Focus::Values, Some(last)), (app.focus, app.highlighted));
    }

    /// Moving in the menu shows the screen moved to, and keeps the focus in
    /// the menu.
    #[test]
    fn moving_in_the_menu_shows_the_screen() {
        let mut app = app();
        let index = screen(&app, "Overview");
        open(&mut app, index, json!({}));
        app.focus = Focus::Menu;
        let request = the_call(app.handle(key(KeyCode::Down), Instant::now()));
        assert_eq!("defi_accounts", request.method);
        assert_eq!("Accounts", app.screens[app.menu].name);
        assert_eq!(Focus::Menu, app.focus);
    }

    /// Esc, Ctrl-G beside it, and `q` ask to quit when Quit is selected, and
    /// Esc and Ctrl-G only then; Enter then quits, and any other key stays.
    #[test]
    fn esc_on_quit_asks_to_quit() {
        let escapes = [(key(KeyCode::Esc), false), (control('g'), false)];
        for (escape, anywhere) in escapes.into_iter().chain([(key(KeyCode::Char('q')), true)]) {
            let mut elsewhere = app();
            elsewhere.focus = Focus::Menu;
            elsewhere.handle(escape.clone(), Instant::now());
            let quits = elsewhere.handle(key(KeyCode::Enter), Instant::now());
            assert_eq!(anywhere, quits == [Effect::Quit]);
            let mut app = app();
            app.menu = app.screens.len();
            app.focus = Focus::Menu;
            assert!(app.handle(escape.clone(), Instant::now()).is_empty());
            assert!(app.status.starts_with("Quit?"), "{}", app.status);
            assert!(app.handle(key(KeyCode::Down), Instant::now()).is_empty());
            assert_eq!(app.screens.len(), app.menu);
            assert!(app.handle(escape, Instant::now()).is_empty());
            let quits = app.handle(key(KeyCode::Enter), Instant::now());
            assert_eq!(vec![Effect::Quit], quits);
        }
    }

    /// The `ui` opens on the Overview, which calls `defi_status`.
    #[test]
    fn the_ui_opens_on_the_overview() {
        let mut app = app();
        let request = the_call(app.start());
        assert_eq!("defi_status", request.method);
        assert_eq!("Overview", app.screens[app.menu].name);
    }

    /// The menu lists the dapps under Dapps: at most ten, the ones opened most
    /// recently, in the order of the screens, so that opening one moves none.
    #[test]
    fn the_menu_lists_the_ten_dapps_opened_last_under_dapps() {
        let mut app = app_with_dapps(12);
        let names = menu_names(&app);
        let dapps = names.iter().position(|name| name == "Dapps").unwrap();
        let listed: Vec<String> = (0..10).map(|number| format!("dapp-{number}")).collect();
        assert_eq!(listed[..], names[dapps + 1..dapps + 11]);
        assert_eq!("Quit", names[dapps + 11]);

        // Opening dapp-11 lists it, in its place, and drops dapp-9, which was
        // opened longest ago.
        let index = screen(&app, "dapp-11");
        app.open(index);
        let names = menu_names(&app);
        assert!(names.contains(&"dapp-11".to_owned()));
        assert!(!names.contains(&"dapp-9".to_owned()));
        assert_eq!("dapp-11", names[dapps + 10]);

        // Down from the last dapp listed goes to Quit, past none unlisted.
        app.menu = screen(&app, "dapp-11");
        app.focus = Focus::Menu;
        app.handle(key(KeyCode::Down), Instant::now());
        assert_eq!(app.screens.len(), app.menu);
    }

    /// Enter on a connection on the Dapps screen opens the dapp's screen, also
    /// one that the menu does not list.
    #[test]
    fn enter_on_a_connection_opens_its_dapp() {
        let mut app = app_with_dapps(12);
        let connections: Vec<Value> = (0..12)
            .map(|number| {
                json!({"dapp": format!("dapp-{number}"), "account": 0, "typeScripts": [],
                       "methods": [], "alwaysAllowed": false})
            })
            .collect();
        let index = screen(&app, "Dapps");
        open(&mut app, index, json!(connections));
        let dapp_11 = app
            .entries()
            .iter()
            .position(|entry| entry.row.get("dapp") == Some(&json!("dapp-11")))
            .unwrap();
        app.highlighted = Some(dapp_11);
        app.focus = Focus::Values;
        let request = the_call(app.handle(key(KeyCode::Enter), Instant::now()));
        assert_eq!("defi_askDapp", request.method);
        assert_eq!(json!("dapp-11"), request.params["dapp"]);
        assert_eq!(json!("bid_list"), request.params["method"]);
        assert_eq!("dapp-11", app.screens[app.menu].name);
    }

    /// A text is broken between words into rows of the width, and a word
    /// wider than a row is broken inside.
    #[test]
    fn a_long_text_is_wrapped() {
        assert_eq!(vec!["ab cd", "ef"], wrap("ab cd ef", 5));
        assert_eq!(vec!["abcde", "fg"], wrap("abcdefg", 5));
        assert_eq!(vec![""], wrap("", 5));
        assert_eq!(vec!["  by:  sofun"], wrap("  by:  sofun", 20));
        let refusal =
            "neptune-defi-wallet refuses: one transaction can pay at most 3.48 after the fee";
        assert!(wrap(refusal, 20)
            .iter()
            .all(|row| row.chars().count() <= 20));
        assert_eq!(refusal, wrap(refusal, 20).join(" "));
    }

    /// A dapp's method with a preview first calls the preview, with the same
    /// parameters, shows its record, and calls the method only on Enter.
    #[test]
    fn a_dapps_preview_is_shown_before_the_method_is_called() {
        let mut app = app();
        let index = screen(&app, "sofun");
        open(&mut app, index, json!([]));
        let actions = &app.screens[index].actions;
        let place = actions.iter().position(|a| a.name == "bid_place").unwrap();
        assert!(app.start_action(place).is_empty());
        assert!(app.hints().contains("Enter preview"), "{}", app.hints());
        let mut form = app.form.clone().unwrap();
        form.fields[0].text = "10".to_owned();
        let preview = the_call(app.submit(form));
        assert_eq!("defi_askDapp", preview.method);
        assert_eq!("bid_preview", preview.params["method"]);
        let answer = json!({
            "exchange": "10 vNPT now for 12.5 NPT time-locked for three years",
            "markup": "25.00%",
            "deposit": RpcNativeCurrencyAmount::from(NativeCurrencyAmount::coins(0)),
        });
        let typed = preview.params["params"].clone();
        assert!(app.answered(preview, Ok(answer)).is_empty());
        assert_eq!(Focus::Confirm, app.focus);
        let drawn = drawn(&app).join("\n");
        assert!(drawn.contains("markup:        25.00%"), "{drawn}");
        assert!(drawn.contains("deposit (NPT): 0"), "{drawn}");
        assert!(drawn.contains("10 vNPT now for 12.5 NPT"), "{drawn}");
        let placed = the_call(app.handle(key(KeyCode::Enter), Instant::now()));
        assert_eq!("bid_place", placed.params["method"]);
        assert_eq!(typed, placed.params["params"]);
    }

    /// A table wider than the body scrolls sideways with Left and Right, and a
    /// body taller than its box by half its height with PgUp and PgDn; the
    /// hints say so only then.
    #[test]
    fn wide_and_tall_bodies_scroll() {
        let mut narrow = app();
        let mut app = app();
        let index = screen(&app, "sofun");
        let row = |bid| {
            json!({
                "bid": bid,
                "exchange": "1000.5 vNPT now for 1250.75 NPT time-locked for three years",
                "markup": "25.01%",
                "status": "open",
                "fillableUntil": Timestamp::now(),
                "releaseDate": null,
            })
        };
        open(&mut app, index, json!((0..40).map(row).collect::<Vec<_>>()));
        assert_eq!(Focus::Values, app.focus);
        let hints = app.hints();
        assert!(hints.contains("Left/Right scroll"), "{hints}");
        assert!(hints.contains("PgUp/PgDn page"), "{hints}");
        let top = drawn(&app)[1].clone();
        assert!(top.contains("more below | more ->"), "{top}");

        app.handle(key(KeyCode::Right), Instant::now());
        let top = drawn(&app)[1].clone();
        assert!(top.contains("<- more | more below"), "{top}");
        assert_eq!(SIDE_STEP, app.left);
        app.handle(key(KeyCode::Left), Instant::now());
        assert_eq!((0, Focus::Values), (app.left, app.focus));
        app.handle(key(KeyCode::Left), Instant::now());
        assert_eq!(Focus::Menu, app.focus);

        let (_, height) = app.body_size();
        app.handle(key(KeyCode::PageDown), Instant::now());
        assert_eq!(usize::from(height / 2), app.top);
        app.handle(key(KeyCode::PageDown), Instant::now());
        assert_eq!(usize::from(height / 2) * 2, app.top);
        app.handle(key(KeyCode::PageUp), Instant::now());
        assert_eq!(usize::from(height / 2), app.top);

        let index = screen(&narrow, "Accounts");
        open(&mut narrow, index, json!([]));
        let hints = narrow.hints();
        assert!(
            !hints.contains("scroll") && !hints.contains("PgUp"),
            "{hints}"
        );
    }

    /// Each word for lustration is a link to its documentation, in the drawn
    /// frame and in printed text, and other words are not.
    #[test]
    fn lustration_links_to_its_documentation() {
        let link = |word: &str| format!("\x1b]8;;{LUSTRATION_DOCS}\x07{word}\x1b]8;;\x07");
        assert_eq!(
            format!("  {} some of its inputs", link("lustrates")),
            link_lustration_text("  lustrates some of its inputs")
        );
        assert_eq!("no lustre", link_lustration_text("no lustre"));

        let mut buffer = Buffer::with_lines(["allow lustration: [x]", "unlustrated"]);
        link_lustration(&mut buffer);
        assert_eq!(link("lustration"), buffer[(6, 0)].symbol());
        assert_eq!(CellDiffOption::Skip, buffer[(7, 0)].diff_option);
        assert_eq!("l", buffer[(2, 1)].symbol());
    }

    /// A refusal longer than the status line is drawn whole.
    #[test]
    fn a_long_status_is_drawn_whole() {
        let mut app = app();
        let refusal =
            "neptune-defi-wallet refuses: one transaction can pay at most 3.48333333 after \
                       the fee; consolidate to pay more; unconfirmed transactions hold 49.96666667 \
                       more until they are confirmed";
        app.set_status(refusal.to_owned());
        let drawn = drawn(&app).join(" ");
        assert!(drawn.contains("until they are confirmed"), "{drawn}");
    }

    /// Names are shown as words, and amounts to 8 decimals.
    #[test]
    fn names_are_words_and_amounts_are_rounded() {
        assert_eq!("receiving address", words("defi_receivingAddress"));
        assert_eq!("bid place", words("bid_place"));
        assert_eq!("status block height", words("status.block.height"));
        let fee = NativeCurrencyAmount::from_nau(NativeCurrencyAmount::coin_as_nau() / 60);
        assert_eq!("0.01666667 NPT", npt(fee.into()));
        assert_eq!("60 NPT", npt(NativeCurrencyAmount::coins(60).into()));
    }

    /// A form is not filled from the result of the last action: a send's fee
    /// is not the next send's.
    #[test]
    fn a_form_is_not_filled_from_the_last_result() {
        let mut app = app();
        let index = screen(&app, "Send");
        app.open(index);
        let mut row = serde_json::Map::new();
        row.insert("fee".to_owned(), json!("1"));
        let fee = Entry {
            depth: 0,
            name: "fee".to_owned(),
            width: 4,
            value: Some("1".to_owned()),
            row,
            table: false,
        };
        app.outcome = Some(("defi_send".to_owned(), vec![fee]));
        app.highlighted = Some(app.view.len());
        assert!(app.start_action(0).is_empty());
        let form = app.form.as_ref().unwrap();
        let fee = form
            .fields
            .iter()
            .find(|field| field.param == "fee")
            .unwrap();
        assert_eq!("", fee.text);
    }

    /// Tab and Right on Quit do not quit; Enter twice does.
    #[test]
    fn only_enter_and_esc_quit_from_the_menu() {
        let mut app = app();
        app.menu = app.screens.len();
        app.focus = Focus::Menu;
        assert!(app.handle(key(KeyCode::Tab), Instant::now()).is_empty());
        assert!(app.handle(key(KeyCode::Right), Instant::now()).is_empty());
        assert!(app.handle(key(KeyCode::Enter), Instant::now()).is_empty());
        assert_eq!(
            vec![Effect::Quit],
            app.handle(key(KeyCode::Enter), Instant::now())
        );
    }

    /// Ctrl-U clears the field with the cursor.
    #[test]
    fn ctrl_u_clears_a_field() {
        let mut app = app();
        let index = screen(&app, "Send");
        app.open(index);
        assert!(app.start_action(0).is_empty());
        app.handle(Event::Paste(address()), Instant::now());
        app.handle(control('u'), Instant::now());
        assert_eq!("", app.form.as_ref().unwrap().fields[0].text);
    }

    /// A field that is not optional, left empty, is refused rather than sent
    /// as nothing: dial does not dial an empty address.
    #[test]
    fn an_empty_field_that_is_needed_is_refused() {
        let mut app = app();
        let index = screen(&app, "Overview");
        app.open(index);
        assert!(app.start_action(0).is_empty());
        assert_eq!("defi_dial", app.form.as_ref().unwrap().method.name);
        assert!(app.handle(key(KeyCode::Enter), Instant::now()).is_empty());
        assert!(app.status().contains("nothing typed"), "{}", app.status());
    }
}
