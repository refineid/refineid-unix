// Copyright 2026 Petri Koistinen. Licensed under the Apache License, Version 2.0.

//! GTK 4 presentation driver for RefineID: one window, styled closely after
//! the macOS app (`doc/gui-architecture.md`).
//!
//! From the top: the rounded bordered status/identity box with the matching
//! rounded PIN Codes button box 4 px to its right while a local card is
//! present; then either the orange initial-PIN-2 notice box (EstEID 2025),
//! or the rounded document drop/pile box with the PDF/ASiC-E format picker
//! (shown only when all queued files are PDFs) and centered prominent
//! `Sign…` action bar that opens a modal PIN 2 prompt for local cards.
//! A contactless card asking for its CAN, a card awaiting activation, and
//! the pairing prompt replace that content.

use std::cell::{Cell, RefCell};
use std::path::PathBuf;
use std::rc::{Rc, Weak};
use std::sync::Arc;

use refineid_gui_core::controller::RefineIdController;
use refineid_gui_core::driver::UiDriver;
use refineid_gui_core::error::GuiCoreError;
use refineid_gui_core::model::{CanRequest, SignFormat, UiState, UserIntent};
use refineid_gui_core::window::{
    self, IdentityLine, PinCodesButtonTone, PinTask, Recovery, WindowContent, activation_complete,
    digits_only,
};
use refineid_lib_core::can::{CAN_DIGITS, Can};
use refineid_lib_core::identity::TokenSerial;
use refineid_lib_core::pin::PinBytes;
use refineid_rapp_core::offer::{
    PAIRING_CODE_GROUP_SIZE, PAIRING_CODE_LENGTH, pairing_code_character,
};
use zeroize::Zeroizing;

use gtk4::gdk;
use gtk4::gio;
use gtk4::glib;
use gtk4::prelude::*;

/// The window's natural width, matching the macOS window.
const WINDOW_WIDTH: i32 = 560;
/// The vertical spacing between ready-section panels (`readySpacing` on macOS).
const SPACING: i32 = 10;
/// The outer margin around the window's content (`formInset` on macOS).
const PADDING: i32 = 20;
/// The gap between the identity box and the PIN Codes button box.
const IDENTITY_KEY_GAP: i32 = 4;
/// Minimum height of the top status row and PIN Codes button box.
const STATUS_ROW_HEIGHT: i32 = 45;
/// Minimum height of the empty drop area and initial-PIN-2 notice box.
const DROP_HEIGHT: i32 = 96;
/// Maximum height of the scrollable document pile.
const PILE_HEIGHT: i32 = 132;
/// Width of the modal PIN 2 prompt input field.
const PIN_PROMPT_WIDTH: i32 = 240;
/// Size of the empty drop area document icon.
const DROP_ICON_SIZE: i32 = 32;
/// Tight vertical/horizontal spacing inside drop invitation and footers.
const INVITATION_SPACING: i32 = 6;
/// Compact inset/spacing for pile rows and action bar.
const COMPACT_GAP: i32 = 4;
/// Horizontal spacing between file icon, name, and remove button in a pile row.
const PILE_ROW_SPACING: i32 = 8;
/// Width in characters for aligned PIN form labels.
const FORM_LABEL_CHARS: i32 = 24;
/// Number of credential fields in a PIN Codes task (current/PUK, new, confirm).
const PIN_TASK_FIELDS: usize = 3;
/// One code box's width and height.
const CODE_BOX_WIDTH: i32 = 40;
const CODE_BOX_HEIGHT: i32 = 48;
/// The gap between two-character clusters of the pairing code.
const CODE_GROUP_GAP: i32 = 12;
/// How often the driver takes the controller's state snapshots.
const STATE_POLL: std::time::Duration = std::time::Duration::from_millis(50);
/// The icons of the window, drop area, pile, and attempts row.
const PHONE_ICON: &str = "phone-symbolic";
const PIN_CODES_ICON: &str = "dialog-password-symbolic";
const DROP_ICON: &str = "document-open-symbolic";
const FILE_ICON: &str = "text-x-generic-symbolic";
const REMOVE_ICON: &str = "window-close-symbolic";
const BELOW_FLOOR_ICON: &str = "dialog-error-symbolic";

/// Styles matching macOS rounded bordered panels, status boxes, orange notices,
/// and drag-target highlights.
const CSS: &str = "
.code-box { border: 1px solid alpha(currentColor, 0.3); border-radius: 8px; }
.code-box.active { border: 2px solid @accent_color; }
.code-box.refused { border: 2px solid @error_color; }
.code-char { font-family: monospace; font-size: 20px; font-weight: bold; }
.panel-box { border: 1px solid alpha(currentColor, 0.25); border-radius: 10px; padding: 10px; }
.status-box { border: 1px solid alpha(currentColor, 0.25); border-radius: 10px; padding: 6px 10px; min-height: 31px; }
.pin-codes-box { border: 1px solid alpha(currentColor, 0.25); border-radius: 10px; padding: 0 12px; min-height: 43px; }
.drop-area { border: 1px solid alpha(currentColor, 0.25); border-radius: 10px; padding: 10px; }
.drop-area.targeted { border: 2px solid @accent_color; }
.pin2-notice { border: 1px solid alpha(currentColor, 0.25); border-radius: 10px; padding: 10px; }
.notice-orange { color: #e07b00; }
.link-button { color: @accent_color; }
";

/// Keeps the code characters of `typed`, up to the code's length.
fn pairing_code(typed: &str) -> String {
    typed
        .chars()
        .filter_map(pairing_code_character)
        .take(PAIRING_CODE_LENGTH)
        .collect()
}

/// Keeps the digits of `typed`, up to the access number's length.
fn access_number(typed: &str) -> String {
    digits_only(typed, CAN_DIGITS)
}

/// A field's digit limit, shared with the handler that enforces it.
type DigitLimit = Rc<Cell<usize>>;

/// A digit limit of `limit` digits.
fn digit_limit(limit: usize) -> DigitLimit {
    Rc::new(Cell::new(limit))
}

fn to_pin_bytes(s: &str) -> Option<PinBytes> {
    PinBytes::new(s.as_bytes().to_vec()).ok()
}

/// Gives `widget` the name a screen reader reads.
fn name(widget: &impl IsA<gtk4::Accessible>, label: &str) {
    widget.update_property(&[gtk4::accessible::Property::Label(label)]);
}

/// A label aligned to the start, wrapping.
fn text_label(text: &str) -> gtk4::Label {
    gtk4::Label::builder()
        .label(text)
        .halign(gtk4::Align::Start)
        .xalign(0.0)
        .wrap(true)
        .build()
}

/// A vertical box with the window's ready-section spacing.
fn column() -> gtk4::Box {
    gtk4::Box::builder()
        .orientation(gtk4::Orientation::Vertical)
        .spacing(SPACING)
        .build()
}

/// A masked PIN entry that keeps digits only, at most `limit` of them,
/// named for screen readers.
///
/// Rust-side scratch strings are zeroized on drop; GTK's internal
/// `GtkEntryBuffer` is cleared via `set_text("")` when inputs are submitted
/// or dismissed (GTK manages its own C-heap buffer lifetime).
fn pin_field(label: &str, limit: &DigitLimit) -> gtk4::PasswordEntry {
    let entry = gtk4::PasswordEntry::builder()
        .show_peek_icon(true)
        .hexpand(true)
        .build();
    name(&entry, label);
    let limit = Rc::clone(limit);
    entry.connect_changed(move |entry| {
        let current = entry.text();
        let kept = Zeroizing::new(digits_only(&current, limit.get()));
        if kept.as_str() != current.as_str() {
            entry.set_text(&kept);
            entry.set_position(-1);
        }
    });
    entry
}

/// A form row: the field's name before the field.
fn form_row(label: &gtk4::Label, field: &impl IsA<gtk4::Widget>) -> gtk4::Box {
    let row = gtk4::Box::builder()
        .orientation(gtk4::Orientation::Horizontal)
        .spacing(SPACING)
        .build();
    label.set_width_chars(FORM_LABEL_CHARS);
    label.set_wrap(false);
    row.append(label);
    row.append(field);
    row
}

/// What a typed character of a secret code shows until it is revealed.
const HIDDEN_CHARACTER: &str = "\u{2022}";

/// The six-box code entry: one box per character, typed into a hidden
/// entry that carries the field's accessible name.
#[derive(Clone)]
struct CodeBoxes {
    container: gtk4::Box,
    frames: Vec<gtk4::Frame>,
    labels: Vec<gtk4::Label>,
    entry: gtk4::Entry,
    /// The eye beside a secret code's boxes.
    reveal: gtk4::ToggleButton,
    /// Whether typed characters show as dots until the eye is pressed.
    secret: Rc<Cell<bool>>,
}

impl CodeBoxes {
    fn new(
        length: usize,
        group: Option<usize>,
        label: &str,
        caption: Option<&str>,
        filter: fn(&str) -> String,
        on_complete: impl Fn(String) + 'static,
    ) -> Self {
        let container = gtk4::Box::builder()
            .orientation(gtk4::Orientation::Horizontal)
            .spacing(6)
            .halign(gtk4::Align::Start)
            .build();
        if let Some(caption) = caption {
            let caption = gtk4::Label::new(Some(caption));
            caption.add_css_class("dim-label");
            container.append(&caption);
        }
        let mut frames = Vec::with_capacity(length);
        let mut labels = Vec::with_capacity(length);
        for index in 0..length {
            if group.is_some_and(|size| index > 0 && index % size == 0) {
                container.append(&gtk4::Box::builder().width_request(CODE_GROUP_GAP).build());
            }
            let frame = gtk4::Frame::builder()
                .width_request(CODE_BOX_WIDTH)
                .height_request(CODE_BOX_HEIGHT)
                .build();
            frame.add_css_class("code-box");
            let character = gtk4::Label::new(None);
            character.add_css_class("code-char");
            frame.set_child(Some(&character));
            container.append(&frame);
            frames.push(frame);
            labels.push(character);
        }
        let entry = gtk4::Entry::builder()
            .opacity(0.0)
            .width_request(1)
            .max_length(i32::try_from(length).unwrap_or(i32::MAX))
            .build();
        name(&entry, label);
        container.append(&entry);
        let click = gtk4::GestureClick::new();
        let focus = entry.clone();
        click.connect_pressed(move |_, _, _, _| {
            focus.grab_focus();
        });
        container.add_controller(click);

        let boxes = Self {
            container,
            frames,
            labels,
            entry,
            reveal: gtk4::ToggleButton::builder()
                .icon_name("view-reveal-symbolic")
                .valign(gtk4::Align::Center)
                .build(),
            secret: Rc::new(Cell::new(false)),
        };
        let shown = boxes.clone();
        boxes.entry.connect_changed(move |entry| {
            let kept = filter(&entry.text());
            if kept != entry.text().as_str() {
                entry.set_text(&kept);
                entry.set_position(-1);
                return;
            }
            shown.set_refused(false);
            shown.render();
            if kept.chars().count() == length {
                on_complete(kept);
            }
        });
        let focused = boxes.clone();
        let focus_events = gtk4::EventControllerFocus::new();
        focus_events.connect_enter(move |_| focused.render());
        let unfocused = boxes.clone();
        focus_events.connect_leave(move |_| unfocused.render());
        boxes.entry.add_controller(focus_events);
        boxes
    }

    /// Shows each typed character as a dot until the eye beside the
    /// boxes, named `label`, is pressed.
    fn hide_until_revealed(self, label: &str) -> Self {
        name(&self.reveal, label);
        self.reveal.set_tooltip_text(Some(label));
        let shown = self.clone();
        self.reveal.connect_toggled(move |_| {
            shown.render();
            shown.entry.grab_focus();
        });
        self.container.append(&self.reveal);
        self.secret.set(true);
        self.render();
        self
    }

    /// Draws the typed characters into the boxes; the box the next one
    /// lands in carries the accent while the entry has focus.
    fn render(&self) {
        let typed: Vec<char> = self.entry.text().chars().collect();
        let focused = self.entry.has_focus();
        let hidden = self.secret.get() && !self.reveal.is_active();
        for (index, (frame, label)) in self.frames.iter().zip(&self.labels).enumerate() {
            let shown = typed.get(index).map(|character| {
                if hidden {
                    HIDDEN_CHARACTER.to_owned()
                } else {
                    character.to_string()
                }
            });
            label.set_label(&shown.unwrap_or_default());
            if focused && index == typed.len() {
                frame.add_css_class("active");
            } else {
                frame.remove_css_class("active");
            }
        }
    }

    fn clear(&self) {
        self.entry.set_text("");
        self.render();
    }

    /// Marks every box as refused until the next character is typed.
    fn set_refused(&self, refused: bool) {
        for frame in &self.frames {
            if refused {
                frame.add_css_class("refused");
            } else {
                frame.remove_css_class("refused");
            }
        }
    }
}

/// The activation form.
struct ActivationWidgets {
    container: gtk4::Box,
    heading: gtk4::Label,
    code: gtk4::PasswordEntry,
    entries: Vec<gtk4::PasswordEntry>,
    /// The digit limits of the activation PIN and the new PINs.
    limits: [DigitLimit; 5],
    card_key: RefCell<Option<String>>,
    target_serial: Rc<RefCell<Option<TokenSerial>>>,
}

/// Modal PIN 2 prompt shown when signing with a local card (matching macOS
/// `StatusView+PinPrompt.swift`).
struct Pin2PromptWidgets {
    window: gtk4::Window,
    entry: gtk4::PasswordEntry,
    limit: DigitLimit,
    sign_button: gtk4::Button,
    cancel_button: gtk4::Button,
    target_key: RefCell<Option<String>>,
    target_serial: RefCell<Option<TokenSerial>>,
    target_batch_revision: Cell<Option<u64>>,
}

/// The PIN codes window.
struct PinCodesWidgets {
    window: gtk4::Window,
    recovery: [gtk4::Label; 2],
    tasks: gtk4::Box,
    task_buttons: Vec<(PinTask, gtk4::ToggleButton)>,
    form: gtk4::Box,
    field_labels: [gtk4::Label; 3],
    entries: [gtk4::PasswordEntry; 3],
    action: gtk4::Button,
    attempts: gtk4::Box,
    attempts_entries: gtk4::Box,
    error: gtk4::Label,
    task: Cell<PinTask>,
    /// The digit limits of the three fields.
    limits: [DigitLimit; 3],
}

/// Every widget the driver updates, and what it remembers between
/// snapshots.
struct Ui {
    controller: Arc<RefineIdController>,
    window: gtk4::Window,
    remote_switch: gtk4::ToggleButton,
    status_row: gtk4::Box,
    status_box: gtk4::Box,
    status_spinner: gtk4::Spinner,
    identity: gtk4::Label,
    status_ok: gtk4::Button,
    pin_codes_button: gtk4::Button,
    pin2_notice: gtk4::Box,
    prompt: gtk4::Box,
    pairing_boxes: CodeBoxes,
    pairing_spinner: gtk4::Spinner,
    can: gtk4::Box,
    can_boxes: CodeBoxes,
    activation: ActivationWidgets,
    documents: gtk4::Box,
    drop_area: gtk4::Box,
    invitation: gtk4::Box,
    pile: gtk4::ScrolledWindow,
    pile_list: gtk4::ListBox,
    pile_divider: gtk4::Separator,
    pile_footer: gtk4::Box,
    format_row: gtk4::Box,
    format_pdf: gtk4::ToggleButton,
    format_asice: gtk4::ToggleButton,
    action_bar: gtk4::Box,
    sign: gtk4::Button,
    pin2_prompt: Pin2PromptWidgets,
    pin_codes: PinCodesWidgets,
    last: RefCell<UiState>,
    shown_pile: RefCell<Vec<PathBuf>>,
    /// Set while a snapshot is applied, so that the toggles it sets are
    /// not taken for the user's clicks.
    applying: Cell<bool>,
    content: Cell<Option<WindowContent>>,
    pairing_running: Cell<bool>,
    /// Identity key (`reader` + serial/ATR) of the local card currently shown
    /// in the PIN codes window; transitions clear all form entries.
    pin_codes_card_key: RefCell<Option<String>>,
    /// Identity key of the local card for which the PIN codes window already
    /// auto-opened once.
    opened_for_card_key: RefCell<Option<String>>,
}

/// Presentation driver using GTK 4.
pub struct Gtk4Driver {
    receiver: Option<std::sync::mpsc::Receiver<UiState>>,
}

impl std::fmt::Debug for Gtk4Driver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Gtk4Driver").finish_non_exhaustive()
    }
}

/// Notification callback invoked on state changes.
pub type StateChangeCallback = Box<dyn Fn(&UiState) + Send + Sync + 'static>;

impl Gtk4Driver {
    /// Construct a new driver and its state notification callback.
    pub fn create() -> (Self, StateChangeCallback) {
        let (sender, receiver) = std::sync::mpsc::channel::<UiState>();
        let on_state_change: StateChangeCallback = Box::new(move |state: &UiState| {
            let _ = sender.send(state.clone());
        });
        (
            Self {
                receiver: Some(receiver),
            },
            on_state_change,
        )
    }

    fn load_css() {
        let provider = gtk4::CssProvider::new();
        provider.load_from_data(CSS);
        if let Some(display) = gdk::Display::default() {
            gtk4::style_context_add_provider_for_display(
                &display,
                &provider,
                gtk4::STYLE_PROVIDER_PRIORITY_APPLICATION,
            );
        }
    }
}

impl UiDriver for Gtk4Driver {
    fn init(&mut self) -> Result<(), GuiCoreError> {
        Ok(())
    }

    fn render(&mut self, _state: &UiState) {}

    fn run(mut self, controller: Arc<RefineIdController>) -> Result<(), GuiCoreError> {
        gtk4::init().map_err(|e| GuiCoreError::Driver(e.to_string()))?;
        glib::set_prgname(Some("refineid-gui"));
        glib::set_application_name("RefineID");
        Self::load_css();

        let ui = Ui::build(&controller);
        let receiver = self.receiver.take();
        if let Some(receiver) = &receiver {
            // Discard startup snapshots emitted before the window is built;
            // `controller.state()` below already holds the freshest snapshot.
            while receiver.try_recv().is_ok() {}
        }
        ui.apply(&controller.state());

        if let Some(receiver) = receiver {
            let polled = Rc::downgrade(&ui);
            glib::timeout_add_local(STATE_POLL, move || {
                let Some(ui) = polled.upgrade() else {
                    return glib::ControlFlow::Break;
                };
                let mut latest = None;
                while let Ok(state) = receiver.try_recv() {
                    latest = Some(state);
                }
                if let Some(state) = latest {
                    ui.apply(&state);
                }
                glib::ControlFlow::Continue
            });
        }

        let main_loop = glib::MainLoop::new(None, false);
        let quit = main_loop.clone();
        ui.window.connect_close_request(move |_| {
            quit.quit();
            glib::Propagation::Proceed
        });
        ui.window.present();
        main_loop.run();

        controller.stop();
        Ok(())
    }
}

impl Ui {
    fn build(controller: &Arc<RefineIdController>) -> Rc<Self> {
        let window = gtk4::Window::builder()
            .title("RefineID")
            .default_width(WINDOW_WIDTH)
            .resizable(true)
            .build();

        let root = column();
        root.set_margin_top(PADDING);
        root.set_margin_bottom(PADDING);
        root.set_margin_start(PADDING);
        root.set_margin_end(PADDING);

        // Top status row matching macOS `StatusView+Identity.swift` and FLTK:
        // rounded bordered status/identity box on the left, 4 px gap,
        // matching rounded bordered PIN Codes or Remote Access box on the right.
        let status_row = gtk4::Box::builder()
            .orientation(gtk4::Orientation::Horizontal)
            .spacing(IDENTITY_KEY_GAP)
            .build();
        let status_box = gtk4::Box::builder()
            .orientation(gtk4::Orientation::Horizontal)
            .spacing(SPACING)
            .hexpand(true)
            .valign(gtk4::Align::Fill)
            .height_request(STATUS_ROW_HEIGHT)
            .build();
        status_box.add_css_class("status-box");
        let status_spinner = gtk4::Spinner::new();
        status_spinner.set_visible(false);
        status_spinner.set_valign(gtk4::Align::Center);
        name(&status_spinner, window::SIGNING_DOCUMENT);
        let identity = text_label("");
        identity.set_selectable(false);
        identity.set_hexpand(true);
        identity.set_halign(gtk4::Align::Start);
        identity.set_valign(gtk4::Align::Center);
        let status_ok = gtk4::Button::with_label(window::OK);
        status_ok.set_valign(gtk4::Align::Center);
        status_ok.set_visible(false);
        status_box.append(&status_spinner);
        status_box.append(&identity);
        status_box.append(&status_ok);

        let remote_switch = gtk4::ToggleButton::builder()
            .icon_name(PHONE_ICON)
            .tooltip_text(window::REMOTE_ACCESS)
            .halign(gtk4::Align::End)
            .valign(gtk4::Align::Fill)
            .height_request(STATUS_ROW_HEIGHT)
            .build();
        remote_switch.add_css_class("flat");
        remote_switch.add_css_class("pin-codes-box");
        name(&remote_switch, window::REMOTE_ACCESS);

        let pin_codes_button = gtk4::Button::builder()
            .icon_name(PIN_CODES_ICON)
            .tooltip_text(window::PIN_CODES)
            .valign(gtk4::Align::Fill)
            .height_request(STATUS_ROW_HEIGHT)
            .visible(false)
            .build();
        pin_codes_button.add_css_class("flat");
        pin_codes_button.add_css_class("pin-codes-box");
        name(&pin_codes_button, window::PIN_CODES);

        status_row.append(&status_box);
        status_row.append(&remote_switch);
        status_row.append(&pin_codes_button);
        root.append(&status_row);

        // EstEID 2025 initial PIN 2 notice box (matches macOS `pin2ChangeNotice`).
        let pin2_notice = gtk4::Box::builder()
            .orientation(gtk4::Orientation::Vertical)
            .valign(gtk4::Align::Center)
            .hexpand(true)
            .height_request(DROP_HEIGHT)
            .visible(false)
            .build();
        pin2_notice.add_css_class("pin2-notice");
        let pin2_notice_label = gtk4::Label::builder()
            .label(window::CHANGE_PIN2_BEFORE_SIGNING)
            .justify(gtk4::Justification::Center)
            .halign(gtk4::Align::Center)
            .valign(gtk4::Align::Center)
            .vexpand(true)
            .wrap(true)
            .build();
        pin2_notice_label.add_css_class("notice-orange");
        pin2_notice.append(&pin2_notice_label);
        root.append(&pin2_notice);

        // The pairing prompt.
        let prompt = column();
        prompt.append(&text_label(window::PAIRING_PROMPT));
        let prompt_row = gtk4::Box::builder()
            .orientation(gtk4::Orientation::Horizontal)
            .spacing(SPACING)
            .build();
        let pairing_controller = Arc::clone(controller);
        let pairing_boxes = CodeBoxes::new(
            PAIRING_CODE_LENGTH,
            Some(PAIRING_CODE_GROUP_SIZE),
            window::PAIRING_CODE,
            None,
            pairing_code,
            move |code| pairing_controller.handle_intent(UserIntent::StartPairing { code }),
        );
        let pairing_spinner = gtk4::Spinner::new();
        name(&pairing_spinner, window::CONNECTING_TO_PHONE_PROGRESS);
        prompt_row.append(&pairing_boxes.container);
        prompt_row.append(&pairing_spinner);
        prompt.append(&prompt_row);
        root.append(&prompt);

        // The card access number entry.
        let can = column();
        let can_controller = Arc::clone(controller);
        let can_boxes = CodeBoxes::new(
            CAN_DIGITS,
            None,
            window::CARD_ACCESS_NUMBER,
            Some(window::CAN_CAPTION),
            access_number,
            move |digits| {
                if let Ok(number) = Can::new(&digits) {
                    can_controller.handle_intent(UserIntent::EnterCan(number));
                }
            },
        )
        .hide_until_revealed(window::SHOW_CAN);
        can.append(&can_boxes.container);
        root.append(&can);

        let activation = build_activation(controller);
        root.append(&activation.container);

        // The drop area, optional PDF/ASiC-E format picker, and centered Sign… bar.
        let documents = column();
        let drop_area = column();
        drop_area.add_css_class("drop-area");
        drop_area.set_size_request(-1, DROP_HEIGHT);
        name(&drop_area, window::DOCUMENTS_TO_SIGN);
        let invitation = gtk4::Box::builder()
            .orientation(gtk4::Orientation::Vertical)
            .spacing(INVITATION_SPACING)
            .valign(gtk4::Align::Center)
            .vexpand(true)
            .build();
        let drop_icon = gtk4::Image::from_icon_name(DROP_ICON);
        drop_icon.set_pixel_size(DROP_ICON_SIZE);
        drop_icon.add_css_class("dim-label");
        invitation.append(&drop_icon);
        let invitation_text = gtk4::Label::new(Some(window::DROP_INVITATION));
        invitation_text.add_css_class("dim-label");
        invitation.append(&invitation_text);
        let choose = gtk4::Button::with_label(window::CHOOSE);
        choose.add_css_class("flat");
        choose.add_css_class("link-button");
        choose.set_halign(gtk4::Align::Center);
        invitation.append(&choose);
        drop_area.append(&invitation);

        let pile_list = gtk4::ListBox::builder()
            .selection_mode(gtk4::SelectionMode::None)
            .build();
        name(&pile_list, window::DOCUMENTS_TO_SIGN);
        let pile = gtk4::ScrolledWindow::builder()
            .hscrollbar_policy(gtk4::PolicyType::Never)
            .propagate_natural_height(true)
            .max_content_height(PILE_HEIGHT)
            .child(&pile_list)
            .build();
        drop_area.append(&pile);
        let pile_divider = gtk4::Separator::new(gtk4::Orientation::Horizontal);
        drop_area.append(&pile_divider);
        let pile_footer = gtk4::Box::builder()
            .orientation(gtk4::Orientation::Horizontal)
            .spacing(COMPACT_GAP)
            .halign(gtk4::Align::End)
            .build();
        let add = gtk4::Button::with_label(window::ADD);
        add.add_css_class("flat");
        add.add_css_class("link-button");
        let clear = gtk4::Button::with_label(window::CLEAR);
        clear.add_css_class("flat");
        clear.add_css_class("link-button");
        pile_footer.append(&add);
        pile_footer.append(&clear);
        drop_area.append(&pile_footer);
        documents.append(&drop_area);

        // Format selector (PDF | ASiC-E), visible only when all queued files are PDFs.
        let format_row = gtk4::Box::builder()
            .orientation(gtk4::Orientation::Horizontal)
            .halign(gtk4::Align::Start)
            .visible(false)
            .build();
        let format_linked = gtk4::Box::builder()
            .orientation(gtk4::Orientation::Horizontal)
            .build();
        format_linked.add_css_class("linked");
        let format_pdf = gtk4::ToggleButton::with_label(window::FORMAT_PDF);
        let format_asice = gtk4::ToggleButton::with_label(window::FORMAT_ASICE);
        format_asice.set_group(Some(&format_pdf));
        format_linked.append(&format_pdf);
        format_linked.append(&format_asice);
        name(&format_linked, window::SIGNING_METHOD);
        format_row.append(&format_linked);
        documents.append(&format_row);

        // Centered action bar with prominent `Sign…` button (matches macOS `StatusActionBar`).
        let action_bar = gtk4::Box::builder()
            .orientation(gtk4::Orientation::Horizontal)
            .spacing(SPACING)
            .halign(gtk4::Align::Center)
            .margin_top(COMPACT_GAP)
            .visible(false)
            .build();
        let sign = gtk4::Button::with_label(window::SIGN);
        sign.add_css_class("suggested-action");
        action_bar.append(&sign);
        documents.append(&action_bar);
        root.append(&documents);

        window.set_child(Some(&root));
        let pin2_prompt = build_pin2_prompt(&window);
        let pin_codes = build_pin_codes();

        let ui = Rc::new(Self {
            controller: Arc::clone(controller),
            window,
            remote_switch,
            status_row,
            status_box,
            status_spinner,
            identity,
            status_ok,
            pin_codes_button,
            pin2_notice,
            prompt,
            pairing_boxes,
            pairing_spinner,
            can,
            can_boxes,
            activation,
            documents,
            drop_area,
            invitation,
            pile,
            pile_list,
            pile_divider,
            pile_footer,
            format_row,
            format_pdf,
            format_asice,
            action_bar,
            sign,
            pin2_prompt,
            pin_codes,
            last: RefCell::new(UiState::default()),
            shown_pile: RefCell::new(Vec::new()),
            applying: Cell::new(false),
            content: Cell::new(None),
            pairing_running: Cell::new(false),
            pin_codes_card_key: RefCell::new(None),
            opened_for_card_key: RefCell::new(None),
        });
        ui.wire(&choose, &add, &clear);
        ui
    }

    /// Connects the controls that need the whole window using `Weak<Ui>`
    /// so widget signal closures never form strong `Rc<Ui>` reference cycles.
    fn wire(self: &Rc<Self>, choose: &gtk4::Button, add: &gtk4::Button, clear: &gtk4::Button) {
        let weak = Rc::downgrade(self);
        self.remote_switch.connect_toggled(move |switch| {
            if let Some(ui) = weak.upgrade()
                && !ui.applying.get()
            {
                ui.controller
                    .handle_intent(UserIntent::SetRemoteUse(switch.is_active()));
            }
        });
        let weak = Rc::downgrade(self);
        self.pin_codes_button.connect_clicked(move |_| {
            if let Some(ui) = weak.upgrade() {
                ui.pin_codes.window.present();
            }
        });
        let controller = Arc::clone(&self.controller);
        self.status_ok
            .connect_clicked(move |_| controller.handle_intent(UserIntent::AcknowledgeStatus));

        for button in [choose, add] {
            let weak = Rc::downgrade(self);
            button.connect_clicked(move |_| {
                if let Some(ui) = weak.upgrade() {
                    ui.choose_documents();
                }
            });
        }
        let controller = Arc::clone(&self.controller);
        clear.connect_clicked(move |_| controller.handle_intent(UserIntent::ClearDocuments));

        let drop = gtk4::DropTarget::new(gdk::FileList::static_type(), gdk::DragAction::COPY);
        let controller = Arc::clone(&self.controller);
        let area = self.drop_area.clone();
        drop.connect_drop(move |_, value, _, _| {
            area.remove_css_class("targeted");
            let Ok(files) = value.get::<gdk::FileList>() else {
                return false;
            };
            let paths: Vec<PathBuf> = files
                .files()
                .iter()
                .filter_map(|file| file.path())
                .collect();
            if paths.is_empty() {
                return false;
            }
            controller.handle_intent(UserIntent::AddDocuments(paths));
            true
        });
        let area = self.drop_area.clone();
        drop.connect_enter(move |_, _, _| {
            area.add_css_class("targeted");
            gdk::DragAction::COPY
        });
        let area = self.drop_area.clone();
        drop.connect_leave(move |_| area.remove_css_class("targeted"));
        self.drop_area.add_controller(drop);

        for (button, format) in [
            (&self.format_pdf, SignFormat::Pades),
            (&self.format_asice, SignFormat::AsicE),
        ] {
            let weak = Rc::downgrade(self);
            button.connect_toggled(move |button| {
                if button.is_active()
                    && let Some(ui) = weak.upgrade()
                    && !ui.applying.get()
                {
                    ui.controller
                        .handle_intent(UserIntent::SetSignFormat(format));
                }
            });
        }

        let weak = Rc::downgrade(self);
        self.sign.connect_clicked(move |_| {
            if let Some(ui) = weak.upgrade() {
                ui.on_sign_clicked();
            }
        });

        // Modal PIN 2 prompt wiring (uses Weak<Ui> to avoid Rc<Ui> retention cycles).
        let weak: Weak<Self> = Rc::downgrade(self);
        self.pin2_prompt.entry.connect_changed(move |entry| {
            if let Some(ui) = weak.upgrade() {
                let text = entry.text();
                let ready = window::pin2_entry_complete(&ui.last.borrow(), &text);
                ui.pin2_prompt.sign_button.set_sensitive(ready);
            }
        });
        let weak = Rc::downgrade(self);
        self.pin2_prompt.entry.connect_activate(move |_| {
            if let Some(ui) = weak.upgrade() {
                ui.submit_pin2_prompt();
            }
        });
        let weak = Rc::downgrade(self);
        self.pin2_prompt.sign_button.connect_clicked(move |_| {
            if let Some(ui) = weak.upgrade() {
                ui.submit_pin2_prompt();
            }
        });
        let weak = Rc::downgrade(self);
        self.pin2_prompt.cancel_button.connect_clicked(move |_| {
            if let Some(ui) = weak.upgrade() {
                ui.close_pin2_prompt();
            }
        });
        let weak = Rc::downgrade(self);
        self.pin2_prompt.window.connect_close_request(move |_| {
            if let Some(ui) = weak.upgrade() {
                ui.close_pin2_prompt();
            }
            glib::Propagation::Stop
        });

        let weak = Rc::downgrade(self);
        self.pin_codes.window.connect_close_request(move |window| {
            window.set_visible(false);
            if let Some(ui) = weak.upgrade() {
                for entry in &ui.pin_codes.entries {
                    entry.set_text("");
                }
            }
            glib::Propagation::Stop
        });
        for entry in &self.pin_codes.entries {
            let weak = Rc::downgrade(self);
            entry.connect_changed(move |_| {
                if let Some(ui) = weak.upgrade() {
                    ui.update_pin_action();
                }
            });
        }
        let weak = Rc::downgrade(self);
        self.pin_codes.action.connect_clicked(move |_| {
            if let Some(ui) = weak.upgrade() {
                ui.run_pin_task();
            }
        });
        for (task, button) in &self.pin_codes.task_buttons {
            let weak = Rc::downgrade(self);
            let task = *task;
            button.connect_toggled(move |button| {
                if button.is_active()
                    && let Some(ui) = weak.upgrade()
                    && !ui.applying.get()
                {
                    ui.show_pin_task(task);
                }
            });
        }
    }

    /// Opens the file dialog; the chosen files join the pile.
    fn choose_documents(&self) {
        let controller = Arc::clone(&self.controller);
        gtk4::FileDialog::new().open_multiple(
            Some(&self.window),
            gio::Cancellable::NONE,
            move |chosen| {
                let Ok(files) = chosen else { return };
                let paths: Vec<PathBuf> = (0..files.n_items())
                    .filter_map(|index| files.item(index))
                    .filter_map(|item| item.downcast::<gio::File>().ok())
                    .filter_map(|file| file.path())
                    .collect();
                if !paths.is_empty() {
                    controller.handle_intent(UserIntent::AddDocuments(paths));
                }
            },
        );
    }

    /// Starts phone signing directly or opens the modal PIN 2 prompt for a local card.
    fn on_sign_clicked(&self) {
        let state = self.last.borrow().clone();
        if !window::can_sign(&state) {
            return;
        }
        if state.phone_signs() {
            self.controller.handle_intent(UserIntent::SignDocuments {
                pin2: None,
                expected_serial: None,
                expected_batch_revision: Some(state.batch_revision),
            });
            return;
        }
        let (Some(target_key), Some(target_serial)) = (
            window::local_card_identity_key(&state),
            state.card_serial.clone(),
        ) else {
            return;
        };
        self.pin2_prompt
            .limit
            .set(window::signing_pin_max_length(&state));
        *self.pin2_prompt.target_key.borrow_mut() = Some(target_key);
        *self.pin2_prompt.target_serial.borrow_mut() = Some(target_serial);
        self.pin2_prompt
            .target_batch_revision
            .set(Some(state.batch_revision));
        self.pin2_prompt.entry.set_text("");
        self.pin2_prompt.sign_button.set_sensitive(false);
        self.pin2_prompt.window.present();
        self.pin2_prompt.entry.grab_focus();
    }

    fn submit_pin2_prompt(&self) {
        let state = self.last.borrow().clone();
        let current_key = window::local_card_identity_key(&state);
        let expected_serial = self.pin2_prompt.target_serial.borrow().clone();
        let expected_batch_revision = self.pin2_prompt.target_batch_revision.get();
        if current_key != *self.pin2_prompt.target_key.borrow() {
            self.close_pin2_prompt();
            if expected_serial.is_some() {
                self.controller.handle_intent(UserIntent::SignDocuments {
                    pin2: None,
                    expected_serial,
                    expected_batch_revision: None,
                });
            }
            return;
        }
        if expected_batch_revision.is_some_and(|rev| rev != state.batch_revision) {
            self.close_pin2_prompt();
            self.controller.handle_intent(UserIntent::SignDocuments {
                pin2: None,
                expected_serial,
                expected_batch_revision,
            });
            return;
        }
        if !window::can_sign(&state) {
            self.close_pin2_prompt();
            return;
        }
        let text = self.pin2_prompt.entry.text();
        if !window::pin2_entry_complete(&state, &text) {
            return;
        }
        let pin2 = to_pin_bytes(&text);
        drop(text);
        self.close_pin2_prompt();
        let Some(pin2) = pin2 else {
            refineid_dev_errors::report!(Gui, "modal PIN 2 conversion failed", "invalid PIN bytes");
            return;
        };
        self.controller.handle_intent(UserIntent::SignDocuments {
            pin2: Some(pin2),
            expected_serial,
            expected_batch_revision,
        });
    }

    fn close_pin2_prompt(&self) {
        self.pin2_prompt.entry.set_text("");
        *self.pin2_prompt.target_key.borrow_mut() = None;
        *self.pin2_prompt.target_serial.borrow_mut() = None;
        self.pin2_prompt.target_batch_revision.set(None);
        self.pin2_prompt.sign_button.set_sensitive(false);
        self.pin2_prompt.window.set_visible(false);
    }

    fn pin_entries(&self) -> [Zeroizing<String>; PIN_TASK_FIELDS] {
        self.pin_codes
            .entries
            .each_ref()
            .map(|entry| Zeroizing::new(entry.text().to_string()))
    }

    fn update_pin_action(&self) {
        let task = self.pin_codes.task.get();
        let entries = self.pin_entries();
        let state = self.last.borrow();
        let ready = task.complete(&state, entries.each_ref().map(|entry| entry.as_str()))
            && task.available(&state);
        self.pin_codes.action.set_sensitive(ready);
    }

    /// Sets the PIN codes fields' digit limits from the card in use for
    /// the task shown.
    fn limit_pin_fields(&self) {
        let limits = self.pin_codes.task.get().field_limits(&self.last.borrow());
        for (limit, digits) in self.pin_codes.limits.iter().zip(limits) {
            limit.set(digits);
        }
    }

    fn show_pin_task(&self, task: PinTask) {
        self.pin_codes.task.set(task);
        self.limit_pin_fields();
        for (label, text) in self.pin_codes.field_labels.iter().zip(task.fields()) {
            label.set_label(text);
        }
        for (entry, text) in self.pin_codes.entries.iter().zip(task.fields()) {
            entry.set_text("");
            name(entry, text);
        }
        self.pin_codes.action.set_label(task.action());
        self.update_pin_action();
    }

    fn run_pin_task(&self) {
        let task = self.pin_codes.task.get();
        let entries = self.pin_entries();
        for entry in &self.pin_codes.entries {
            entry.set_text("");
        }
        let state = self.last.borrow().clone();
        if !task.complete(&state, entries.each_ref().map(|entry| entry.as_str())) {
            return;
        }
        let (Some(presented), Some(new_pin)) =
            (to_pin_bytes(&entries[0]), to_pin_bytes(&entries[1]))
        else {
            return;
        };
        let slot = task.manage_slot();
        let expected_serial = state.card_serial;
        self.controller.handle_intent(if task.uses_puk() {
            UserIntent::ReactivatePin {
                slot,
                puk: presented,
                new_pin,
                expected_serial,
            }
        } else {
            UserIntent::ChangePin {
                slot,
                current_pin: presented,
                new_pin,
                expected_serial,
            }
        });
    }

    /// Applies one snapshot of the controller's state.
    fn apply(&self, state: &UiState) {
        self.applying.set(true);
        *self.last.borrow_mut() = state.clone();
        self.window.set_title(Some(&state.window_title));

        let line = IdentityLine::derive(state);
        let content = WindowContent::derive(state);
        let entered = self.content.replace(Some(content)) != Some(content);
        let pile = !state.pdf_documents.is_empty();
        let signing_in_flight = state.signing;

        let max_len = window::signing_pin_max_length(state);
        self.pin2_prompt.limit.set(max_len);
        let prompt_was_visible = self.pin2_prompt.window.get_visible();
        let prompt_target_changed = prompt_was_visible
            && (window::local_card_identity_key(state) != *self.pin2_prompt.target_key.borrow()
                || self
                    .pin2_prompt
                    .target_batch_revision
                    .get()
                    .is_some_and(|rev| rev != state.batch_revision));
        if prompt_target_changed {
            let expected_serial = self.pin2_prompt.target_serial.borrow().clone();
            let expected_batch_revision = self.pin2_prompt.target_batch_revision.get();
            self.close_pin2_prompt();
            self.controller.handle_intent(UserIntent::SignDocuments {
                pin2: None,
                expected_serial,
                expected_batch_revision,
            });
        } else if !window::can_sign(state) {
            self.close_pin2_prompt();
        } else if prompt_was_visible {
            let current = self.pin2_prompt.entry.text();
            let kept = Zeroizing::new(digits_only(&current, max_len));
            if kept.as_str() != current.as_str() {
                self.pin2_prompt.entry.set_text(&kept);
            }
            self.pin2_prompt
                .sign_button
                .set_sensitive(window::pin2_entry_complete(state, &kept));
        }

        // Top status row: shows active signing progress, error + OK,
        // saved outcome, or the cardholder / reader identity line, alongside
        // the PIN Codes or Remote Access box.
        let opens_pin_codes = window::toolbar_opens_pin_codes(state);
        let switches_remote = window::toolbar_switches_remote_use(state);
        let replaced = matches!(
            content,
            WindowContent::CardAccessNumber(_) | WindowContent::Activation
        );
        let has_error = !state.status_message.is_empty();
        let sign_result = state.sign_result.clone().unwrap_or_default();
        let has_result = !sign_result.is_empty();
        let show_status_message = signing_in_flight || has_error || has_result;
        let identity_text = line.text();
        let show_status_box =
            has_error || (!replaced && (show_status_message || !identity_text.is_empty()));
        let show_remote = !replaced && switches_remote && !show_status_message;
        let show_pin_codes = !replaced && opens_pin_codes && !show_status_message;
        let show_status_row = show_status_box || show_remote || show_pin_codes;
        self.status_row.set_visible(show_status_row);
        self.status_box.set_visible(show_status_box);
        self.remote_switch.set_hexpand(!show_status_box);
        self.remote_switch.set_visible(show_remote);
        self.remote_switch.set_active(state.remote_use);
        self.remote_switch
            .update_property(&[gtk4::accessible::Property::Description(
                if state.remote_use {
                    window::REMOTE_ON
                } else {
                    window::REMOTE_OFF
                },
            )]);
        self.pin_codes_button.set_visible(show_pin_codes);

        self.identity.remove_css_class("dim-label");
        self.identity.remove_css_class("error");
        self.identity.remove_css_class("notice-orange");
        if signing_in_flight {
            self.status_spinner.set_visible(true);
            self.status_spinner.set_spinning(true);
            self.identity.set_label(window::SIGNING_DOCUMENT);
            self.status_ok.set_visible(false);
        } else if has_error {
            self.status_spinner.set_visible(false);
            self.status_spinner.set_spinning(false);
            self.identity.set_label(&state.status_message);
            self.identity.add_css_class("error");
            self.status_ok.set_visible(true);
        } else if has_result {
            self.status_spinner.set_visible(false);
            self.status_spinner.set_spinning(false);
            self.identity.set_label(&sign_result);
            self.status_ok.set_visible(true);
        } else {
            self.status_spinner.set_visible(false);
            self.status_spinner.set_spinning(false);
            self.identity.set_label(&identity_text);
            self.status_ok.set_visible(false);
            if line.is_warning() {
                self.identity.add_css_class("notice-orange");
            } else if !line.is_holder() {
                self.identity.add_css_class("dim-label");
            }
        }

        // EstEID 2025 initial PIN 2 notice box (replaces drop area).
        self.pin2_notice
            .set_visible(content == WindowContent::Pin2ChangeRequired && !show_status_message);

        // The pairing prompt.
        self.prompt
            .set_visible(content == WindowContent::PairingPrompt);
        let running = state.pairing.is_some();
        self.pairing_boxes.entry.set_sensitive(!running);
        self.pairing_spinner.set_visible(running);
        self.pairing_spinner.set_spinning(running);
        if self.pairing_running.replace(running) && !running {
            self.pairing_boxes.clear();
            self.pairing_boxes
                .set_refused(!state.status_message.is_empty());
        }
        if entered && content == WindowContent::PairingPrompt {
            self.pairing_boxes.clear();
            self.pairing_boxes.entry.grab_focus();
        }

        // The card access number.
        let can_request = match content {
            WindowContent::CardAccessNumber(request) => Some(request),
            _ => None,
        };
        self.can.set_visible(can_request.is_some());
        if entered && can_request.is_some() {
            self.can_boxes.clear();
            self.can_boxes
                .set_refused(can_request == Some(CanRequest::Refused));
            self.can_boxes.entry.grab_focus();
        }

        // The activation form.
        self.activation
            .container
            .set_visible(content == WindowContent::Activation);
        if content == WindowContent::Activation {
            let current_key = window::local_card_identity_key(state);
            let activation_card_changed = *self.activation.card_key.borrow() != current_key;
            if activation_card_changed {
                *self.activation.card_key.borrow_mut() = current_key;
                for entry in &self.activation.entries {
                    entry.set_text("");
                }
            }
            *self.activation.target_serial.borrow_mut() = state.card_serial.clone();
            self.activation
                .heading
                .set_label(window::activation_heading(state));
            for (limit, digits) in self
                .activation
                .limits
                .iter()
                .zip(window::activation_field_limits(state))
            {
                limit.set(digits);
            }
            if entered || activation_card_changed {
                self.activation.code.grab_focus();
            }
        } else {
            *self.activation.card_key.borrow_mut() = None;
            *self.activation.target_serial.borrow_mut() = None;
            for entry in &self.activation.entries {
                entry.set_text("");
            }
        }

        // The documents section.
        self.documents
            .set_visible(content == WindowContent::Documents);
        self.apply_pile(state);
        let every_one_a_pdf = pile && SignFormat::shared(&state.pdf_documents) == SignFormat::Pades;
        self.format_row.set_visible(every_one_a_pdf);
        match state.sign_format {
            SignFormat::Pades => self.format_pdf.set_active(true),
            SignFormat::AsicE => self.format_asice.set_active(true),
        }
        self.action_bar.set_visible(pile);
        self.sign.set_sensitive(window::can_sign(state));

        self.apply_pin_codes(state, opens_pin_codes);
        self.applying.set(false);
    }

    /// Lists the pile, or shows the invitation while it is empty.
    fn apply_pile(&self, state: &UiState) {
        let pile = !state.pdf_documents.is_empty();
        self.invitation.set_visible(!pile);
        self.pile.set_visible(pile);
        self.pile_divider.set_visible(pile);
        self.pile_footer.set_visible(pile);
        if *self.shown_pile.borrow() == state.pdf_documents {
            return;
        }
        self.shown_pile.replace(state.pdf_documents.clone());
        while let Some(row) = self.pile_list.first_child() {
            self.pile_list.remove(&row);
        }
        for document in &state.pdf_documents {
            let file_name = document.file_name().map_or_else(
                || document.display().to_string(),
                |name| name.to_string_lossy().into_owned(),
            );
            let row = gtk4::Box::builder()
                .orientation(gtk4::Orientation::Horizontal)
                .spacing(PILE_ROW_SPACING)
                .margin_top(COMPACT_GAP)
                .margin_bottom(COMPACT_GAP)
                .build();
            let file_icon = gtk4::Image::from_icon_name(FILE_ICON);
            file_icon.add_css_class("dim-label");
            let label = gtk4::Label::builder()
                .label(&file_name)
                .halign(gtk4::Align::Start)
                .hexpand(true)
                .ellipsize(gtk4::pango::EllipsizeMode::Middle)
                .tooltip_text(document.display().to_string())
                .build();
            let remove = gtk4::Button::from_icon_name(REMOVE_ICON);
            remove.add_css_class("flat");
            remove.add_css_class("circular");
            let remove_name = window::remove_document(&file_name);
            remove.set_tooltip_text(Some(&remove_name));
            name(&remove, &remove_name);
            let controller = Arc::clone(&self.controller);
            let path = document.clone();
            remove.connect_clicked(move |_| {
                controller.handle_intent(UserIntent::RemoveDocument(path.clone()));
            });
            row.append(&file_icon);
            row.append(&label);
            row.append(&remove);
            self.pile_list.append(&row);
        }
    }

    /// Updates the PIN codes window, opens it by itself once per card
    /// when a code is below the retry floor or EstEID 2025 initial PIN 2
    /// must be changed, clears inputs on card replacement, and closes it
    /// when the card leaves.
    fn apply_pin_codes(&self, state: &UiState, card_here: bool) {
        let pin = &self.pin_codes;
        if !card_here {
            *self.pin_codes_card_key.borrow_mut() = None;
            *self.opened_for_card_key.borrow_mut() = None;
            for entry in &pin.entries {
                entry.set_text("");
            }
            pin.window.set_visible(false);
            return;
        }
        let current_key = window::local_card_identity_key(state);
        let card_changed = *self.pin_codes_card_key.borrow() != current_key;
        if card_changed {
            *self.pin_codes_card_key.borrow_mut() = current_key.clone();
            if *self.opened_for_card_key.borrow() != current_key {
                *self.opened_for_card_key.borrow_mut() = None;
            }
            for entry in &pin.entries {
                entry.set_text("");
            }
        }
        let recovery = Recovery::derive(state);
        self.pin_codes_button.remove_css_class("error");
        self.pin_codes_button.remove_css_class("notice-orange");
        match window::pin_codes_button_tone(state) {
            PinCodesButtonTone::Critical => self.pin_codes_button.add_css_class("error"),
            PinCodesButtonTone::Warning => self.pin_codes_button.add_css_class("notice-orange"),
            PinCodesButtonTone::Normal => {}
        }
        let desc = window::pin_codes_button_description(state);
        self.pin_codes_button
            .set_tooltip_text(Some(if desc.is_empty() {
                window::PIN_CODES
            } else {
                desc
            }));
        self.pin_codes_button
            .update_property(&[gtk4::accessible::Property::Description(desc)]);

        let sentences = recovery.map(Recovery::sentences);
        for (index, label) in pin.recovery.iter().enumerate() {
            let text = sentences.map(|pair| pair[index]).unwrap_or_default();
            label.set_label(text);
            label.set_visible(!text.is_empty());
            if recovery == Some(Recovery::UseOtherSoftware) {
                label.add_css_class("error");
            } else {
                label.remove_css_class("error");
            }
        }

        let tasks = Recovery::tasks_for(state);
        for (task, button) in &pin.task_buttons {
            button.set_visible(tasks.contains(task));
        }
        pin.tasks.set_visible(!tasks.is_empty());
        pin.form.set_visible(!tasks.is_empty());
        if tasks.is_empty() {
            for entry in &pin.entries {
                entry.set_text("");
            }
        }
        let preferred = Recovery::initial_task_for(state);
        let auto_opening = window::opens_pin_codes_automatically(state)
            && current_key.is_some()
            && *self.opened_for_card_key.borrow() != current_key;
        if let Some(preferred) = preferred
            && (!tasks.contains(&pin.task.get()) || auto_opening || card_changed)
        {
            if let Some((_, button)) = pin.task_buttons.iter().find(|(task, _)| *task == preferred)
            {
                button.set_active(true);
            }
            self.show_pin_task(preferred);
        }
        self.limit_pin_fields();
        self.update_pin_action();

        let entries = window::attempts_below_full(state);
        while let Some(child) = pin.attempts_entries.first_child() {
            pin.attempts_entries.remove(&child);
        }
        for entry in &entries {
            let item = gtk4::Box::builder()
                .orientation(gtk4::Orientation::Horizontal)
                .spacing(4)
                .build();
            let text = gtk4::Label::new(Some(&entry.text));
            item.append(&text);
            if entry.below_floor {
                item.add_css_class("error");
                item.append(&gtk4::Image::from_icon_name(BELOW_FLOOR_ICON));
            } else {
                item.add_css_class("dim-label");
            }
            pin.attempts_entries.append(&item);
        }
        pin.attempts.set_visible(!entries.is_empty());
        pin.error.set_label(&state.status_message);
        pin.error.set_visible(!state.status_message.is_empty());

        if auto_opening {
            *self.opened_for_card_key.borrow_mut() = current_key;
            pin.window.present();
        }
    }
}

fn build_pin2_prompt(parent: &gtk4::Window) -> Pin2PromptWidgets {
    let window = gtk4::Window::builder()
        .title(window::ENTER_PIN2_PROMPT)
        .transient_for(parent)
        .modal(true)
        .resizable(false)
        .build();
    let root = column();
    root.set_margin_top(PADDING);
    root.set_margin_bottom(PADDING);
    root.set_margin_start(PADDING);
    root.set_margin_end(PADDING);

    let heading = text_label(window::ENTER_PIN2_PROMPT);
    heading.add_css_class("heading");
    root.append(&heading);

    let limit = digit_limit(PinBytes::MAX_LENGTH);
    let entry = pin_field(window::PIN_2, &limit);
    entry.set_width_request(PIN_PROMPT_WIDTH);
    root.append(&entry);

    let buttons = gtk4::Box::builder()
        .orientation(gtk4::Orientation::Horizontal)
        .spacing(SPACING)
        .halign(gtk4::Align::End)
        .build();
    let cancel_button = gtk4::Button::with_label(window::CANCEL);
    let sign_button = gtk4::Button::with_label(window::SIGN_CONFIRM);
    sign_button.add_css_class("suggested-action");
    sign_button.set_sensitive(false);
    buttons.append(&cancel_button);
    buttons.append(&sign_button);
    root.append(&buttons);

    window.set_child(Some(&root));
    Pin2PromptWidgets {
        window,
        entry,
        limit,
        sign_button,
        cancel_button,
        target_key: RefCell::new(None),
        target_serial: RefCell::new(None),
        target_batch_revision: Cell::new(None),
    }
}

fn build_activation(controller: &Arc<RefineIdController>) -> ActivationWidgets {
    let container = column();
    let heading = text_label(window::IDENTITY_CARD_ACTIVATION);
    heading.add_css_class("heading");
    container.append(&heading);
    let limits = window::activation_field_limits(&controller.state()).map(digit_limit);
    let code = pin_field(window::ACTIVATION_PIN, &limits[0]);
    container.append(&form_row(&text_label(window::ACTIVATION_PIN), &code));
    let pin1 = [
        pin_field(window::NEW_PIN_1, &limits[1]),
        pin_field(window::NEW_PIN_1_AGAIN, &limits[2]),
    ];
    let pin2 = [
        pin_field(window::NEW_PIN_2, &limits[3]),
        pin_field(window::NEW_PIN_2_AGAIN, &limits[4]),
    ];
    for (entry, text) in pin1.iter().chain(&pin2).zip([
        window::NEW_PIN_1,
        window::NEW_PIN_1_AGAIN,
        window::NEW_PIN_2,
        window::NEW_PIN_2_AGAIN,
    ]) {
        container.append(&form_row(&text_label(text), entry));
    }
    let button = gtk4::Button::with_label(window::ACTIVATE_CARD);
    button.add_css_class("suggested-action");
    button.set_halign(gtk4::Align::End);
    container.append(&button);

    let entries: Vec<gtk4::PasswordEntry> = std::iter::once(code.clone())
        .chain(pin1.clone())
        .chain(pin2.clone())
        .collect();
    let target_serial: Rc<RefCell<Option<TokenSerial>>> = Rc::new(RefCell::new(None));
    let filled = {
        let entries = entries.clone();
        let controller = Arc::clone(controller);
        move || {
            let text: Vec<Zeroizing<String>> = entries
                .iter()
                .map(|e| Zeroizing::new(e.text().to_string()))
                .collect();
            activation_complete(
                &controller.state(),
                &text[0],
                [&text[1], &text[2]],
                [&text[3], &text[4]],
            )
        }
    };
    let filled = Rc::new(filled);
    for entry in &entries {
        let filled = Rc::clone(&filled);
        let button = button.clone();
        entry.connect_changed(move |_| button.set_sensitive(filled()));
    }
    button.set_sensitive(false);
    let controller = Arc::clone(controller);
    let submit_entries = entries.clone();
    let submit_serial = Rc::clone(&target_serial);
    button.connect_clicked(move |_| {
        if controller.state().busy {
            return;
        }
        let text: Vec<Zeroizing<String>> = submit_entries
            .iter()
            .map(|e| Zeroizing::new(e.text().to_string()))
            .collect();
        for entry in &submit_entries {
            entry.set_text("");
        }
        if !activation_complete(
            &controller.state(),
            &text[0],
            [&text[1], &text[2]],
            [&text[3], &text[4]],
        ) {
            return;
        }
        if let (Some(activation_code), Some(new_pin1), Some(new_pin2)) = (
            to_pin_bytes(&text[0]),
            to_pin_bytes(&text[1]),
            to_pin_bytes(&text[3]),
        ) {
            controller.handle_intent(UserIntent::ActivateCard {
                activation_code,
                new_pin1,
                new_pin2,
                expected_serial: submit_serial.borrow().clone(),
            });
        }
    });
    ActivationWidgets {
        container,
        heading,
        code,
        entries,
        limits,
        card_key: RefCell::new(None),
        target_serial,
    }
}

/// Build the standalone `PIN Codes` peer window.
///
/// Deliberately omits `transient_for` so window managers place it beside the
/// main window rather than centering it on top and locking its z-order above
/// the main window (matching macOS `PinCodesWindow`).
fn build_pin_codes() -> PinCodesWidgets {
    let window = gtk4::Window::builder()
        .title(window::PIN_CODES)
        .default_width(WINDOW_WIDTH)
        .build();
    let root = column();
    root.set_margin_top(PADDING);
    root.set_margin_start(PADDING);
    root.set_margin_end(PADDING);
    root.set_margin_bottom(SPACING);

    let recovery = [text_label(""), text_label("")];
    for label in &recovery {
        label.set_visible(false);
        root.append(label);
    }

    let tasks = gtk4::Box::builder()
        .orientation(gtk4::Orientation::Horizontal)
        .halign(gtk4::Align::Center)
        .build();
    tasks.add_css_class("linked");
    let mut task_buttons: Vec<(PinTask, gtk4::ToggleButton)> = Vec::new();
    for task in PinTask::ALL {
        let button = gtk4::ToggleButton::with_label(task.name());
        if let Some((_, first)) = task_buttons.first() {
            button.set_group(Some(first));
        }
        tasks.append(&button);
        task_buttons.push((task, button));
    }
    if let Some((_, first)) = task_buttons.first() {
        first.set_active(true);
    }
    root.append(&tasks);

    let form = column();
    let fields = PinTask::ChangePin1.fields();
    let field_labels = fields.map(text_label);
    let limits = [PinBytes::MAX_LENGTH; 3].map(digit_limit);
    let mut limit_of = limits.iter();
    let entries = fields.map(|label| {
        let limit = limit_of.next().map_or_else(|| digit_limit(0), Rc::clone);
        pin_field(label, &limit)
    });
    for (label, entry) in field_labels.iter().zip(&entries) {
        form.append(&form_row(label, entry));
    }
    let action = gtk4::Button::with_label(PinTask::ChangePin1.action());
    action.add_css_class("suggested-action");
    action.set_halign(gtk4::Align::End);
    action.set_sensitive(false);
    form.append(&action);
    root.append(&form);

    let error = text_label("");
    error.add_css_class("error");
    error.set_visible(false);
    root.append(&error);

    let attempts = gtk4::Box::builder()
        .orientation(gtk4::Orientation::Horizontal)
        .spacing(SPACING)
        .build();
    let attempts_label = gtk4::Label::new(Some(window::ATTEMPTS_LEFT));
    attempts_label.add_css_class("dim-label");
    attempts.append(&attempts_label);
    let attempts_entries = gtk4::Box::builder()
        .orientation(gtk4::Orientation::Horizontal)
        .spacing(SPACING)
        .build();
    attempts.append(&attempts_entries);
    attempts.set_visible(false);
    root.append(&attempts);

    window.set_child(Some(&root));
    PinCodesWidgets {
        window,
        recovery,
        tasks,
        task_buttons,
        form,
        field_labels,
        entries,
        action,
        attempts,
        attempts_entries,
        error,
        task: Cell::new(PinTask::ChangePin1),
        limits,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_typed_code_keeps_its_code_characters() {
        assert_eq!(pairing_code("7KX4M9"), "7KX4M9");
        assert_eq!(pairing_code("7kx4m9"), "7KX4M9");
        assert_eq!(pairing_code("7-K-X-4-M-9"), "7KX4M9");
        assert_eq!(pairing_code("7KX4M9ZZZZ"), "7KX4M9");
        assert_eq!(pairing_code("!@#$%^&* "), "");
        assert_eq!(access_number("12a34b567"), "123456");
    }

    /// The window in process, where a display is available: the states
    /// the controller reports lay out as the Mac app's window.
    #[test]
    fn the_window_lays_out_each_state() {
        if gtk4::init().is_err() {
            return;
        }
        let controller = RefineIdController::new(|_| {});
        let ui = Ui::build(&controller);

        let mut state = UiState::default();
        ui.apply(&state);
        assert_eq!(ui.identity.label(), window::CONNECT_READER);
        assert!(!ui.documents.get_visible());
        assert!(!ui.pin2_notice.get_visible());
        assert!(!ui.prompt.get_visible());
        assert!(ui.remote_switch.get_visible());
        assert!(!ui.remote_switch.is_active());

        state.remote_use = true;
        ui.apply(&state);
        assert!(ui.prompt.get_visible());
        assert!(ui.remote_switch.is_active());

        state.pdf_documents = vec![PathBuf::from("/documents/report.pdf")];
        ui.apply(&state);
        assert!(ui.documents.get_visible());
        assert!(ui.format_row.get_visible());
        assert!(ui.action_bar.get_visible());
        assert!(!ui.prompt.get_visible());
        assert!(!ui.sign.is_sensitive());

        state
            .pdf_documents
            .push(PathBuf::from("/documents/notes.txt"));
        ui.apply(&state);
        assert!(!ui.format_row.get_visible());

        state.selected_card_is_local = true;
        state.pin2_requires_change_before_signing = true;
        state.pdf_documents.clear();
        ui.apply(&state);
        assert!(ui.pin2_notice.get_visible());
        assert!(!ui.documents.get_visible());

        state.can_request = Some(CanRequest::Needed);
        ui.apply(&state);
        assert!(ui.can.get_visible());
        assert!(!ui.documents.get_visible());
        assert!(!ui.status_row.get_visible());

        ui.pairing_boxes.entry.set_text("7kx4");
        assert_eq!(ui.pairing_boxes.labels[1].label(), "K");

        let weak = Rc::downgrade(&ui);
        drop(ui);
        assert!(
            weak.upgrade().is_none(),
            "widget callbacks must hold Weak<Ui> with no strong reference cycle"
        );
    }
}
