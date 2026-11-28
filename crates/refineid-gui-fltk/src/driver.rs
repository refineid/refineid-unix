// Copyright 2026 Petri Koistinen
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! FLTK presentation driver for RefineID: styled closely after the macOS
//! single-window layout (`doc/gui-architecture.md`).
//!
//! From the top: a rounded bordered status/identity box with a matching
//! rounded PIN Codes button box (or Remote Access switch when no local card
//! is present) 4 px to its right; below it either the boxed orange
//! EstEID 2025 initial-PIN-2 notice or the rounded document drop/pile box,
//! optional `PDF`/`ASiC-E` format toggle when all queued files are PDFs,
//! and centered `Sign…` action button opening a modal PIN 2 prompt for
//! local cards.

use std::cell::{Cell, RefCell};
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;

use fltk::app::{self, Receiver, Scheme};
use fltk::button::{Button, RadioButton, ToggleButton};
use fltk::dialog::{FileDialogType, NativeFileChooser};
use fltk::draw;
use fltk::enums::{Align, CallbackTrigger, Color, Event, Font, FrameType, Key};
use fltk::frame::Frame;
use fltk::group::{Flex, Group, Pack, PackType, Scroll, ScrollType};
use fltk::input::{Input, SecretInput};
use fltk::prelude::*;
use fltk::window::Window;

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

/// The window's width and height, in pixels (`560` matching macOS).
const WINDOW_WIDTH: i32 = 560;
const WINDOW_HEIGHT: i32 = 480;
/// Outer margin (`formInset = 20`) and section gap (`readySpacing = 10`).
const MARGIN: i32 = 20;
const GAP: i32 = 10;
/// Gap between the status/identity box and the PIN Codes / remote box.
const IDENTITY_KEY_GAP: i32 = 4;
/// The width of the content between the margins.
const CONTENT_WIDTH: i32 = WINDOW_WIDTH - 2 * MARGIN;
/// Height of the top status row and PIN Codes button box (`45` on macOS).
const STATUS_ROW_HEIGHT: i32 = 45;
/// Maximum expanded height of the top status row for multi-line outcomes/errors.
const STATUS_ROW_MAX_HEIGHT: i32 = 220;
/// Line height step when expanding the status box for multi-line messages.
const STATUS_LINE_HEIGHT: i32 = 20;
/// Approximate character capacity per wrapped line in the status box with `OK`.
const STATUS_LINE_CHARS: usize = 52;
/// Width of the PIN Codes / remote button box beside the status box.
const TOOL_BOX_WIDTH: i32 = 48;
/// Width of the `OK` acknowledgement button inside the status box.
const OK_BUTTON_WIDTH: i32 = 56;
/// Vertical margin inside the status box so the `OK` button stays centered.
const STATUS_BOX_PAD_V: i32 = 8;
/// Horizontal padding inside rounded panels.
const PANEL_PAD: i32 = 10;
/// Compact inset inside panels and pile rows.
const INSET: i32 = 8;
/// Vertical gap inside the empty drop invitation.
const INVITATION_TOP: i32 = 22;
/// Small spacing between stacked labels/buttons.
const TIGHT_GAP: i32 = 4;
/// Vertical offset for pile footer links.
const PILE_FOOTER_GAP: i32 = 6;
/// Width of each pile footer link button (`Add…` / `Clear`).
const PILE_LINK_WIDTH: i32 = 76;
/// Horizontal inset from right edge for `Add…` and `Clear` buttons.
const PILE_ADD_OFFSET: i32 = 170;
const PILE_CLEAR_OFFSET: i32 = 86;
/// Scrollbar inset inside the pile scroll area.
const PILE_SCROLL_INSET: i32 = 36;
/// Width of each format radio toggle (`PDF` / `ASiC-E`).
const FORMAT_BUTTON_WIDTH: i32 = 84;
/// Width of modal PIN 2 prompt action buttons (`Cancel` / `Sign`).
const PROMPT_BUTTON_WIDTH: i32 = 96;
/// Extra vertical spacing above modal PIN 2 prompt buttons.
const PROMPT_BUTTON_GAP: i32 = 16;
/// Divisor for halving dimensions when centering widgets.
const HALF: i32 = 2;
/// Font size for the status/identity line.
const STATUS_FONT_SIZE: i32 = 14;
/// Horizontal padding on both sides of a panel (`2 * PANEL_PAD`).
const PANEL_PAD_BOTH: i32 = PANEL_PAD * HALF;
/// Background RGB channels for FLTK's global theme.
const BG_R: u8 = 245;
const BG_G: u8 = 246;
const BG_B: u8 = 248;
/// Foreground RGB channels for FLTK's global theme.
const FG_R: u8 = 33;
const FG_G: u8 = 37;
const FG_B: u8 = 41;
/// Stroke width for toolbar button vector icons.
const ICON_STROKE: i32 = 2;
/// Key glyph bounding box dimensions inside the PIN Codes button.
const KEYS_ICON_W: i32 = 28;
const KEYS_ICON_H: i32 = 24;
/// Phone glyph dimensions inside the Remote Access toggle.
const PHONE_W: i32 = 12;
const PHONE_H: i32 = 20;
const PHONE_HALF_W: i32 = PHONE_W / HALF;
const PHONE_HALF_H: i32 = PHONE_H / HALF;
const PHONE_BAR_START: i32 = 4;
const PHONE_BAR_END: i32 = 8;
const PHONE_BAR_Y: i32 = 16;
const PHONE_SLASH_X: i32 = 12;
const PHONE_SLASH_Y: i32 = 10;
/// Key ring radius and shaft offsets for the dual-key PIN Codes icon.
const KEY_OFFSETS: &[(i32, i32)] = &[(2, 3), (10, 10)];
const KEY_RING_OFFSET: i32 = 4;
const KEY_RING_RADIUS: f64 = 4.0;
const KEY_SHAFT_START: i32 = 8;
const KEY_SHAFT_END: i32 = 16;
const KEY_TOOTH_X: i32 = 14;
const KEY_TOOTH_END: i32 = 7;
/// The height of one line of text, of a field and of a button.
const LINE: i32 = 26;
const FIELD: i32 = 30;
/// The width of a form row's name.
const LABEL_WIDTH: i32 = 170;
/// The width of the field beside it.
const FIELD_WIDTH: i32 = CONTENT_WIDTH - LABEL_WIDTH - GAP;
/// The width of a button.
const BUTTON_WIDTH: i32 = 120;
/// The drop area's height while empty, and the pile's height.
const DROP_HEIGHT: i32 = 96;
const PILE_HEIGHT: i32 = 132;
/// The height of one row of the pile.
const PILE_ROW: i32 = 26;
/// Width and height of the modal PIN 2 prompt window.
const PIN_PROMPT_WIDTH: i32 = 340;
const PIN_PROMPT_HEIGHT: i32 = 156;
/// The side of one code box, the gap between boxes and between clusters.
const CODE_BOX_SIZE: i32 = 36;
const CODE_BOX_SPACING: i32 = 6;
const CODE_GROUP_GAP: i32 = 14;
/// Colours matching macOS light palette.
const PRIMARY_TEXT: Color = Color::from_rgb(33, 37, 41);
const SECONDARY: Color = Color::from_rgb(108, 117, 125);
const ERROR: Color = Color::from_rgb(200, 30, 30);
const WARNING: Color = Color::from_rgb(224, 123, 0);
const ACCENT: Color = Color::from_rgb(0, 122, 255);
const BOX_BORDER: Color = Color::from_rgb(190, 190, 190);
const BACKGROUND: Color = Color::from_rgb(245, 246, 248);
const PANEL_BG: Color = Color::from_rgb(252, 252, 253);
/// Corner radius of rounded panels (`10` on macOS).
const CORNER_RADIUS: i32 = 10;
/// The keys that would move a code input's cursor off the end.
const CURSOR_KEYS: [Key; 8] = [
    Key::Left,
    Key::Right,
    Key::Up,
    Key::Down,
    Key::Home,
    Key::End,
    Key::PageUp,
    Key::PageDown,
];
/// How a dropped file is named on the clipboard: a `file:` URI.
const FILE_URI_PREFIX: &str = "file://";
/// The radix of a percent-encoded byte.
const HEX_RADIX: u32 = 16;
/// The FLTK symbol drawn beside a counter below the retry floor.
const BELOW_FLOOR_SYMBOL: &str = "@circle";

fn to_pin_bytes(s: &str) -> Option<PinBytes> {
    PinBytes::new(s.as_bytes().to_vec()).ok()
}

fn set_active<W: WidgetExt>(w: &mut W, active: bool) {
    if active {
        w.activate();
    } else {
        w.deactivate();
    }
}

fn set_shown<W: WidgetExt>(w: &mut W, shown: bool) {
    if shown {
        w.show();
    } else {
        w.hide();
    }
}

/// Keeps the code characters of `typed`, up to the pairing code's length.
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

/// The files a drop names: one `file:` URI or path per line.
fn dropped_paths(text: &str) -> Vec<PathBuf> {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(|line| {
            line.strip_prefix(FILE_URI_PREFIX)
                .map_or_else(|| line.to_owned(), percent_decoded)
        })
        .map(PathBuf::from)
        .collect()
}

/// `text` with each `%XX` replaced by the byte it encodes.
fn percent_decoded(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while let Some(&byte) = bytes.get(index) {
        let encoded = (byte == b'%')
            .then(|| bytes.get(index + 1..index + 3))
            .flatten()
            .and_then(|pair| std::str::from_utf8(pair).ok())
            .and_then(|pair| u8::from_str_radix(pair, HEX_RADIX).ok());
        if let Some(decoded) = encoded {
            out.push(decoded);
            index += 3;
        } else {
            out.push(byte);
            index += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Draws a rounded bordered panel background matching macOS `panelOutline`.
fn draw_rounded_panel(x: i32, y: i32, w: i32, h: i32, border: Color, thick: bool) {
    draw::set_draw_color(PANEL_BG);
    draw::draw_rounded_rectf(x, y, w, h, CORNER_RADIUS);
    draw::set_draw_color(border);
    draw::set_line_style(draw::LineStyle::Solid, if thick { ICON_STROKE } else { 1 });
    draw::draw_rounded_rect(x, y, w, h, CORNER_RADIUS);
    draw::set_line_style(draw::LineStyle::Solid, 0);
}

/// A text line aligned to the left of its section.
fn line_frame(x: i32, y: i32, w: i32, h: i32, text: &str) -> Frame {
    let mut frame = Frame::new(x, y, w, h, None);
    frame.set_label(text);
    frame.set_align(Align::Left | Align::Inside | Align::Wrap);
    frame
}

/// A section of the column, `height` tall, its children placed from its
/// top left.
fn section(height: i32) -> Group {
    let mut group = Group::new(0, 0, CONTENT_WIDTH, height, None);
    group.set_frame(FrameType::NoBox);
    group
}

/// Lets `input` hold at most `limit` digits, truncating any overlong value
/// already in the field when the card's limit shrinks.
fn limit_digits(input: &mut SecretInput, limit: usize) {
    input.set_maximum_size(i32::try_from(limit).unwrap_or(i32::MAX));
    let current = Zeroizing::new(input.value());
    if current.len() > limit {
        keep_pin_digits(input);
    }
}

/// Computes the height of the top status row so single-line identity status
/// stays at `STATUS_ROW_HEIGHT` while wrapped identity lines, batch outcomes,
/// or errors grow up to `STATUS_ROW_MAX_HEIGHT` without clipping.
fn status_row_height_for(message: &str) -> i32 {
    if message.is_empty() {
        return STATUS_ROW_HEIGHT;
    }
    let wrapped_lines: usize = message
        .lines()
        .map(|line| line.chars().count().div_ceil(STATUS_LINE_CHARS).max(1))
        .sum();
    let lines = i32::try_from(wrapped_lines.max(1)).unwrap_or(1);
    let needed = STATUS_BOX_PAD_V * HALF + lines.saturating_mul(STATUS_LINE_HEIGHT);
    needed.clamp(STATUS_ROW_HEIGHT, STATUS_ROW_MAX_HEIGHT)
}

/// A form row: the name, then a masked PIN entry that keeps digits only.
fn pin_row(y: i32, label: &str) -> (Frame, SecretInput) {
    let frame = line_frame(0, y, LABEL_WIDTH, FIELD, label);
    let mut input = SecretInput::new(LABEL_WIDTH + GAP, y, FIELD_WIDTH, FIELD, None);
    input.set_maximum_size(i32::try_from(PinBytes::MAX_LENGTH).unwrap_or(i32::MAX));
    input.set_trigger(CallbackTrigger::Changed);
    (frame, input)
}

/// Keeps the digits a PIN input was given, as many as it holds.
///
/// Rust-side scratch strings are zeroized on drop; FLTK's own C++ widget
/// buffer is cleared via `set_value("")` on submit or dismissal.
fn keep_pin_digits(input: &mut SecretInput) {
    let current = Zeroizing::new(input.value());
    let kept = Zeroizing::new(digits_only(
        &current,
        usize::try_from(input.maximum_size()).unwrap_or(0),
    ));
    if kept.as_str() != current.as_str() {
        input.set_value(&kept);
    }
}

/// A primary button.
fn primary_button(x: i32, y: i32, label: &str) -> Button {
    let mut button = Button::new(x, y, BUTTON_WIDTH, FIELD, None);
    button.set_label(label);
    button.set_color(ACCENT);
    button.set_label_color(Color::White);
    button.set_label_font(Font::HelveticaBold);
    button
}

/// The width of a row of `length` boxes in clusters of `group`.
fn code_boxes_width(length: usize, group: usize) -> i32 {
    code_box_offset(length - 1, group) + CODE_BOX_SIZE
}

/// The left edge of box `index` relative to the row.
fn code_box_offset(index: usize, group: usize) -> i32 {
    let position = i32::try_from(index).unwrap_or(i32::MAX);
    let cluster = i32::try_from(index / group).unwrap_or(i32::MAX);
    position * (CODE_BOX_SIZE + CODE_BOX_SPACING) + cluster * (CODE_GROUP_GAP - CODE_BOX_SPACING)
}

/// An input drawn as one box per character, its cursor kept at the end;
/// `refused` marks every box until the next character.
fn code_input(x: i32, y: i32, length: usize, group: usize, refused: &Rc<RefCell<bool>>) -> Input {
    let mut input = Input::new(x, y, code_boxes_width(length, group), CODE_BOX_SIZE, None);
    input.set_frame(FrameType::NoBox);
    input.set_trigger(CallbackTrigger::Changed);
    input.set_maximum_size(i32::try_from(length).unwrap_or(i32::MAX));
    let marked = Rc::clone(refused);
    input.draw(move |input| {
        let end = input.value().len().try_into().unwrap_or(i32::MAX);
        if input.position() != end {
            let _ = input.set_position(end);
        }
        draw_code_boxes(input, length, group, *marked.borrow());
    });
    input.handle(|input, event| match event {
        Event::Focus | Event::Unfocus => {
            input.redraw();
            false
        }
        Event::Push => {
            let _ = input.take_focus();
            true
        }
        Event::Drag | Event::Released => true,
        Event::KeyDown => CURSOR_KEYS.contains(&app::event_key()),
        _ => false,
    });
    input
}

/// Draws `input` as `length` boxes; the box the next character lands in
/// carries the accent while the input has focus.
fn draw_code_boxes(input: &Input, length: usize, group: usize, refused: bool) {
    let code: Vec<char> = input.value().chars().collect();
    let active = input.active();
    let focused = input.has_focus();
    draw::draw_rect_fill(input.x(), input.y(), input.w(), input.h(), BACKGROUND);
    draw::set_font(Font::CourierBold, 20);
    for index in 0..length {
        let x = input.x() + code_box_offset(index, group);
        let y = input.y();
        let next = focused && active && index == code.len();
        let border = if refused {
            ERROR
        } else if next {
            ACCENT
        } else {
            BOX_BORDER
        };
        draw::draw_rect_with_color(x, y, CODE_BOX_SIZE, CODE_BOX_SIZE, border);
        if next || refused {
            draw::draw_rect_with_color(x + 1, y + 1, CODE_BOX_SIZE - 2, CODE_BOX_SIZE - 2, border);
        }
        if let Some(character) = code.get(index) {
            draw::set_draw_color(if active { Color::Black } else { SECONDARY });
            draw::draw_text2(
                &character.to_string(),
                x,
                y,
                CODE_BOX_SIZE,
                CODE_BOX_SIZE,
                Align::Center,
            );
        }
    }
}

/// Draws the remote-use switch inside its matching rounded bordered box.
fn draw_phone(button: &mut ToggleButton) {
    let (x, y, w, h) = (button.x(), button.y(), button.w(), button.h());
    draw_rounded_panel(x, y, w, h, BOX_BORDER, false);
    let color = if button.value() {
        PRIMARY_TEXT
    } else {
        SECONDARY
    };
    draw::set_draw_color(color);
    draw::set_line_style(draw::LineStyle::Solid, ICON_STROKE);
    let (px, py) = (x + w / HALF - PHONE_HALF_W, y + h / HALF - PHONE_HALF_H);
    draw::draw_rect(px, py, PHONE_W, PHONE_H);
    draw::draw_line(
        px + PHONE_BAR_START,
        py + PHONE_BAR_Y,
        px + PHONE_BAR_END,
        py + PHONE_BAR_Y,
    );
    if !button.value() {
        draw::draw_line(
            x + PHONE_SLASH_X,
            y + h - PHONE_SLASH_Y,
            x + w - PHONE_SLASH_X,
            y + PHONE_SLASH_Y,
        );
    }
    draw::set_line_style(draw::LineStyle::Solid, 0);
}

/// Draws the PIN codes button inside its matching rounded bordered box:
/// two keys tinted red (critical), orange (initial PIN 2 warning), or primary.
fn draw_keys(button: &mut Button) {
    let (x, y, w, h) = (button.x(), button.y(), button.w(), button.h());
    draw_rounded_panel(x, y, w, h, BOX_BORDER, false);
    draw::set_draw_color(button.label_color());
    draw::set_line_style(draw::LineStyle::Solid, ICON_STROKE);
    let ox = x + (w - KEYS_ICON_W) / HALF;
    let oy = y + (h - KEYS_ICON_H) / HALF;
    for (dx, dy) in KEY_OFFSETS {
        draw::draw_circle(
            f64::from(ox + dx + KEY_RING_OFFSET),
            f64::from(oy + dy + KEY_RING_OFFSET),
            KEY_RING_RADIUS,
        );
        draw::draw_line(
            ox + dx + KEY_SHAFT_START,
            oy + dy + KEY_RING_OFFSET,
            ox + dx + KEY_SHAFT_END,
            oy + dy + KEY_RING_OFFSET,
        );
        draw::draw_line(
            ox + dx + KEY_TOOTH_X,
            oy + dy + KEY_RING_OFFSET,
            ox + dx + KEY_TOOTH_X,
            oy + dy + KEY_TOOTH_END,
        );
    }
    draw::set_line_style(draw::LineStyle::Solid, 0);
}

/// The activation form's fields.
#[derive(Clone)]
struct ActivationFields {
    section: Group,
    heading: Frame,
    inputs: [SecretInput; 5],
    button: Button,
}

/// Modal PIN 2 prompt shown when signing with a local card.
#[derive(Clone)]
struct Pin2Prompt {
    window: Window,
    input: SecretInput,
    sign_button: Button,
    target_key: Rc<RefCell<Option<String>>>,
    target_serial: Rc<RefCell<Option<TokenSerial>>>,
    target_batch_revision: Rc<Cell<Option<u64>>>,
}

/// The PIN codes window.
#[derive(Clone)]
struct PinCodes {
    window: Window,
    column: Flex,
    recovery: [Frame; 2],
    tasks: Group,
    task_buttons: Vec<(PinTask, RadioButton)>,
    form: Group,
    labels: [Frame; 3],
    inputs: [SecretInput; 3],
    action: Button,
    error: Frame,
    attempts: Group,
    attempts_text: Pack,
    task: Rc<RefCell<PinTask>>,
}

/// Every widget the driver updates.
#[derive(Clone)]
struct Widgets {
    window: Window,
    column: Flex,
    status_row: Flex,
    status_box: Flex,
    status_box_drawn: Rc<Cell<bool>>,
    identity: Frame,
    status_ok: Button,
    remote_switch: ToggleButton,
    pin_codes_button: Button,
    pin2_notice: Group,
    prompt: Group,
    pairing_input: Input,
    pairing_refused: Rc<RefCell<bool>>,
    can: Group,
    can_input: Input,
    can_refused: Rc<RefCell<bool>>,
    activation: ActivationFields,
    drop_area: Group,
    drag_targeted: Rc<Cell<bool>>,
    invitation: Group,
    pile: Group,
    pile_rows: Pack,
    format_row: Group,
    format_pdf: RadioButton,
    format_asice: RadioButton,
    action: Group,
    sign: Button,
    pin2_prompt: Pin2Prompt,
    pin_codes: PinCodes,
}

/// What the driver remembers between snapshots.
#[derive(Default)]
struct Memory {
    last: UiState,
    shown_pile: Vec<PathBuf>,
    content: Option<WindowContent>,
    pairing_running: bool,
    activation_card_key: Option<String>,
    pin_codes_card_key: Option<String>,
    opened_for_card_key: Option<String>,
}

/// Presentation driver using the Fast Light Toolkit (FLTK).
pub struct FltkDriver {
    app: app::App,
    state_rx: Receiver<UiState>,
    widgets: Option<Widgets>,
    controller: Option<Arc<RefineIdController>>,
    memory: Rc<RefCell<Memory>>,
}

impl std::fmt::Debug for FltkDriver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FltkDriver")
            .field("has_widgets", &self.widgets.is_some())
            .finish_non_exhaustive()
    }
}

/// State change notification callback type.
pub type StateChangeCallback = Box<dyn Fn(&UiState) + Send + Sync + 'static>;

impl FltkDriver {
    /// Create a new FLTK driver and its state notification callback.
    pub fn create() -> (Self, StateChangeCallback) {
        let app = app::App::default().with_scheme(Scheme::Gtk);
        app::set_background_color(BG_R, BG_G, BG_B);
        app::set_foreground_color(FG_R, FG_G, FG_B);
        let (state_tx, state_rx) = app::channel::<UiState>();
        let on_state_change = Box::new(move |state: &UiState| {
            state_tx.send(state.clone());
        });
        let driver = Self {
            app,
            state_rx,
            widgets: None,
            controller: None,
            memory: Rc::new(RefCell::new(Memory::default())),
        };
        (driver, on_state_change)
    }

    /// Builds the window and attaches callbacks dispatching to `controller`.
    fn init_ui(&mut self, controller: &Arc<RefineIdController>) {
        let mut window = Window::default()
            .with_size(WINDOW_WIDTH, WINDOW_HEIGHT)
            .with_label("RefineID");
        let mut column = Flex::default_fill().column();
        column.set_margin(MARGIN);
        column.set_pad(GAP);

        // Top status row matching macOS `StatusView+Identity.swift`:
        // rounded bordered status/identity box on the left, 4 px gap,
        // matching rounded PIN Codes or Remote Access box on the right.
        let mut status_row = Flex::default().row();
        status_row.set_pad(IDENTITY_KEY_GAP);
        let status_box_drawn = Rc::new(Cell::new(true));
        let mut status_box = Flex::default().row();
        status_box.set_frame(FrameType::NoBox);
        status_box.set_margins(PANEL_PAD, STATUS_BOX_PAD_V, PANEL_PAD, STATUS_BOX_PAD_V);
        status_box.set_pad(INSET);
        let box_drawn = Rc::clone(&status_box_drawn);
        status_box.draw(move |group| {
            if box_drawn.get() {
                draw_rounded_panel(
                    group.x(),
                    group.y(),
                    group.w(),
                    group.h(),
                    BOX_BORDER,
                    false,
                );
            }
            group.draw_children();
        });
        let mut identity = Frame::default();
        identity.set_align(Align::Left | Align::Inside | Align::Wrap);
        identity.set_label_size(STATUS_FONT_SIZE);
        let mut status_ok = Button::default();
        status_ok.set_label(window::OK);
        status_ok.hide();
        status_box.fixed(&status_ok, OK_BUTTON_WIDTH);
        status_box.end();

        let mut remote_switch = ToggleButton::default();
        remote_switch.set_frame(FrameType::NoBox);
        remote_switch.set_tooltip(window::REMOTE_ACCESS);
        remote_switch.clear_visible_focus();
        remote_switch.draw(draw_phone);
        status_row.fixed(&remote_switch, TOOL_BOX_WIDTH);

        let mut pin_codes_button = Button::default();
        pin_codes_button.set_frame(FrameType::NoBox);
        pin_codes_button.set_tooltip(window::PIN_CODES);
        pin_codes_button.clear_visible_focus();
        pin_codes_button.draw(draw_keys);
        pin_codes_button.hide();
        status_row.fixed(&pin_codes_button, TOOL_BOX_WIDTH);
        status_row.end();
        column.fixed(&status_row, STATUS_ROW_HEIGHT);

        // EstEID 2025 unchanged initial PIN 2 notice box (`pin2ChangeNotice` on macOS).
        let mut pin2_notice = section(DROP_HEIGHT);
        pin2_notice.draw(|group| {
            draw_rounded_panel(
                group.x(),
                group.y(),
                group.w(),
                group.h(),
                BOX_BORDER,
                false,
            );
            group.draw_children();
        });
        let mut pin2_notice_text = Frame::new(
            PANEL_PAD,
            PANEL_PAD,
            CONTENT_WIDTH - PANEL_PAD_BOTH,
            DROP_HEIGHT - PANEL_PAD_BOTH,
            None,
        );
        pin2_notice_text.set_label(window::CHANGE_PIN2_BEFORE_SIGNING);
        pin2_notice_text.set_label_color(WARNING);
        pin2_notice_text.set_align(Align::Center | Align::Inside | Align::Wrap);
        pin2_notice.end();
        pin2_notice.hide();
        column.fixed(&pin2_notice, DROP_HEIGHT);

        // The pairing prompt.
        let prompt = section(LINE * 2 + GAP + CODE_BOX_SIZE);
        line_frame(0, 0, CONTENT_WIDTH, LINE * 2, window::PAIRING_PROMPT);
        let pairing_refused = Rc::new(RefCell::new(false));
        let pairing_input = code_input(
            0,
            LINE * 2 + GAP,
            PAIRING_CODE_LENGTH,
            PAIRING_CODE_GROUP_SIZE,
            &pairing_refused,
        );
        prompt.end();
        column.fixed(&prompt, prompt.h());

        // The card access number.
        let can = section(CODE_BOX_SIZE);
        let mut caption = line_frame(0, 0, 40, CODE_BOX_SIZE, window::CAN_CAPTION);
        caption.set_label_color(SECONDARY);
        let can_refused = Rc::new(RefCell::new(false));
        let can_input = code_input(50, 0, CAN_DIGITS, CAN_DIGITS, &can_refused);
        can.end();
        column.fixed(&can, can.h());

        // The activation form.
        let activation_height = LINE + 5 * (FIELD + GAP) + FIELD;
        let activation_section = section(activation_height);
        let mut heading = line_frame(0, 0, CONTENT_WIDTH, LINE, window::IDENTITY_CARD_ACTIVATION);
        heading.set_label_font(Font::HelveticaBold);
        let names = [
            window::ACTIVATION_PIN,
            window::NEW_PIN_1,
            window::NEW_PIN_1_AGAIN,
            window::NEW_PIN_2,
            window::NEW_PIN_2_AGAIN,
        ];
        let rows = names.map(|name| name.to_owned());
        let mut y = LINE + GAP;
        let inputs = rows.map(|name| {
            let (_, input) = pin_row(y, &name);
            y += FIELD + GAP;
            input
        });
        let activate = primary_button(CONTENT_WIDTH - BUTTON_WIDTH, y, window::ACTIVATE_CARD);
        activation_section.end();
        column.fixed(&activation_section, activation_height);
        let activation = ActivationFields {
            section: activation_section,
            heading,
            inputs,
            button: activate,
        };

        // The drop area: rounded bordered panel matching macOS `StatusDocumentSection`.
        let drag_targeted = Rc::new(Cell::new(false));
        let mut drop_area = section(PILE_HEIGHT + FIELD + INSET);
        let targeted_draw = Rc::clone(&drag_targeted);
        drop_area.draw(move |group| {
            let targeted = targeted_draw.get();
            draw_rounded_panel(
                group.x(),
                group.y(),
                group.w(),
                group.h(),
                if targeted { ACCENT } else { BOX_BORDER },
                targeted,
            );
            group.draw_children();
        });
        let invitation = Group::new(0, 0, CONTENT_WIDTH, DROP_HEIGHT, None);
        let mut invitation_text = Frame::new(
            PANEL_PAD,
            INVITATION_TOP,
            CONTENT_WIDTH - PANEL_PAD_BOTH,
            LINE,
            None,
        );
        invitation_text.set_label(window::DROP_INVITATION);
        invitation_text.set_label_color(SECONDARY);
        let mut choose = Button::new(
            (CONTENT_WIDTH - BUTTON_WIDTH) / HALF,
            INVITATION_TOP + LINE + TIGHT_GAP,
            BUTTON_WIDTH,
            LINE,
            None,
        );
        choose.set_label(window::CHOOSE);
        choose.set_frame(FrameType::NoBox);
        choose.set_label_color(ACCENT);
        invitation.end();
        let pile = Group::new(0, 0, CONTENT_WIDTH, PILE_HEIGHT + FIELD + INSET, None);
        let mut scroll = Scroll::new(
            INSET,
            INSET,
            CONTENT_WIDTH - INSET * HALF,
            PILE_HEIGHT - INSET,
            None,
        );
        scroll.set_type(ScrollType::Vertical);
        let mut pile_rows = Pack::new(
            INSET,
            INSET,
            CONTENT_WIDTH - PILE_SCROLL_INSET,
            PILE_HEIGHT - INSET,
            None,
        );
        pile_rows.set_type(PackType::Vertical);
        pile_rows.end();
        scroll.end();
        let mut add = Button::new(
            CONTENT_WIDTH - PILE_ADD_OFFSET,
            PILE_HEIGHT + PILE_FOOTER_GAP,
            PILE_LINK_WIDTH,
            LINE,
            None,
        );
        add.set_label(window::ADD);
        add.set_frame(FrameType::NoBox);
        add.set_label_color(ACCENT);
        let mut clear = Button::new(
            CONTENT_WIDTH - PILE_CLEAR_OFFSET,
            PILE_HEIGHT + PILE_FOOTER_GAP,
            PILE_LINK_WIDTH,
            LINE,
            None,
        );
        clear.set_label(window::CLEAR);
        clear.set_frame(FrameType::NoBox);
        clear.set_label_color(ACCENT);
        pile.end();
        drop_area.end();
        column.fixed(&drop_area, DROP_HEIGHT);

        // Signature format row (`PDF` | `ASiC-E`), shown only when all queued files are PDFs.
        let format_row = section(FIELD);
        let mut format_pdf = RadioButton::new(0, 0, FORMAT_BUTTON_WIDTH, FIELD, None);
        format_pdf.set_label(window::FORMAT_PDF);
        let mut format_asice =
            RadioButton::new(FORMAT_BUTTON_WIDTH, 0, FORMAT_BUTTON_WIDTH, FIELD, None);
        format_asice.set_label(window::FORMAT_ASICE);
        format_row.end();
        column.fixed(&format_row, FIELD);

        // Centered action bar (`Sign…`, matching macOS `StatusActionBar`).
        let action = section(FIELD);
        let mut sign = primary_button((CONTENT_WIDTH - BUTTON_WIDTH) / HALF, 0, window::SIGN);
        action.end();
        column.fixed(&action, FIELD);

        // The rest of the window stays empty below the content.
        Frame::default();
        column.end();
        window.end();
        window.make_resizable(true);

        let pin2_prompt = build_pin2_prompt(controller, &self.memory);
        let pin_codes = build_pin_codes();

        // Callbacks.
        {
            let c = Arc::clone(controller);
            remote_switch.set_callback(move |switch| {
                c.handle_intent(UserIntent::SetRemoteUse(switch.value()));
            });
        }
        {
            let mut pin_window = pin_codes.window.clone();
            pin_codes_button.set_callback(move |_| pin_window.show());
        }
        {
            let c = Arc::clone(controller);
            status_ok.set_callback(move |_| c.handle_intent(UserIntent::AcknowledgeStatus));
        }
        {
            let c = Arc::clone(controller);
            let refused = Rc::clone(&pairing_refused);
            let mut input = pairing_input.clone();
            input.set_callback(move |input| {
                let kept = pairing_code(&input.value());
                if kept != input.value() {
                    input.set_value(&kept);
                }
                *refused.borrow_mut() = false;
                input.redraw();
                if kept.len() == PAIRING_CODE_LENGTH {
                    c.handle_intent(UserIntent::StartPairing { code: kept });
                }
            });
        }
        {
            let c = Arc::clone(controller);
            let refused = Rc::clone(&can_refused);
            let mut input = can_input.clone();
            input.set_callback(move |input| {
                let kept = access_number(&input.value());
                if kept != input.value() {
                    input.set_value(&kept);
                }
                *refused.borrow_mut() = false;
                input.redraw();
                if kept.len() == CAN_DIGITS
                    && let Ok(number) = Can::new(&kept)
                {
                    input.set_value("");
                    c.handle_intent(UserIntent::EnterCan(number));
                }
            });
        }
        {
            let fields = activation.inputs.clone();
            let mut button = activation.button.clone();
            set_active(&mut button, false);
            for mut input in activation.inputs.clone() {
                let fields = fields.clone();
                let mut button = button.clone();
                let memory = Rc::clone(&self.memory);
                input.set_callback(move |input| {
                    keep_pin_digits(input);
                    let text = fields.each_ref().map(|field| Zeroizing::new(field.value()));
                    set_active(
                        &mut button,
                        activation_complete(
                            &memory.borrow().last,
                            &text[0],
                            [&text[1], &text[2]],
                            [&text[3], &text[4]],
                        ),
                    );
                });
            }
            let c = Arc::clone(controller);
            let memory = Rc::clone(&self.memory);
            button.set_callback(move |_| {
                let state = memory.borrow().last.clone();
                if state.busy {
                    return;
                }
                let mut fields = fields.clone();
                let text = fields.each_ref().map(|field| Zeroizing::new(field.value()));
                for field in &mut fields {
                    field.set_value("");
                }
                if !activation_complete(
                    &state,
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
                    c.handle_intent(UserIntent::ActivateCard {
                        activation_code,
                        new_pin1,
                        new_pin2,
                        expected_serial: state.card_serial,
                    });
                }
            });
        }
        for button in [&mut choose, &mut add] {
            let c = Arc::clone(controller);
            button.set_callback(move |_| {
                let mut chooser = NativeFileChooser::new(FileDialogType::BrowseMultiFile);
                chooser.show();
                let paths = chooser.filenames();
                if !paths.is_empty() {
                    c.handle_intent(UserIntent::AddDocuments(paths));
                }
            });
        }
        {
            let c = Arc::clone(controller);
            clear.set_callback(move |_| c.handle_intent(UserIntent::ClearDocuments));
        }
        {
            let c = Arc::clone(controller);
            let targeted = Rc::clone(&drag_targeted);
            drop_area.handle(move |group, event| match event {
                Event::DndEnter | Event::DndDrag => {
                    targeted.set(true);
                    group.redraw();
                    true
                }
                Event::DndLeave => {
                    targeted.set(false);
                    group.redraw();
                    true
                }
                Event::DndRelease => {
                    targeted.set(false);
                    group.redraw();
                    true
                }
                Event::Paste => {
                    targeted.set(false);
                    group.redraw();
                    let paths = dropped_paths(&app::event_text());
                    if !paths.is_empty() {
                        c.handle_intent(UserIntent::AddDocuments(paths));
                    }
                    true
                }
                _ => false,
            });
        }
        for (button, format) in [
            (&mut format_pdf, SignFormat::Pades),
            (&mut format_asice, SignFormat::AsicE),
        ] {
            let c = Arc::clone(controller);
            button.set_callback(move |_| c.handle_intent(UserIntent::SetSignFormat(format)));
        }
        {
            let memory = Rc::clone(&self.memory);
            let mut prompt = pin2_prompt.clone();
            let main_window = window.clone();
            let c = Arc::clone(controller);
            sign.set_callback(move |_| {
                let state = memory.borrow().last.clone();
                if !window::can_sign(&state) {
                    return;
                }
                if state.phone_signs() {
                    c.handle_intent(UserIntent::SignDocuments {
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
                limit_digits(&mut prompt.input, window::signing_pin_max_length(&state));
                *prompt.target_key.borrow_mut() = Some(target_key);
                *prompt.target_serial.borrow_mut() = Some(target_serial);
                prompt.target_batch_revision.set(Some(state.batch_revision));
                prompt.input.set_value("");
                set_active(&mut prompt.sign_button, false);
                prompt.window.set_pos(
                    main_window.x() + (main_window.w() - PIN_PROMPT_WIDTH) / HALF,
                    main_window.y() + (main_window.h() - PIN_PROMPT_HEIGHT) / HALF,
                );
                prompt.window.show();
                let _ = prompt.input.take_focus();
            });
        }
        wire_pin_codes(&pin_codes, controller, &self.memory);

        self.widgets = Some(Widgets {
            window,
            column,
            status_row,
            status_box,
            status_box_drawn,
            identity,
            status_ok,
            remote_switch,
            pin_codes_button,
            pin2_notice,
            prompt,
            pairing_input,
            pairing_refused,
            can,
            can_input,
            can_refused,
            activation,
            drop_area,
            drag_targeted,
            invitation,
            pile,
            pile_rows,
            format_row,
            format_pdf,
            format_asice,
            action,
            sign,
            pin2_prompt,
            pin_codes,
        });
    }

    /// Lists the pile, each document with its removal.
    fn rebuild_pile(widgets: &mut Widgets, controller: &Arc<RefineIdController>, pile: &[PathBuf]) {
        widgets.pile_rows.clear();
        widgets.pile_rows.begin();
        for document in pile {
            let file_name = document.file_name().map_or_else(
                || document.display().to_string(),
                |name| name.to_string_lossy().into_owned(),
            );
            let row = Group::new(0, 0, CONTENT_WIDTH - PILE_SCROLL_INSET, PILE_ROW, None);
            let mut name = Frame::new(
                TIGHT_GAP,
                0,
                CONTENT_WIDTH - PILE_SCROLL_INSET - PILE_ROW - INSET,
                PILE_ROW,
                None,
            );
            name.set_label(&file_name);
            name.set_align(Align::Left | Align::Inside | Align::Clip);
            name.set_tooltip(&document.display().to_string());
            let mut remove = Button::new(
                CONTENT_WIDTH - PILE_SCROLL_INSET - PILE_ROW,
                0,
                PILE_ROW,
                PILE_ROW,
                None,
            );
            remove.set_label("@1+");
            remove.set_frame(FrameType::NoBox);
            remove.set_label_color(SECONDARY);
            remove.set_tooltip(&window::remove_document(&file_name));
            let c = Arc::clone(controller);
            let path = document.clone();
            remove.set_callback(move |_| c.handle_intent(UserIntent::RemoveDocument(path.clone())));
            row.end();
        }
        widgets.pile_rows.end();
        Group::set_current(None::<&Group>);
        widgets.pile_rows.redraw();
    }
}

fn close_pin2_prompt(prompt: &mut Pin2Prompt) {
    prompt.input.set_value("");
    *prompt.target_key.borrow_mut() = None;
    *prompt.target_serial.borrow_mut() = None;
    prompt.target_batch_revision.set(None);
    set_active(&mut prompt.sign_button, false);
    prompt.window.hide();
}

fn submit_pin2_prompt(
    prompt: &mut Pin2Prompt,
    memory: &Rc<RefCell<Memory>>,
    controller: &Arc<RefineIdController>,
) {
    let state = memory.borrow().last.clone();
    let current_key = window::local_card_identity_key(&state);
    let expected_serial = prompt.target_serial.borrow().clone();
    let expected_batch_revision = prompt.target_batch_revision.get();
    if current_key != *prompt.target_key.borrow() {
        close_pin2_prompt(prompt);
        if expected_serial.is_some() {
            controller.handle_intent(UserIntent::SignDocuments {
                pin2: None,
                expected_serial,
                expected_batch_revision: None,
            });
        }
        return;
    }
    if expected_batch_revision.is_some_and(|rev| rev != state.batch_revision) {
        close_pin2_prompt(prompt);
        controller.handle_intent(UserIntent::SignDocuments {
            pin2: None,
            expected_serial,
            expected_batch_revision,
        });
        return;
    }
    if !window::can_sign(&state) {
        close_pin2_prompt(prompt);
        return;
    }
    let typed = Zeroizing::new(prompt.input.value());
    if !window::pin2_entry_complete(&state, &typed) {
        return;
    }
    close_pin2_prompt(prompt);
    let Some(pin2) = to_pin_bytes(&typed) else {
        refineid_dev_errors::report!(Gui, "modal PIN 2 conversion failed", "invalid PIN bytes");
        return;
    };
    controller.handle_intent(UserIntent::SignDocuments {
        pin2: Some(pin2),
        expected_serial,
        expected_batch_revision,
    });
}

fn build_pin2_prompt(
    controller: &Arc<RefineIdController>,
    memory: &Rc<RefCell<Memory>>,
) -> Pin2Prompt {
    let mut window = Window::default()
        .with_size(PIN_PROMPT_WIDTH, PIN_PROMPT_HEIGHT)
        .with_label(window::ENTER_PIN2_PROMPT);
    window.make_modal(true);

    let mut heading = line_frame(
        MARGIN,
        MARGIN,
        PIN_PROMPT_WIDTH - HALF * MARGIN,
        LINE,
        window::ENTER_PIN2_PROMPT,
    );
    heading.set_label_font(Font::HelveticaBold);

    let mut input = SecretInput::new(
        MARGIN,
        MARGIN + LINE + GAP,
        PIN_PROMPT_WIDTH - HALF * MARGIN,
        FIELD,
        None,
    );
    input.set_tooltip(window::PIN_2);
    input.set_maximum_size(i32::try_from(PinBytes::MAX_LENGTH).unwrap_or(i32::MAX));
    input.set_trigger(CallbackTrigger::Changed);

    let button_y = MARGIN + LINE + GAP + FIELD + PROMPT_BUTTON_GAP;
    let mut cancel_button = Button::new(
        PIN_PROMPT_WIDTH - MARGIN - HALF * PROMPT_BUTTON_WIDTH - GAP,
        button_y,
        PROMPT_BUTTON_WIDTH,
        FIELD,
        None,
    );
    cancel_button.set_label(window::CANCEL);
    let mut sign_button = Button::new(
        PIN_PROMPT_WIDTH - MARGIN - PROMPT_BUTTON_WIDTH,
        button_y,
        PROMPT_BUTTON_WIDTH,
        FIELD,
        None,
    );
    sign_button.set_label(window::SIGN_CONFIRM);
    sign_button.set_color(ACCENT);
    sign_button.set_label_color(Color::White);
    sign_button.set_label_font(Font::HelveticaBold);
    set_active(&mut sign_button, false);
    window.end();

    let mut prompt = Pin2Prompt {
        window,
        input,
        sign_button,
        target_key: Rc::new(RefCell::new(None)),
        target_serial: Rc::new(RefCell::new(None)),
        target_batch_revision: Rc::new(Cell::new(None)),
    };

    {
        let mut btn = prompt.sign_button.clone();
        let memory = Rc::clone(memory);
        prompt.input.set_callback(move |field| {
            keep_pin_digits(field);
            let typed = Zeroizing::new(field.value());
            set_active(
                &mut btn,
                window::pin2_entry_complete(&memory.borrow().last, &typed),
            );
        });
    }
    {
        let mut submitted = prompt.clone();
        let memory = Rc::clone(memory);
        let c = Arc::clone(controller);
        prompt.input.handle(move |_field, event| {
            if event == Event::KeyDown && matches!(app::event_key(), Key::Enter | Key::KPEnter) {
                submit_pin2_prompt(&mut submitted, &memory, &c);
                return true;
            }
            false
        });
    }
    {
        let mut dismissed = prompt.clone();
        cancel_button.set_callback(move |_| close_pin2_prompt(&mut dismissed));
    }
    {
        let mut submitted = prompt.clone();
        let memory = Rc::clone(memory);
        let c = Arc::clone(controller);
        prompt
            .sign_button
            .set_callback(move |_| submit_pin2_prompt(&mut submitted, &memory, &c));
    }
    {
        let mut dismissed = prompt.clone();
        prompt
            .window
            .set_callback(move |_| close_pin2_prompt(&mut dismissed));
    }

    prompt
}

fn build_pin_codes() -> PinCodes {
    let window = Window::default()
        .with_size(WINDOW_WIDTH, 360)
        .with_label(window::PIN_CODES);
    let mut column = Flex::default_fill().column();
    column.set_margin(MARGIN);
    column.set_pad(GAP);
    let recovery = [0, 1].map(|_| {
        let frame = Frame::new(0, 0, CONTENT_WIDTH, LINE, None);
        column.fixed(&frame, LINE);
        frame
    });
    for mut frame in recovery.clone() {
        frame.set_align(Align::Left | Align::Inside | Align::Wrap);
    }
    let tasks = section(FIELD);
    let task_width = CONTENT_WIDTH / 4;
    let mut x = 0;
    let task_buttons: Vec<(PinTask, RadioButton)> = PinTask::ALL
        .iter()
        .map(|task| {
            let mut button = RadioButton::new(x, 0, task_width, FIELD, None);
            button.set_label(task.name());
            x += task_width;
            (*task, button)
        })
        .collect();
    tasks.end();
    column.fixed(&tasks, FIELD);
    let form_height = 3 * (FIELD + GAP) + FIELD;
    let form = section(form_height);
    let fields = PinTask::ChangePin1.fields();
    let mut y = 0;
    let rows = fields.map(|name| {
        let row = pin_row(y, name);
        y += FIELD + GAP;
        row
    });
    let labels = rows.clone().map(|(label, _)| label);
    let inputs = rows.map(|(_, input)| input);
    let action = primary_button(
        CONTENT_WIDTH - 2 * BUTTON_WIDTH,
        y,
        PinTask::ChangePin1.action(),
    );
    form.end();
    column.fixed(&form, form_height);
    let mut error = Frame::new(0, 0, CONTENT_WIDTH, LINE * 2, None);
    error.set_align(Align::Left | Align::Inside | Align::Wrap);
    error.set_label_color(ERROR);
    column.fixed(&error, LINE * 2);
    Frame::default();
    let attempts = section(LINE);
    let mut attempts_label = line_frame(0, 0, 110, LINE, window::ATTEMPTS_LEFT);
    attempts_label.set_label_color(SECONDARY);
    let mut attempts_text = Pack::new(120, 0, CONTENT_WIDTH - 120, LINE, None);
    attempts_text.set_type(PackType::Horizontal);
    attempts_text.set_spacing(GAP);
    attempts_text.end();
    attempts.end();
    column.fixed(&attempts, LINE);
    column.end();
    window.end();
    PinCodes {
        window,
        column,
        recovery,
        tasks,
        task_buttons,
        form,
        labels,
        inputs,
        action,
        error,
        attempts,
        attempts_text,
        task: Rc::new(RefCell::new(PinTask::ChangePin1)),
    }
}

/// Shows `task`'s fields and action in the PIN codes window.
fn show_pin_task(pin: &mut PinCodes, task: PinTask, state: &UiState) {
    *pin.task.borrow_mut() = task;
    for (button_task, button) in &mut pin.task_buttons {
        button.set_value(*button_task == task);
    }
    for (((label, input), name), limit) in pin
        .labels
        .iter_mut()
        .zip(&mut pin.inputs)
        .zip(task.fields())
        .zip(task.field_limits(state))
    {
        label.set_label(name);
        input.set_value("");
        limit_digits(input, limit);
    }
    pin.action.set_label(task.action());
    update_pin_action(pin, state);
}

/// Activates the PIN codes action while its entries are filled in and the
/// card lets it run.
fn update_pin_action(pin: &mut PinCodes, state: &UiState) {
    let task = *pin.task.borrow();
    let text = pin
        .inputs
        .each_ref()
        .map(|input| Zeroizing::new(input.value()));
    let ready =
        task.complete(state, text.each_ref().map(|entry| entry.as_str())) && task.available(state);
    set_active(&mut pin.action, ready);
}

fn wire_pin_codes(
    pin: &PinCodes,
    controller: &Arc<RefineIdController>,
    memory: &Rc<RefCell<Memory>>,
) {
    for (task, button) in &pin.task_buttons {
        let mut shown = pin.clone();
        let memory = Rc::clone(memory);
        let task = *task;
        let mut button = button.clone();
        button.set_callback(move |_| show_pin_task(&mut shown, task, &memory.borrow().last));
    }
    for input in &pin.inputs {
        let mut shown = pin.clone();
        let memory = Rc::clone(memory);
        let mut input = input.clone();
        input.set_callback(move |input| {
            keep_pin_digits(input);
            update_pin_action(&mut shown, &memory.borrow().last);
        });
    }
    let mut shown = pin.clone();
    let c = Arc::clone(controller);
    let memory = Rc::clone(memory);
    let mut action = pin.action.clone();
    action.set_callback(move |_| {
        let task = *shown.task.borrow();
        let text = shown
            .inputs
            .each_ref()
            .map(|input| Zeroizing::new(input.value()));
        for input in &mut shown.inputs {
            input.set_value("");
        }
        let state = memory.borrow().last.clone();
        if !task.complete(&state, text.each_ref().map(|entry| entry.as_str())) {
            return;
        }
        let (Some(presented), Some(new_pin)) = (to_pin_bytes(&text[0]), to_pin_bytes(&text[1]))
        else {
            return;
        };
        let slot = task.manage_slot();
        let expected_serial = state.card_serial;
        c.handle_intent(if task.uses_puk() {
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
    });
}

impl UiDriver for FltkDriver {
    fn init(&mut self) -> Result<(), GuiCoreError> {
        Ok(())
    }

    fn render(&mut self, state: &UiState) {
        let (Some(widgets), Some(controller)) = (self.widgets.as_mut(), self.controller.as_ref())
        else {
            return;
        };
        let mut memory = self.memory.borrow_mut();
        memory.last = state.clone();
        widgets.window.set_label(&state.window_title);

        let line = IdentityLine::derive(state);
        let content = WindowContent::derive(state);
        let entered = memory.content.replace(content) != Some(content);
        let pile = !state.pdf_documents.is_empty();
        let signing_in_flight = state.signing;

        limit_digits(
            &mut widgets.pin2_prompt.input,
            window::signing_pin_max_length(state),
        );
        let prompt_was_shown = widgets.pin2_prompt.window.shown();
        let prompt_target_changed = prompt_was_shown
            && (window::local_card_identity_key(state) != *widgets.pin2_prompt.target_key.borrow()
                || widgets
                    .pin2_prompt
                    .target_batch_revision
                    .get()
                    .is_some_and(|rev| rev != state.batch_revision));
        if prompt_target_changed {
            let expected_serial = widgets.pin2_prompt.target_serial.borrow().clone();
            let expected_batch_revision = widgets.pin2_prompt.target_batch_revision.get();
            close_pin2_prompt(&mut widgets.pin2_prompt);
            controller.handle_intent(UserIntent::SignDocuments {
                pin2: None,
                expected_serial,
                expected_batch_revision,
            });
        } else if !window::can_sign(state) {
            close_pin2_prompt(&mut widgets.pin2_prompt);
        } else if prompt_was_shown {
            let typed = Zeroizing::new(widgets.pin2_prompt.input.value());
            set_active(
                &mut widgets.pin2_prompt.sign_button,
                window::pin2_entry_complete(state, &typed),
            );
        }

        // Top status row: status box + right-side PIN Codes / remote box.
        // Note: `status_box` intentionally remains shown in the horizontal
        // `Flex` even when `!show_status_box` (only its border drawing is
        // suppressed via `status_box_drawn`) so it acts as a flexible spacer
        // keeping `remote_switch` right-aligned during `PairingPrompt`.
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
        let show_pin_codes = !replaced && opens_pin_codes && !show_status_message;
        let show_remote = !replaced && switches_remote && !show_status_message;
        let show_status_row = show_status_box || show_pin_codes || show_remote;
        set_shown(&mut widgets.status_row, show_status_row);
        widgets.status_box_drawn.set(show_status_box);
        set_shown(&mut widgets.pin_codes_button, show_pin_codes);
        set_shown(&mut widgets.remote_switch, show_remote);

        let displayed_status = if signing_in_flight {
            window::SIGNING_DOCUMENT
        } else if has_error {
            state.status_message.as_str()
        } else if has_result {
            sign_result.as_str()
        } else {
            identity_text.as_str()
        };
        widgets
            .column
            .fixed(&widgets.status_row, status_row_height_for(displayed_status));

        widgets.remote_switch.set_value(state.remote_use);
        widgets.remote_switch.set_tooltip(&format!(
            "{}: {}",
            window::REMOTE_ACCESS,
            if state.remote_use {
                window::REMOTE_ON
            } else {
                window::REMOTE_OFF
            }
        ));
        let recovery = Recovery::derive(state);
        widgets
            .pin_codes_button
            .set_label_color(match window::pin_codes_button_tone(state) {
                PinCodesButtonTone::Critical => ERROR,
                PinCodesButtonTone::Warning => WARNING,
                PinCodesButtonTone::Normal => PRIMARY_TEXT,
            });
        let desc = window::pin_codes_button_description(state);
        widgets.pin_codes_button.set_tooltip(if desc.is_empty() {
            window::PIN_CODES
        } else {
            desc
        });

        let show_ok = !signing_in_flight && (has_error || has_result);
        set_shown(&mut widgets.status_ok, show_ok);

        if signing_in_flight {
            widgets.identity.set_label(window::SIGNING_DOCUMENT);
            widgets.identity.set_label_color(PRIMARY_TEXT);
        } else if has_error {
            widgets.identity.set_label(&state.status_message);
            widgets.identity.set_label_color(ERROR);
        } else if has_result {
            widgets.identity.set_label(&sign_result);
            widgets.identity.set_label_color(PRIMARY_TEXT);
        } else {
            widgets.identity.set_label(&identity_text);
            widgets.identity.set_label_color(if line.is_warning() {
                WARNING
            } else if line.is_holder() {
                PRIMARY_TEXT
            } else {
                SECONDARY
            });
        }
        widgets.status_box.layout();
        widgets.status_row.layout();

        // EstEID 2025 unchanged initial PIN 2 notice box.
        set_shown(
            &mut widgets.pin2_notice,
            content == WindowContent::Pin2ChangeRequired && !show_status_message,
        );

        // The pairing prompt.
        set_shown(&mut widgets.prompt, content == WindowContent::PairingPrompt);
        let running = state.pairing.is_some();
        set_active(&mut widgets.pairing_input, !running);
        if memory.pairing_running && !running {
            widgets.pairing_input.set_value("");
            *widgets.pairing_refused.borrow_mut() = !state.status_message.is_empty();
        }
        memory.pairing_running = running;
        if entered && content == WindowContent::PairingPrompt {
            widgets.pairing_input.set_value("");
            let _ = widgets.pairing_input.take_focus();
        }

        // The card access number.
        let can_request = match content {
            WindowContent::CardAccessNumber(request) => Some(request),
            _ => None,
        };
        set_shown(&mut widgets.can, can_request.is_some());
        if entered && can_request.is_some() {
            widgets.can_input.set_value("");
            *widgets.can_refused.borrow_mut() = can_request == Some(CanRequest::Refused);
            let _ = widgets.can_input.take_focus();
        }

        // The activation form.
        set_shown(
            &mut widgets.activation.section,
            content == WindowContent::Activation,
        );
        if content == WindowContent::Activation {
            let current_key = window::local_card_identity_key(state);
            let activation_card_changed = memory.activation_card_key != current_key;
            if activation_card_changed {
                memory.activation_card_key = current_key;
                for input in &mut widgets.activation.inputs {
                    input.set_value("");
                }
            }
            widgets
                .activation
                .heading
                .set_label(window::activation_heading(state));
            for (input, limit) in widgets
                .activation
                .inputs
                .iter_mut()
                .zip(window::activation_field_limits(state))
            {
                limit_digits(input, limit);
            }
            if entered || activation_card_changed {
                let _ = widgets.activation.inputs[0].take_focus();
            }
        } else {
            memory.activation_card_key = None;
            for input in &mut widgets.activation.inputs {
                input.set_value("");
            }
        }

        // The documents.
        let documents = content == WindowContent::Documents;
        if !documents {
            widgets.drag_targeted.set(false);
        }
        set_shown(&mut widgets.drop_area, documents);
        set_shown(&mut widgets.invitation, !pile);
        set_shown(&mut widgets.pile, pile);
        widgets.column.fixed(
            &widgets.drop_area,
            if pile {
                PILE_HEIGHT + FIELD + INSET
            } else {
                DROP_HEIGHT
            },
        );
        if memory.shown_pile != state.pdf_documents {
            memory.shown_pile.clone_from(&state.pdf_documents);
            Self::rebuild_pile(widgets, controller, &state.pdf_documents);
        }
        let signing = documents && pile;
        let every_one_a_pdf =
            signing && SignFormat::shared(&state.pdf_documents) == SignFormat::Pades;
        set_shown(&mut widgets.format_row, every_one_a_pdf);
        widgets
            .format_pdf
            .set_value(state.sign_format == SignFormat::Pades);
        widgets
            .format_asice
            .set_value(state.sign_format == SignFormat::AsicE);
        set_shown(&mut widgets.action, signing);
        set_active(&mut widgets.sign, window::can_sign(state));

        // The PIN codes window.
        let pin = &mut widgets.pin_codes;
        if opens_pin_codes {
            let current_key = window::local_card_identity_key(state);
            let card_changed = memory.pin_codes_card_key != current_key;
            if card_changed {
                memory.pin_codes_card_key.clone_from(&current_key);
                if memory.opened_for_card_key != current_key {
                    memory.opened_for_card_key = None;
                }
                for input in &mut pin.inputs {
                    input.set_value("");
                }
            }
            let sentences = recovery.map(Recovery::sentences);
            for (index, frame) in pin.recovery.iter_mut().enumerate() {
                let text = sentences.map(|pair| pair[index]).unwrap_or_default();
                frame.set_label(text);
                frame.set_label_color(if recovery == Some(Recovery::UseOtherSoftware) {
                    ERROR
                } else {
                    PRIMARY_TEXT
                });
                set_shown(frame, !text.is_empty());
            }
            let tasks = Recovery::tasks_for(state);
            for (task, button) in &mut pin.task_buttons {
                set_shown(button, tasks.contains(task));
            }
            set_shown(&mut pin.tasks, !tasks.is_empty());
            set_shown(&mut pin.form, !tasks.is_empty());
            if tasks.is_empty() {
                for input in &mut pin.inputs {
                    input.set_value("");
                }
            }
            let preferred = Recovery::initial_task_for(state);
            let auto_opening = window::opens_pin_codes_automatically(state)
                && current_key.is_some()
                && memory.opened_for_card_key != current_key;
            if let Some(preferred) = preferred
                && (!tasks.contains(&pin.task.borrow()) || auto_opening || card_changed)
            {
                show_pin_task(pin, preferred, state);
            }
            let task = *pin.task.borrow();
            for (input, limit) in pin.inputs.iter_mut().zip(task.field_limits(state)) {
                limit_digits(input, limit);
            }
            update_pin_action(pin, state);
            let entries = window::attempts_below_full(state);
            pin.attempts_text.clear();
            pin.attempts_text.begin();
            for entry in &entries {
                if entry.below_floor {
                    let mut mark = Frame::new(0, 0, LINE / 2, LINE, None);
                    mark.set_label(BELOW_FLOOR_SYMBOL);
                    mark.set_label_color(ERROR);
                }
                let width = i32::try_from(entry.text.len()).unwrap_or(0) * 8;
                let mut text = Frame::new(0, 0, width, LINE, None);
                text.set_label(&entry.text);
                text.set_label_color(if entry.below_floor { ERROR } else { SECONDARY });
            }
            pin.attempts_text.end();
            Group::set_current(None::<&Group>);
            set_shown(&mut pin.attempts, !entries.is_empty());
            pin.error.set_label(&state.status_message);
            pin.column.layout();
            pin.window.redraw();
            if auto_opening {
                memory.opened_for_card_key = current_key;
                pin.window.show();
            }
        } else {
            memory.pin_codes_card_key = None;
            memory.opened_for_card_key = None;
            for input in &mut pin.inputs {
                input.set_value("");
            }
            pin.window.hide();
        }

        widgets.column.layout();
        widgets.window.redraw();
    }

    fn run(mut self, controller: Arc<RefineIdController>) -> Result<(), GuiCoreError> {
        self.init_ui(&controller);
        self.controller = Some(Arc::clone(&controller));
        self.render(&controller.state());

        if let Some(ref mut widgets) = self.widgets {
            widgets.window.show();
        }

        #[cfg(debug_assertions)]
        let follower = refineid_dev_errors::follow(app::awake);
        #[cfg(debug_assertions)]
        let mut errors = crate::errors::ErrorsWindow::default();

        while self.app.wait() {
            while let Some(state) = self.state_rx.recv() {
                self.render(&state);
            }
            #[cfg(debug_assertions)]
            while let Some(entry) = follower.next() {
                errors.add(entry);
            }
            // Neither the PIN codes window nor the Errors window keeps the
            // application open.
            if self
                .widgets
                .as_ref()
                .is_some_and(|widgets| !widgets.window.shown())
            {
                break;
            }
        }

        controller.stop();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_typed_code_keeps_its_code_characters_up_to_the_length() {
        assert_eq!(pairing_code("7k x4-m9"), "7KX4M9");
        assert_eq!(pairing_code("7K X4 M9 extra"), "7KX4M9");
        assert_eq!(pairing_code("7k"), "7K");
        assert_eq!(access_number("12a34b567"), "123456");
    }

    #[test]
    fn the_boxes_sit_in_clusters() {
        assert_eq!(code_box_offset(0, 2), 0);
        assert_eq!(code_box_offset(1, 2), CODE_BOX_SIZE + CODE_BOX_SPACING);
        assert_eq!(
            code_box_offset(2, 2),
            2 * CODE_BOX_SIZE + CODE_BOX_SPACING + CODE_GROUP_GAP
        );
        assert_eq!(
            code_boxes_width(PAIRING_CODE_LENGTH, PAIRING_CODE_GROUP_SIZE),
            code_box_offset(PAIRING_CODE_LENGTH - 1, PAIRING_CODE_GROUP_SIZE) + CODE_BOX_SIZE
        );
        assert_eq!(
            code_boxes_width(CAN_DIGITS, CAN_DIGITS),
            CAN_DIGITS as i32 * CODE_BOX_SIZE + (CAN_DIGITS as i32 - 1) * CODE_BOX_SPACING
        );
    }

    #[test]
    fn a_drop_names_its_files() {
        assert_eq!(
            dropped_paths("file:///documents/my%20report.pdf\r\n/documents/notes.txt\n"),
            vec![
                PathBuf::from("/documents/my report.pdf"),
                PathBuf::from("/documents/notes.txt")
            ]
        );
        assert_eq!(percent_decoded("100%"), "100%");
    }
}
