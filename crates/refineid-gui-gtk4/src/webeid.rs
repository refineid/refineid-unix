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
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
// implied. See the License for the specific language governing
// permissions and limitations under the License.

//! Native GTK 4 Web eID (`eu.webeid`) stdio host and modal PIN prompt.
//!
//! Writes the version handshake on stdout, reads one Web eID command from
//! stdin, opens a terse GTK 4 consent/PIN dialog when interaction is needed,
//! performs the smart-card operation on a worker thread, and writes the single
//! JSON reply to stdout. Nothing else ever writes to stdout.

use std::cell::{Cell, RefCell};
use std::io;
use std::rc::Rc;
use std::sync::mpsc;
use std::time::Duration;

use gtk4::gdk;
use gtk4::gio;
use gtk4::glib;
use gtk4::prelude::*;
use refineid_client::webeid::{
    WebEidCardPreview, WebEidCommand, WebEidError, WebEidExecutionOutcome, execute_authenticate,
    execute_sign, handshake_message, inspect_for_command, read_native_message,
    signing_certificate_response, write_native_message,
};
use refineid_lib_core::auth::PinSlot;
use refineid_lib_core::pin::PinBytes;
use refineid_lib_pcsc::PcscBackend;
use serde_json::{Value, json};
use zeroize::Zeroizing;

/// Width of the Web eID consent / PIN dialog window in logical pixels.
const DIALOG_WIDTH: i32 = 420;
/// Outer padding around the dialog contents.
const DIALOG_MARGIN: i32 = 20;
/// Vertical spacing between dialog sections.
const DIALOG_SPACING: i32 = 12;
/// Horizontal spacing between action buttons.
const BUTTON_SPACING: i32 = 8;
/// Minimum PIN digits accepted before enabling the primary action button.
const MIN_PIN_DIGITS: usize = 4;
/// Maximum PIN digits accepted in the masked entry field.
const MAX_PIN_DIGITS: usize = 12;
/// Worker-thread reply polling interval on the GTK main loop.
const WORKER_POLL: Duration = Duration::from_millis(30);

/// Run the native messaging host for one browser request over stdin/stdout.
pub fn run_web_eid() -> Result<(), Box<dyn std::error::Error>> {
    let mut stdout = io::stdout().lock();
    write_native_message(&mut stdout, &handshake_message())?;

    let mut stdin = io::stdin().lock();
    let command = match read_native_message(&mut stdin) {
        Ok(Some(cmd)) => cmd,
        Ok(None) => return Ok(()),
        Err(error) => {
            write_native_message(&mut stdout, &error.to_json_value())?;
            return Ok(());
        }
    };

    if matches!(command, WebEidCommand::Quit) {
        write_native_message(&mut stdout, &json!({}))?;
        return Ok(());
    }

    let response = match inspect_for_command(&PcscBackend, &command) {
        Ok(preview) => run_gtk_prompt(command, preview),
        Err(error) => error.to_json_value(),
    };

    write_native_message(&mut stdout, &response)?;
    Ok(())
}

fn run_gtk_prompt(command: WebEidCommand, preview: WebEidCardPreview) -> Value {
    let outcome: Rc<RefCell<Option<Value>>> = Rc::new(RefCell::new(None));
    let outcome_for_activate = Rc::clone(&outcome);
    let command_cell = RefCell::new(Some((command, preview)));

    let app = gtk4::Application::builder()
        .application_id("fi.refineid.webeid")
        .flags(gio::ApplicationFlags::NON_UNIQUE)
        .build();

    app.connect_activate(move |app| {
        let Some((cmd, prev)) = command_cell.borrow_mut().take() else {
            return;
        };
        build_prompt_window(app, cmd, prev, Rc::clone(&outcome_for_activate));
    });

    // Pass empty argv so GTK does not try to parse browser-supplied manifest arguments.
    let _exit = app.run_with_args::<&str>(&[]);

    outcome
        .borrow_mut()
        .take()
        .unwrap_or_else(|| WebEidError::user_cancelled().to_json_value())
}

fn build_prompt_window(
    app: &gtk4::Application,
    command: WebEidCommand,
    preview: WebEidCardPreview,
    outcome: Rc<RefCell<Option<Value>>>,
) {
    let (title, action_label, prompt_pin_label) = match &command {
        WebEidCommand::Authenticate { .. } => (
            "RefineID - Authenticate",
            "Authenticate",
            Some("Basic PIN 1"),
        ),
        WebEidCommand::GetSigningCertificate { .. } => {
            ("RefineID - Signing certificate", "Confirm", None)
        }
        WebEidCommand::Sign { .. } => ("RefineID - Sign", "Sign", Some("Signature PIN 2")),
        WebEidCommand::Quit => return,
    };

    let window = gtk4::ApplicationWindow::builder()
        .application(app)
        .title(title)
        .default_width(DIALOG_WIDTH)
        .resizable(false)
        .build();

    let root = gtk4::Box::new(gtk4::Orientation::Vertical, DIALOG_SPACING);
    root.set_margin_top(DIALOG_MARGIN);
    root.set_margin_bottom(DIALOG_MARGIN);
    root.set_margin_start(DIALOG_MARGIN);
    root.set_margin_end(DIALOG_MARGIN);

    let origin_text = command
        .origin()
        .map(|o| o.as_str().to_owned())
        .unwrap_or_default();
    let origin_label = gtk4::Label::new(Some(&origin_text));
    origin_label.set_halign(gtk4::Align::Start);
    origin_label.set_wrap(true);
    origin_label.add_css_class("heading");
    root.append(&origin_label);

    let holder_label = gtk4::Label::new(Some(&preview.holder_name));
    holder_label.set_halign(gtk4::Align::Start);
    holder_label.set_wrap(true);
    holder_label.add_css_class("dim-label");
    root.append(&holder_label);

    let pin_entry = prompt_pin_label.map(|label_text| {
        let pin_box = gtk4::Box::new(gtk4::Orientation::Vertical, BUTTON_SPACING);
        let field_label = gtk4::Label::new(Some(label_text));
        field_label.set_halign(gtk4::Align::Start);
        let entry = gtk4::PasswordEntry::new();
        entry.set_show_peek_icon(true);
        pin_box.append(&field_label);
        pin_box.append(&entry);
        root.append(&pin_box);
        entry
    });

    let status_label = gtk4::Label::new(None);
    status_label.set_halign(gtk4::Align::Start);
    status_label.set_wrap(true);
    status_label.add_css_class("error");
    if let Some(left) = preview.retries_left
        && left < preview.retry_limit
    {
        let pin_name = match preview.pin_slot {
            PinSlot::Pin1 => "PIN 1",
            PinSlot::Pin2 => "PIN 2",
        };
        status_label.set_text(&format!(
            "{pin_name}: {left}/{} attempts left",
            preview.retry_limit
        ));
        status_label.set_visible(true);
    } else {
        status_label.set_visible(false);
    }
    root.append(&status_label);

    let action_row = gtk4::Box::new(gtk4::Orientation::Horizontal, BUTTON_SPACING);
    action_row.set_halign(gtk4::Align::End);
    let spinner = gtk4::Spinner::new();
    spinner.set_visible(false);
    let cancel_btn = gtk4::Button::with_label("Cancel");
    let confirm_btn = gtk4::Button::with_label(action_label);
    confirm_btn.add_css_class("suggested-action");
    if pin_entry.is_some() {
        confirm_btn.set_sensitive(false);
    }
    action_row.append(&spinner);
    action_row.append(&cancel_btn);
    action_row.append(&confirm_btn);
    root.append(&action_row);

    window.set_child(Some(&root));

    let busy = Rc::new(Cell::new(false));

    if let Some(entry) = &pin_entry {
        let confirm_for_change = confirm_btn.clone();
        let busy_for_change = Rc::clone(&busy);
        entry.connect_changed(move |e| {
            let text = e.text();
            let valid = text.len() >= MIN_PIN_DIGITS
                && text.len() <= MAX_PIN_DIGITS
                && text.bytes().all(|b| b.is_ascii_digit());
            confirm_for_change.set_sensitive(!busy_for_change.get() && valid);
        });
    }

    let cancel_action = {
        let win = window.clone();
        let out = Rc::clone(&outcome);
        let pin_clear = pin_entry.clone();
        let busy_flag = Rc::clone(&busy);
        move || {
            if busy_flag.get() {
                return;
            }
            if let Some(e) = &pin_clear {
                e.set_text("");
            }
            let mut slot = out.borrow_mut();
            if slot.is_none() {
                *slot = Some(WebEidError::user_cancelled().to_json_value());
            }
            win.close();
        }
    };

    let cancel_for_btn = cancel_action.clone();
    cancel_btn.connect_clicked(move |_| cancel_for_btn());

    let key_ctrl = gtk4::EventControllerKey::new();
    let cancel_for_esc = cancel_action;
    key_ctrl.connect_key_pressed(move |_, key, _, _| {
        if key == gdk::Key::Escape {
            cancel_for_esc();
            glib::Propagation::Stop
        } else {
            glib::Propagation::Proceed
        }
    });
    window.add_controller(key_ctrl);

    let pin_clear_on_close = pin_entry.clone();
    window.connect_close_request(move |_| {
        if let Some(e) = &pin_clear_on_close {
            e.set_text("");
        }
        glib::Propagation::Proceed
    });

    let command_rc = Rc::new(command);
    let preview_rc = Rc::new(preview);

    let submit_action: Rc<dyn Fn()> = Rc::new({
        let win = window.clone();
        let out = Rc::clone(&outcome);
        let busy_flag = Rc::clone(&busy);
        let cmd = Rc::clone(&command_rc);
        let prev = Rc::clone(&preview_rc);
        let entry_opt = pin_entry.clone();
        let confirm = confirm_btn.clone();
        let cancel = cancel_btn.clone();
        let spin = spinner.clone();
        let status = status_label.clone();
        move || {
            if busy_flag.get() {
                return;
            }
            if matches!(cmd.as_ref(), WebEidCommand::GetSigningCertificate { .. }) {
                *out.borrow_mut() = Some(signing_certificate_response(prev.as_ref()));
                win.close();
                return;
            }
            let Some(entry) = &entry_opt else {
                return;
            };
            let raw = Zeroizing::new(entry.text().to_string());
            entry.set_text("");
            let Ok(pin) = PinBytes::new(raw.as_bytes().to_vec()) else {
                status.set_text("PIN length is invalid.");
                status.set_visible(true);
                return;
            };
            drop(raw);

            busy_flag.set(true);
            entry.set_sensitive(false);
            confirm.set_sensitive(false);
            cancel.set_sensitive(false);
            status.set_visible(false);
            spin.set_visible(true);
            spin.start();

            let (tx, rx) = mpsc::channel();
            let cmd_bg = (*cmd).clone();
            let prev_bg = (*prev).clone();
            std::thread::spawn(move || {
                let res = match cmd_bg {
                    WebEidCommand::Authenticate {
                        origin,
                        challenge_nonce,
                        ..
                    } => {
                        execute_authenticate(&PcscBackend, &prev_bg, &origin, &challenge_nonce, pin)
                    }
                    WebEidCommand::Sign {
                        hash,
                        hash_function,
                        ..
                    } => execute_sign(&PcscBackend, &prev_bg, &hash, hash_function, pin),
                    WebEidCommand::GetSigningCertificate { .. } | WebEidCommand::Quit => {
                        Err(WebEidError::fatal("Unexpected command"))
                    }
                };
                let _ = tx.send(res);
            });

            let win_poll = win.clone();
            let out_poll = Rc::clone(&out);
            let busy_poll = Rc::clone(&busy_flag);
            let entry_poll = entry.clone();
            let confirm_poll = confirm.clone();
            let cancel_poll = cancel.clone();
            let spin_poll = spin.clone();
            let status_poll = status.clone();
            glib::timeout_add_local(WORKER_POLL, move || match rx.try_recv() {
                Ok(result) => {
                    spin_poll.stop();
                    spin_poll.set_visible(false);
                    busy_poll.set(false);
                    match result {
                        Ok(WebEidExecutionOutcome::Succeeded(val)) => {
                            *out_poll.borrow_mut() = Some(val);
                            win_poll.close();
                        }
                        Ok(WebEidExecutionOutcome::WrongPin { retries_left }) => {
                            entry_poll.set_sensitive(true);
                            cancel_poll.set_sensitive(true);
                            confirm_poll.set_sensitive(false);
                            status_poll
                                .set_text(&format!("Wrong PIN ({retries_left} attempts left)."));
                            status_poll.set_visible(true);
                            entry_poll.grab_focus();
                        }
                        Err(error) => {
                            *out_poll.borrow_mut() = Some(error.to_json_value());
                            win_poll.close();
                        }
                    }
                    glib::ControlFlow::Break
                }
                Err(mpsc::TryRecvError::Empty) => glib::ControlFlow::Continue,
                Err(mpsc::TryRecvError::Disconnected) => {
                    spin_poll.stop();
                    spin_poll.set_visible(false);
                    busy_poll.set(false);
                    *out_poll.borrow_mut() = Some(
                        WebEidError::fatal("Card worker stopped unexpectedly").to_json_value(),
                    );
                    win_poll.close();
                    glib::ControlFlow::Break
                }
            });
        }
    });

    let submit_for_btn = Rc::clone(&submit_action);
    confirm_btn.connect_clicked(move |_| submit_for_btn());

    if let Some(entry) = &pin_entry {
        let submit_for_enter = Rc::clone(&submit_action);
        let confirm_check = confirm_btn.clone();
        entry.connect_activate(move |_| {
            if confirm_check.is_sensitive() {
                submit_for_enter();
            }
        });
    }

    window.present();
    if let Some(entry) = &pin_entry {
        entry.grab_focus();
    } else {
        confirm_btn.grab_focus();
    }
}
