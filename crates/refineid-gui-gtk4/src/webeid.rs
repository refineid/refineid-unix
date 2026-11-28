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
//! Structurally protects the browser native-messaging stdout channel by
//! duplicating fd 1 onto a private `O_CLOEXEC` descriptor and redirecting
//! fd 1 to stderr before GTK or PC/SC initialize, so no library diagnostic
//! can ever corrupt the length-prefixed JSON framing.

use std::cell::{Cell, RefCell};
use std::fs::File;
use std::io;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::thread::JoinHandle;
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
use refineid_lib_core::auth::{CardPinLengths, PinReferenceScheme, PinSlot};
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
/// Fallback minimum PIN digits when card profile returns no range.
const FALLBACK_MIN_PIN_DIGITS: usize = 4;
/// Fallback maximum PIN digits when card profile returns no range.
const FALLBACK_MAX_PIN_DIGITS: usize = 12;
/// Minimum descriptor number used when duplicating stdout away from fd 0..2.
const PRIVATE_STDOUT_MIN_FD: i32 = 3;
/// Worker-thread / disconnect polling interval on the GTK main loop.
const WORKER_POLL: Duration = Duration::from_millis(30);

/// Duplicate fd 1 into a private `O_CLOEXEC` file and redirect fd 1 to stderr
/// (or `/dev/null` if fd 2 is closed) so stray C-library / GLib writes to
/// stdout can never corrupt JSON frames.
fn claim_private_stdout() -> io::Result<File> {
    let duped = rustix::io::fcntl_dupfd_cloexec(rustix::stdio::stdout(), PRIVATE_STDOUT_MIN_FD)
        .map_err(io::Error::from)?;
    if rustix::stdio::dup2_stdout(rustix::stdio::stderr()).is_err() {
        let devnull = std::fs::OpenOptions::new().write(true).open("/dev/null")?;
        rustix::stdio::dup2_stdout(&devnull).map_err(io::Error::from)?;
    }
    Ok(File::from(duped))
}

fn pin_digit_bounds(scheme: PinReferenceScheme, slot: PinSlot) -> (usize, usize) {
    CardPinLengths::not_listed(scheme)
        .slot(slot)
        .accepted()
        .map_or((FALLBACK_MIN_PIN_DIGITS, FALLBACK_MAX_PIN_DIGITS), |r| {
            (r.min(), r.max())
        })
}

/// Run the native messaging host for one browser request over stdin/stdout.
pub fn run_web_eid() -> Result<(), Box<dyn std::error::Error>> {
    let mut protocol_out = claim_private_stdout()?;
    write_native_message(&mut protocol_out, &handshake_message())?;

    let command = {
        let mut stdin = io::stdin().lock();
        match read_native_message(&mut stdin) {
            Ok(Some(cmd)) => cmd,
            Ok(None) => return Ok(()),
            Err(error) => {
                write_native_message(&mut protocol_out, &error.to_json_value())?;
                return Ok(());
            }
        }
    };

    if matches!(command, WebEidCommand::Quit) {
        write_native_message(&mut protocol_out, &json!({}))?;
        return Ok(());
    }

    let response = match inspect_for_command(&PcscBackend, &command) {
        Ok(preview) => run_gtk_prompt(command, preview),
        Err(error) => error.to_json_value(),
    };

    write_native_message(&mut protocol_out, &response)?;
    Ok(())
}

/// Shared state flipped immediately by the background stdin watcher thread when
/// the browser closes stdin or sends a `quit` frame.
#[derive(Clone, Default)]
struct BrowserCancelState {
    closed: Arc<AtomicBool>,
    is_quit: Arc<AtomicBool>,
}

impl BrowserCancelState {
    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    fn cancel_response(&self) -> Value {
        if self.is_quit.load(Ordering::Acquire) {
            json!({})
        } else {
            WebEidError::user_cancelled().to_json_value()
        }
    }
}

fn spawn_stdin_disconnect_watcher() -> BrowserCancelState {
    let state = BrowserCancelState::default();
    let bg = state.clone();
    // Consumes any subsequent stdin frame while the prompt is open; a `quit`
    // frame yields `{}` and EOF / unexpected frames cancel cleanly.
    let _ = std::thread::spawn(move || {
        let mut stdin = io::stdin().lock();
        let is_quit = matches!(
            read_native_message(&mut stdin),
            Ok(Some(WebEidCommand::Quit))
        );
        bg.is_quit.store(is_quit, Ordering::Release);
        bg.closed.store(true, Ordering::Release);
    });
    state
}

fn run_gtk_prompt(command: WebEidCommand, preview: WebEidCardPreview) -> Value {
    if gtk4::init().is_err() {
        return WebEidError::fatal("Could not initialize graphical display for Web eID prompt")
            .to_json_value();
    }

    let outcome: Rc<RefCell<Option<Value>>> = Rc::new(RefCell::new(None));
    let activated: Rc<Cell<bool>> = Rc::new(Cell::new(false));
    let worker_handle: Rc<RefCell<Option<JoinHandle<()>>>> = Rc::new(RefCell::new(None));

    let outcome_for_activate = Rc::clone(&outcome);
    let activated_for_activate = Rc::clone(&activated);
    let worker_for_activate = Rc::clone(&worker_handle);
    let command_cell = RefCell::new(Some((command, preview)));

    let app = gtk4::Application::builder()
        .application_id("fi.refineid.webeid")
        .flags(gio::ApplicationFlags::NON_UNIQUE)
        .build();

    app.connect_activate(move |app| {
        activated_for_activate.set(true);
        let Some((cmd, prev)) = command_cell.borrow_mut().take() else {
            return;
        };
        build_prompt_window(
            app,
            cmd,
            prev,
            Rc::clone(&outcome_for_activate),
            Rc::clone(&worker_for_activate),
        );
    });

    // Pass empty argv so GTK does not try to parse browser-supplied manifest arguments.
    let _exit = app.run_with_args::<&str>(&[]);

    // Ensure any in-flight smart-card worker has finished before writing the reply.
    if let Some(handle) = worker_handle.borrow_mut().take() {
        let _ = handle.join();
    }

    if !activated.get() {
        return WebEidError::fatal("Could not open Web eID prompt window").to_json_value();
    }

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
    worker_handle: Rc<RefCell<Option<JoinHandle<()>>>>,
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

    let (min_digits, max_digits) = pin_digit_bounds(preview.scheme, preview.pin_slot);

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
    let app_hold: Rc<RefCell<Option<gio::ApplicationHoldGuard>>> = Rc::new(RefCell::new(None));

    if let Some(entry) = &pin_entry {
        let confirm_for_change = confirm_btn.clone();
        let busy_for_change = Rc::clone(&busy);
        entry.connect_changed(move |e| {
            let text = e.text();
            let valid = (min_digits..=max_digits).contains(&text.len())
                && text.bytes().all(|b| b.is_ascii_digit());
            confirm_for_change.set_sensitive(!busy_for_change.get() && valid);
        });
    }

    // Watch for browser disconnect or `quit` while waiting for user input.
    let browser_cancel = spawn_stdin_disconnect_watcher();
    {
        let win_watch = window.clone();
        let out_watch = Rc::clone(&outcome);
        let busy_watch = Rc::clone(&busy);
        let pin_watch = pin_entry.clone();
        let cancel_watch = browser_cancel.clone();
        glib::timeout_add_local(WORKER_POLL, move || {
            if out_watch.borrow().is_some() {
                return glib::ControlFlow::Break;
            }
            if !cancel_watch.is_closed() {
                return glib::ControlFlow::Continue;
            }
            if busy_watch.get() {
                return glib::ControlFlow::Continue;
            }
            if let Some(e) = &pin_watch {
                e.set_text("");
            }
            let mut slot = out_watch.borrow_mut();
            if slot.is_none() {
                *slot = Some(cancel_watch.cancel_response());
            }
            win_watch.close();
            glib::ControlFlow::Break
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
    let busy_for_close = Rc::clone(&busy);
    window.connect_close_request(move |_| {
        if busy_for_close.get() {
            return glib::Propagation::Stop;
        }
        if let Some(e) = &pin_clear_on_close {
            e.set_text("");
        }
        glib::Propagation::Proceed
    });

    let command_rc = Rc::new(command);
    let preview_rc = Rc::new(preview);

    let submit_action: Rc<dyn Fn()> = Rc::new({
        let app_for_hold = app.clone();
        let win = window.clone();
        let out = Rc::clone(&outcome);
        let busy_flag = Rc::clone(&busy);
        let hold_cell = Rc::clone(&app_hold);
        let worker_cell = Rc::clone(&worker_handle);
        let cmd = Rc::clone(&command_rc);
        let prev = Rc::clone(&preview_rc);
        let entry_opt = pin_entry.clone();
        let confirm = confirm_btn.clone();
        let cancel = cancel_btn.clone();
        let spin = spinner.clone();
        let status = status_label.clone();
        let cancel_submit = browser_cancel.clone();
        move || {
            if busy_flag.get() {
                return;
            }
            if cancel_submit.is_closed() {
                if let Some(e) = &entry_opt {
                    e.set_text("");
                }
                *out.borrow_mut() = Some(cancel_submit.cancel_response());
                win.close();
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
            let mut raw_bytes = Zeroizing::new(entry.text().as_bytes().to_vec());
            entry.set_text("");
            let Ok(pin) = PinBytes::new(std::mem::take(&mut *raw_bytes)) else {
                status.set_text("PIN length is invalid.");
                status.set_visible(true);
                return;
            };
            drop(raw_bytes);

            busy_flag.set(true);
            win.set_deletable(false);
            *hold_cell.borrow_mut() = Some(app_for_hold.hold());
            entry.set_sensitive(false);
            confirm.set_sensitive(false);
            cancel.set_sensitive(false);
            status.set_visible(false);
            spin.set_visible(true);
            spin.start();

            let (tx, rx) = mpsc::channel();
            let cmd_bg = (*cmd).clone();
            let prev_bg = (*prev).clone();
            let cancel_bg = cancel_submit.clone();
            let handle = std::thread::spawn(move || {
                if cancel_bg.is_closed() {
                    let _ = tx.send(Err(WebEidError::user_cancelled()));
                    return;
                }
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
            *worker_cell.borrow_mut() = Some(handle);

            let win_poll = win.clone();
            let out_poll = Rc::clone(&out);
            let busy_poll = Rc::clone(&busy_flag);
            let hold_poll = Rc::clone(&hold_cell);
            let worker_poll = Rc::clone(&worker_cell);
            let entry_poll = entry.clone();
            let confirm_poll = confirm.clone();
            let cancel_poll = cancel.clone();
            let spin_poll = spin.clone();
            let status_poll = status.clone();
            let browser_cancel_poll = cancel_submit.clone();
            glib::timeout_add_local(WORKER_POLL, move || match rx.try_recv() {
                Ok(result) => {
                    if let Some(h) = worker_poll.borrow_mut().take() {
                        let _ = h.join();
                    }
                    spin_poll.stop();
                    spin_poll.set_visible(false);
                    busy_poll.set(false);
                    win_poll.set_deletable(true);
                    if browser_cancel_poll.is_closed() {
                        *out_poll.borrow_mut() = Some(browser_cancel_poll.cancel_response());
                        win_poll.close();
                        let _ = hold_poll.borrow_mut().take();
                        return glib::ControlFlow::Break;
                    }
                    match result {
                        Ok(WebEidExecutionOutcome::Succeeded(val)) => {
                            *out_poll.borrow_mut() = Some(val);
                            win_poll.close();
                            let _ = hold_poll.borrow_mut().take();
                        }
                        Ok(WebEidExecutionOutcome::WrongPin { retries_left }) => {
                            let _ = hold_poll.borrow_mut().take();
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
                            let _ = hold_poll.borrow_mut().take();
                        }
                    }
                    glib::ControlFlow::Break
                }
                Err(mpsc::TryRecvError::Empty) => glib::ControlFlow::Continue,
                Err(mpsc::TryRecvError::Disconnected) => {
                    if let Some(h) = worker_poll.borrow_mut().take() {
                        let _ = h.join();
                    }
                    spin_poll.stop();
                    spin_poll.set_visible(false);
                    busy_poll.set(false);
                    win_poll.set_deletable(true);
                    *out_poll.borrow_mut() = Some(
                        WebEidError::fatal("Card worker stopped unexpectedly").to_json_value(),
                    );
                    win_poll.close();
                    let _ = hold_poll.borrow_mut().take();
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
        // Default focus to Cancel for certificate release so stray Enter/Space
        // cannot accidentally disclose the signing certificate.
        cancel_btn.grab_focus();
    }
}
