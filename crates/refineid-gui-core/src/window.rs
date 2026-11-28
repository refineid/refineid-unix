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

//! What the one window shows, derived from a [`UiState`], so that every
//! driver lays out the same states with the same words.
//!
//! The texts are the Apple app's English source strings for the same
//! states (`Sources/App/Localizable.xcstrings` in refineid-apple).

use std::ops::RangeInclusive;

use refineid_client::card_pin::PinManageSlot;
use refineid_lib_core::auth::{
    CardPinLengths, CredentialLengths, PIN_MAX_LENGTH, PIN_MIN_LENGTH, PinReferenceScheme, PinSlot,
    PinStatus, PukStatus, check_puk_retry_floor, check_retry_floor,
};
use refineid_lib_core::pin::{ActivationPinEight, ActivationPinSeven};

use crate::model::{CanRequest, CardSource, ReaderPresence, UiState};

/// The credential numbering of the selected card, falling back to the
/// `organization_card` flag when no card record is attached to `state`.
fn active_scheme(state: &UiState) -> PinReferenceScheme {
    state
        .selected_card
        .and_then(|index| state.cards.get(index))
        .map_or_else(
            || {
                if state.organization_card {
                    PinReferenceScheme::Organizational
                } else {
                    PinReferenceScheme::Citizen
                }
            },
            |card| card.report.pin_reference_scheme,
        )
}

/// The PIN and PUK lengths of the card in use where PINs are set: what
/// its activation session read, or the FINEID bounds.
fn card_lengths(state: &UiState) -> CardPinLengths {
    state
        .pin_lengths
        .unwrap_or_else(|| CardPinLengths::not_listed(active_scheme(state)))
}

/// The digit counts a credential with `lengths` accepts; `None` when
/// the card accepts none.
fn accepted(lengths: CredentialLengths) -> Option<RangeInclusive<usize>> {
    lengths.accepted().map(|range| range.min()..=range.max())
}

/// How many digits `slot`'s PIN may have where it is set on the card in
/// use; `None` when the card accepts no length.
#[must_use]
pub fn pin_digits(state: &UiState, slot: PinSlot) -> Option<RangeInclusive<usize>> {
    accepted(card_lengths(state).slot(slot))
}

/// How many digits the PUK may have on the card in use; `None` when the
/// card accepts no length.
#[must_use]
pub fn puk_digits(state: &UiState) -> Option<RangeInclusive<usize>> {
    accepted(card_lengths(state).puk())
}

/// How many digits the PIN 2 that signs may have: any PIN length a
/// FINEID card may list, and the card decides.
#[must_use]
pub fn signing_pin_digits() -> RangeInclusive<usize> {
    PIN_MIN_LENGTH..=PIN_MAX_LENGTH
}

/// The most digits a field taking `digits` keeps: none when the card
/// accepts no length.
fn most(digits: Option<RangeInclusive<usize>>) -> usize {
    digits.map_or(0, |digits| *digits.end())
}

/// The most digits each activation field keeps: the activation PIN, the
/// new PIN 1 twice, the new PIN 2 twice.
#[must_use]
pub fn activation_field_limits(state: &UiState) -> [usize; 5] {
    let pin1 = most(pin_digits(state, PinSlot::Pin1));
    let pin2 = most(pin_digits(state, PinSlot::Pin2));
    [*activation_digits().end(), pin1, pin1, pin2, pin2]
}

/// How many digits an activation PIN may have: seven for the preset
/// activation PIN (FINEID S4-1 v4.2 §4.6.2), eight for the activation
/// code that is the PUK (§4.6.1).
#[must_use]
pub fn activation_digits() -> RangeInclusive<usize> {
    ActivationPinSeven::LENGTH..=ActivationPinEight::LENGTH
}

/// Whether `entry` is digits only, as many as `digits` allows.
fn fits(entry: &str, digits: &RangeInclusive<usize>) -> bool {
    digits.contains(&entry.len()) && entry.bytes().all(|byte| byte.is_ascii_digit())
}

/// [`fits`] for a credential whose digits the card in use decides.
fn fits_card(entry: &str, digits: Option<&RangeInclusive<usize>>) -> bool {
    digits.is_some_and(|digits| fits(entry, digits))
}

/// Keeps the digits of `typed`, at most `max` of them.
#[must_use]
pub fn digits_only(typed: &str, max: usize) -> String {
    typed
        .chars()
        .filter(char::is_ascii_digit)
        .take(max)
        .collect()
}

/// Whether the signing controls can start signing: documents wait, nothing
/// runs, the card in use can sign, a local card has a bound token serial,
/// initial PIN 2 does not block signing, and (for a local card) Signature
/// PIN 2 is not below the retry floor.
/// Local cards prompt modally for Signature PIN 2 once the user clicks Sign.
#[must_use]
pub fn can_sign(state: &UiState) -> bool {
    let pin2_unavailable = state.selected_card_is_local
        && pin_below_floor(PinSlot::Pin2, state.pin2_status, active_scheme(state));
    let local_serial_ready = !state.selected_card_is_local || state.card_serial.is_some();
    !state.pdf_documents.is_empty()
        && !state.busy
        && state.selected_card.is_some()
        && local_serial_ready
        && state.signature_supported
        && !state.pin2_requires_change_before_signing
        && !pin2_unavailable
}

/// The most digits the modal Signature PIN 2 prompt accepts for the card in use.
#[must_use]
pub fn signing_pin_max_length(state: &UiState) -> usize {
    most(pin_digits(state, PinSlot::Pin2))
}

/// Whether `pin2` entered in the modal signing prompt is digits-only and
/// within the selected card's accepted Signature PIN 2 length range.
#[must_use]
pub fn pin2_entry_complete(state: &UiState, pin2: &str) -> bool {
    fits_card(pin2, pin_digits(state, PinSlot::Pin2).as_ref())
}

/// ASCII Unit Separator dividing reader name and token identifier in a card key.
const CARD_KEY_SEPARATOR: char = '\u{1f}';

/// Stable key for the currently selected local card (`reader` + published
/// `EF.TokenInfo` serial).
///
/// Returns `None` when the card is remote, absent, or has not published a
/// concrete serial number so two same-model cards without serials can never
/// share a cached identity key or bypass input clearing.
#[must_use]
pub fn local_card_identity_key(state: &UiState) -> Option<String> {
    if !state.selected_card_is_local {
        return None;
    }
    let card = state
        .selected_card
        .and_then(|index| state.cards.get(index))?;
    let serial = card.report.token_info.serial_number_hex.as_ref()?;
    Some(format!(
        "{}{CARD_KEY_SEPARATOR}{}",
        card.report.reader,
        serial.as_str()
    ))
}

/// Whether the activation form is filled in: an activation PIN, and each
/// new PIN typed twice alike within the card's lengths.
#[must_use]
pub fn activation_complete(state: &UiState, code: &str, pin1: [&str; 2], pin2: [&str; 2]) -> bool {
    fits(code, &activation_digits())
        && fits_card(pin1[0], pin_digits(state, PinSlot::Pin1).as_ref())
        && pin1[0] == pin1[1]
        && fits_card(pin2[0], pin_digits(state, PinSlot::Pin2).as_ref())
        && pin2[0] == pin2[1]
}

/// "Connect a card reader."
pub const CONNECT_READER: &str = "Connect a card reader.";
/// "Insert the card into the reader."
pub const INSERT_CARD: &str = "Insert the card into the reader.";
/// "Reading information…"
pub const READING: &str = "Reading information\u{2026}";
/// The line for a card in a reader here that could not be read, drawn
/// in orange.
pub const CARD_NOT_READY: &str = "Remove the card from the reader for a moment.";
/// "Insert the card into the phone's card reader."
pub const INSERT_INTO_PHONE_READER: &str = "Insert the card into the phone's card reader.";
/// The suffix of a holder served by the paired phone.
pub const VIA_PHONE: &str = "(via phone)";
/// The pairing prompt above the code boxes.
pub const PAIRING_PROMPT: &str =
    "Open RefineID remote access on your phone and enter the pairing code:";
/// The accessible name of the pairing code boxes.
pub const PAIRING_CODE: &str = "Pairing code";
/// The accessible name of the progress shown while a code is tried.
pub const CONNECTING_TO_PHONE_PROGRESS: &str = "Connecting to the phone";
/// The accessible name of the card access number boxes.
pub const CARD_ACCESS_NUMBER: &str = "Card Access Number (CAN)";
/// The caption beside the card access number boxes.
pub const CAN_CAPTION: &str = "CAN";
/// The accessible name of the eye that reveals the typed CAN.
pub const SHOW_CAN: &str = "Show CAN";
/// The remote-use switch's name and tooltip.
pub const REMOTE_ACCESS: &str = "Remote Access";
/// The remote-use switch's value while off.
pub const REMOTE_OFF: &str = "Off";
/// The remote-use switch's value while on.
pub const REMOTE_ON: &str = "On";
/// The name of the PIN codes window and of the button that opens it.
pub const PIN_CODES: &str = "PIN Codes";
/// The PIN codes button's value while a code is below the retry floor.
pub const PIN_NEEDS_RESET: &str = "A PIN code needs a reset";
/// The notice shown when EstEID 2025 initial PIN 2 has not been changed yet.
pub const CHANGE_PIN2_BEFORE_SIGNING: &str = "Change PIN 2 so you can sign documents.";
/// The empty drop area's invitation.
pub const DROP_INVITATION: &str = "Drop documents here to sign them.";
/// The drop area's accessible name.
pub const DOCUMENTS_TO_SIGN: &str = "Documents to sign";
/// The file dialog button of the empty drop area.
pub const CHOOSE: &str = "Choose\u{2026}";
/// The file dialog button beside a pile.
pub const ADD: &str = "Add\u{2026}";
/// Empties the pile.
pub const CLEAR: &str = "Clear";
/// The signing method choice.
pub const SIGNING_METHOD: &str = "Format";
/// Each PDF signed in itself.
pub const FORMAT_PDF: &str = "PDF";
/// One container over every document.
pub const FORMAT_ASICE: &str = "ASiC-E";
/// The PIN 2 field of the signing controls.
pub const PIN_2: &str = "Signature PIN 2";
/// Heading of the modal PIN 2 prompt opened when clicking Sign.
pub const ENTER_PIN2_PROMPT: &str = "Enter Signature PIN 2";
/// Signs the pile (opens the modal PIN 2 prompt for local cards).
pub const SIGN: &str = "Sign\u{2026}";
/// Confirms signing inside the modal PIN 2 prompt.
pub const SIGN_CONFIRM: &str = "Sign";
/// Cancels the modal PIN 2 prompt.
pub const CANCEL: &str = "Cancel";
/// Acknowledges an error outcome in the status box.
pub const OK: &str = "OK";
/// The accessible name of the progress shown while signing.
pub const SIGNING_DOCUMENT: &str = "Signing document\u{2026}";
/// The activation form's heading for an identity card.
pub const IDENTITY_CARD_ACTIVATION: &str = "Identity card activation";
/// The activation form's heading for an organization card.
pub const ORGANISATION_CARD_ACTIVATION: &str = "Organisation card activation";

/// The activation form's heading for the selected card.
#[must_use]
pub const fn activation_heading(state: &UiState) -> &'static str {
    if state.organization_card {
        ORGANISATION_CARD_ACTIVATION
    } else {
        IDENTITY_CARD_ACTIVATION
    }
}
/// The activation form's first field.
pub const ACTIVATION_PIN: &str = "Activation PIN";
/// The activation form's new PIN 1.
pub const NEW_PIN_1: &str = "New Basic PIN 1";
/// The activation form's repeated PIN 1.
pub const NEW_PIN_1_AGAIN: &str = "New Basic PIN 1 again";
/// The activation form's new PIN 2.
pub const NEW_PIN_2: &str = "New Signature PIN 2";
/// The activation form's repeated PIN 2.
pub const NEW_PIN_2_AGAIN: &str = "New Signature PIN 2 again";
/// Activates the card.
pub const ACTIVATE_CARD: &str = "Activate Card";
/// The label before the attempts row of the PIN codes window.
pub const ATTEMPTS_LEFT: &str = "Attempts left:";
/// The PUK field.
pub const PUK: &str = "PUK";

/// The accessible name of the button that takes `document` out of the
/// pile.
#[must_use]
pub fn remove_document(name: &str) -> String {
    format!("Remove {name}")
}

/// The outcome line of a document that was signed.
#[must_use]
pub fn document_signed(name: &str) -> String {
    format!("{name} signed")
}

/// The line under a document a development build saved below the
/// requested level: the file it saved and why it is not a release
/// build's signature.
#[must_use]
pub fn document_below_level(saved: &str, why: &str) -> String {
    format!("{saved}: {why}")
}

/// The line after the paired phone said it forgot this computer.
#[must_use]
pub fn phone_forgot(phone: &str) -> String {
    format!("{phone} forgot this computer")
}

/// The line at the top of the window (the Apple app's `IdentityLine`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IdentityLine {
    /// Remote use off and no reader attached.
    ConnectReader,
    /// Remote use off and the readers empty.
    InsertCard,
    /// A card in a reader here whose holder is not read yet.
    Reading,
    /// The holder of the card in a reader here.
    LocalHolder(String),
    /// A card in a reader here that stayed unread after the inspection
    /// settled.
    CardNotReady,
    /// Remote use on, no card here and no phone card shown: the line is
    /// the pairing prompt, exactly as with no phone paired (RAPP v26.11.8
    /// section 4.7).
    PairPhone,
    /// The phone, by name, said it forgot this computer.
    PhoneForgot(String),
    /// The holder of the card the paired phone serves.
    PhoneHolder(String),
    /// The paired phone reports no card in its card reader.
    PhoneReaderEmpty,
}

impl IdentityLine {
    /// The line for `state`. A card here overrides the paired phone;
    /// with remote use off the line speaks of the readers here alone;
    /// otherwise the paired phone's card stands, and with none shown the
    /// line asks for a pairing code and says nothing of the phone.
    #[must_use]
    pub fn derive(state: &UiState) -> Self {
        let selected = state.selected_card.and_then(|index| state.cards.get(index));
        if state.reader == ReaderPresence::Card || state.has_local_card {
            return match selected {
                Some(card) if card.source == CardSource::Local => {
                    Self::LocalHolder(card.display_name())
                }
                _ if state.card_unread => Self::CardNotReady,
                _ => Self::Reading,
            };
        }
        if !state.remote_use {
            return if state.reader == ReaderPresence::NoReader {
                Self::ConnectReader
            } else {
                Self::InsertCard
            };
        }
        if state.phone.is_none() {
            return state
                .phone_that_forgot
                .clone()
                .map_or(Self::PairPhone, Self::PhoneForgot);
        }
        if state.phone_reader_empty {
            return Self::PhoneReaderEmpty;
        }
        match selected {
            Some(card) if card.source == CardSource::Phone => {
                Self::PhoneHolder(card.display_name())
            }
            _ => Self::PairPhone,
        }
    }

    /// The words of the line; empty for the pairing prompt, which has
    /// its own text.
    #[must_use]
    pub fn text(&self) -> String {
        match self {
            Self::ConnectReader => CONNECT_READER.to_owned(),
            Self::InsertCard => INSERT_CARD.to_owned(),
            Self::Reading => READING.to_owned(),
            Self::CardNotReady => CARD_NOT_READY.to_owned(),
            Self::LocalHolder(name) => name.clone(),
            Self::PairPhone => String::new(),
            Self::PhoneForgot(phone) => phone_forgot(phone),
            Self::PhoneHolder(name) => format!("{name} {VIA_PHONE}"),
            Self::PhoneReaderEmpty => INSERT_INTO_PHONE_READER.to_owned(),
        }
    }

    /// Whether the line is a warning, drawn in orange.
    #[must_use]
    pub fn is_warning(&self) -> bool {
        matches!(self, Self::CardNotReady)
    }

    /// Whether the line is the holder's name, drawn in the primary text
    /// colour; every other line is secondary.
    #[must_use]
    pub fn is_holder(&self) -> bool {
        matches!(self, Self::LocalHolder(_) | Self::PhoneHolder(_))
    }
}

/// What fills the window below the identity line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WindowContent {
    /// The six-box card access number entry, in place of the line too.
    CardAccessNumber(CanRequest),
    /// The activation form, in place of the line too.
    Activation,
    /// The orange notice box asking the holder to change initial PIN 2
    /// before document signing is available (EstEID 2025).
    Pin2ChangeRequired,
    /// The pairing prompt and its code boxes.
    PairingPrompt,
    /// The drop area and the signing controls.
    Documents,
    /// Nothing but the line.
    LineOnly,
}

impl WindowContent {
    /// The content for `state`, the first that holds: a contactless card
    /// asking for its number, a card waiting to be taken into use, an
    /// EstEID 2025 card whose initial PIN 2 must be changed before signing,
    /// the pairing prompt while remote use is on with no phone card shown
    /// and nothing else to show, the documents while an identity is
    /// available or documents wait.
    #[must_use]
    pub fn derive(state: &UiState) -> Self {
        if let Some(request) = state.can_request {
            return Self::CardAccessNumber(request);
        }
        if state.activation_available {
            return Self::Activation;
        }
        if state.selected_card_is_local
            && state.pin2_requires_change_before_signing
            && !pin_below_floor(PinSlot::Pin2, state.pin2_status, active_scheme(state))
        {
            return Self::Pin2ChangeRequired;
        }
        let line = IdentityLine::derive(state);
        let pile = !state.pdf_documents.is_empty();
        if matches!(line, IdentityLine::PairPhone | IdentityLine::PhoneForgot(_)) && !pile {
            return Self::PairingPrompt;
        }
        if line.is_holder() || pile {
            Self::Documents
        } else {
            Self::LineOnly
        }
    }
}

/// Visual tone of the PIN Codes button beside the identity box (matching
/// macOS `PinCodesButton.cardStyle`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PinCodesButtonTone {
    /// Normal primary tint.
    Normal,
    /// Orange tint when initial PIN 2 must be changed before signing.
    Warning,
    /// Red tint when a credential is blocked or on its last attempt.
    Critical,
}

/// Visual tone of the PIN Codes button for `state`.
#[must_use]
pub fn pin_codes_button_tone(state: &UiState) -> PinCodesButtonTone {
    if Recovery::derive(state).is_some() {
        PinCodesButtonTone::Critical
    } else if state.selected_card_is_local
        && !state.activation_available
        && state.pin2_requires_change_before_signing
    {
        PinCodesButtonTone::Warning
    } else {
        PinCodesButtonTone::Normal
    }
}

/// Accessible description / tooltip suffix of the PIN Codes button.
#[must_use]
pub fn pin_codes_button_description(state: &UiState) -> &'static str {
    match pin_codes_button_tone(state) {
        PinCodesButtonTone::Critical => PIN_NEEDS_RESET,
        PinCodesButtonTone::Warning => CHANGE_PIN2_BEFORE_SIGNING,
        PinCodesButtonTone::Normal => "",
    }
}

/// Whether the PIN Codes window should open automatically once per card
/// insertion (critical retry health or unchanged EstEID 2025 initial PIN 2).
#[must_use]
pub fn opens_pin_codes_automatically(state: &UiState) -> bool {
    toolbar_opens_pin_codes(state)
        && (Recovery::derive(state).is_some()
            || (state.selected_card_is_local && state.pin2_requires_change_before_signing))
}

/// Whether the toolbar button opens the PIN codes window rather than
/// switching remote use: a card is in a reader here and is not waiting
/// to be taken into use. A card awaiting activation has no PINs to
/// manage: the activation form on screen is all it needs.
#[must_use]
pub fn toolbar_opens_pin_codes(state: &UiState) -> bool {
    !state.activation_available && (state.reader == ReaderPresence::Card || state.has_local_card)
}

/// Whether the toolbar shows the remote use switch: no card is in a
/// reader here. A card awaiting activation is in a reader, and its form
/// stands alone with neither control beside it.
#[must_use]
pub fn toolbar_switches_remote_use(state: &UiState) -> bool {
    !state.activation_available && !toolbar_opens_pin_codes(state)
}

/// Whether the signing controls ask for PIN 2 here: the card is in a
/// reader here. A paired phone's card takes PIN 2 on the phone.
#[must_use]
pub fn asks_pin2_here(state: &UiState) -> bool {
    state.selected_card_is_local
}

/// The count a blocked or exhausted counter reports.
const NO_TRIES: u8 = 0;

/// The tries a counter reports: its count, or none when blocked.
fn pin_tries(status: Option<PinStatus>) -> Option<u8> {
    match status? {
        PinStatus::Remaining(retries) => Some(retries.get()),
        PinStatus::Locked => Some(0),
        PinStatus::Verified | PinStatus::NoInfo | PinStatus::Other(_) => None,
    }
}

/// The tries the PUK's counter reports, by the same rule.
fn puk_tries(status: Option<PukStatus>) -> Option<u8> {
    match status? {
        PukStatus::Remaining(retries) => Some(retries.get()),
        PukStatus::Locked => Some(0),
        PukStatus::Invalidated | PukStatus::NoInfo | PukStatus::Other(_) => None,
    }
}

/// Whether a PIN needs a reset: its counter is on the last try
/// or at none. The floor sends a PIN at no tries left to the card, which
/// refuses it for itself, so only the PUK brings that PIN back.
fn pin_below_floor(slot: PinSlot, status: Option<PinStatus>, scheme: PinReferenceScheme) -> bool {
    pin_tries(status) == Some(NO_TRIES)
        || (pin_tries(status).is_some()
            && status.is_some_and(|s| check_retry_floor(slot, s, scheme).is_err()))
}

/// Whether the floor refuses the PUK on a counter it reports: its last
/// try. A PUK at no tries left or blocked is not refused: the
/// reset goes to the card, which answers for itself.
fn puk_refused(status: Option<PukStatus>, scheme: PinReferenceScheme) -> bool {
    puk_tries(status).is_some() && status.is_some_and(|s| check_puk_retry_floor(s, scheme).is_err())
}

/// What a card below the retry floor needs (the Apple app's
/// `CredentialRetryHealth.Recovery`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Recovery {
    /// PIN 1 is below the floor: reset it with the PUK.
    ResetPin1,
    /// PIN 2 is below the floor: reset it with the PUK.
    ResetPin2,
    /// The PUK is on its last try: other software recovers the
    /// card.
    UseOtherSoftware,
}

impl Recovery {
    /// What the card in a reader here needs, when the PUK is on its last
    /// try or a PIN needs a reset. A PUK at no tries left or blocked
    /// needs nothing of its own: the code in the holder's hand may be an
    /// activation code, and the card answers for itself.
    #[must_use]
    pub fn derive(state: &UiState) -> Option<Self> {
        // A card awaiting activation reads its PINs at no tries left. The
        // activation form is its way forward, so nothing speaks of a reset.
        if !state.selected_card_is_local || state.activation_available {
            return None;
        }
        let scheme = active_scheme(state);
        // A counter that reports no tries (verified, or not reported) is
        // no concern for that credential.
        if puk_refused(state.puk_status, scheme) {
            Some(Self::UseOtherSoftware)
        } else if pin_below_floor(PinSlot::Pin1, state.pin1_status, scheme) {
            Some(Self::ResetPin1)
        } else if pin_below_floor(PinSlot::Pin2, state.pin2_status, scheme) {
            Some(Self::ResetPin2)
        } else {
            None
        }
    }

    /// The two sentences the PIN codes window opens with.
    #[must_use]
    pub fn sentences(self) -> [&'static str; 2] {
        match self {
            Self::ResetPin1 => [
                "RefineID does not use Basic PIN 1 on the last attempt.",
                "Reset Basic PIN 1 with the PUK, or use other software.",
            ],
            Self::ResetPin2 => [
                "RefineID does not use Signature PIN 2 on the last attempt.",
                "Reset Signature PIN 2 with the PUK, or use other software.",
            ],
            Self::UseOtherSoftware => [
                "Use other software to recover the card",
                "RefineID does not use the last PUK attempt.",
            ],
        }
    }

    /// The tasks the window offers for `state`: all four tasks normally,
    /// PUK resets while a PIN needs one, or PIN-change tasks when only the
    /// PUK is on its last try (`UseOtherSoftware`) while at least one PIN
    /// can still be changed without touching the PUK (such as EstEID 2025
    /// initial PIN 2).
    #[must_use]
    pub fn tasks_for(state: &UiState) -> &'static [PinTask] {
        match Self::derive(state) {
            Some(Self::ResetPin1 | Self::ResetPin2) => &[PinTask::ResetPin1, PinTask::ResetPin2],
            Some(Self::UseOtherSoftware) => {
                if state.pin1_change_available || state.pin2_change_available {
                    &[PinTask::ChangePin1, PinTask::ChangePin2]
                } else {
                    &[]
                }
            }
            None => &PinTask::ALL,
        }
    }

    /// The task the window opens on for `state`.
    #[must_use]
    pub fn initial_task_for(state: &UiState) -> Option<PinTask> {
        match Self::derive(state) {
            Some(Self::ResetPin2) => Some(PinTask::ResetPin2),
            Some(Self::ResetPin1) => Some(PinTask::ResetPin1),
            Some(Self::UseOtherSoftware) => {
                if state.pin2_requires_change_before_signing && state.pin2_change_available {
                    Some(PinTask::ChangePin2)
                } else if state.pin1_change_available {
                    Some(PinTask::ChangePin1)
                } else if state.pin2_change_available {
                    Some(PinTask::ChangePin2)
                } else {
                    None
                }
            }
            None if state.pin2_requires_change_before_signing && state.pin2_change_available => {
                Some(PinTask::ChangePin2)
            }
            None => {
                if state.pin1_change_available {
                    Some(PinTask::ChangePin1)
                } else if state.pin2_change_available {
                    Some(PinTask::ChangePin2)
                } else {
                    None
                }
            }
        }
    }
}

/// One task of the PIN codes window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PinTask {
    /// Change PIN 1 with the current PIN 1.
    ChangePin1,
    /// Change PIN 2 with the current PIN 2.
    ChangePin2,
    /// Set a new PIN 1 with the PUK.
    ResetPin1,
    /// Set a new PIN 2 with the PUK.
    ResetPin2,
}

impl PinTask {
    /// Every task, in the order the window lists them.
    pub const ALL: [Self; 4] = [
        Self::ChangePin1,
        Self::ChangePin2,
        Self::ResetPin1,
        Self::ResetPin2,
    ];

    /// The task's name in the task selector (matching macOS segmented tabs).
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::ChangePin1 => "Change PIN 1",
            Self::ChangePin2 => "Change PIN 2",
            Self::ResetPin1 => "Reset PIN 1",
            Self::ResetPin2 => "Reset PIN 2",
        }
    }

    /// The PIN the task sets.
    #[must_use]
    pub fn slot(self) -> PinSlot {
        match self {
            Self::ChangePin1 | Self::ResetPin1 => PinSlot::Pin1,
            Self::ChangePin2 | Self::ResetPin2 => PinSlot::Pin2,
        }
    }

    /// Whether the task presents the PUK rather than the current PIN.
    #[must_use]
    pub fn uses_puk(self) -> bool {
        matches!(self, Self::ResetPin1 | Self::ResetPin2)
    }

    /// The three field names: the PIN presented, the new PIN, the new
    /// PIN again. A PIN is called a PIN, by its FINEID name: there is no
    /// such thing as a "code" on the card.
    #[must_use]
    pub fn fields(self) -> [&'static str; 3] {
        match self {
            Self::ChangePin1 => [
                "Current Basic PIN 1",
                "New Basic PIN 1",
                "Basic PIN 1 again",
            ],
            Self::ChangePin2 => [
                "Current Signature PIN 2",
                "New Signature PIN 2",
                "Signature PIN 2 again",
            ],
            Self::ResetPin1 => [PUK, "New Basic PIN 1", "Basic PIN 1 again"],
            Self::ResetPin2 => [PUK, "New Signature PIN 2", "Signature PIN 2 again"],
        }
    }

    /// The slot the controller's intent names.
    #[must_use]
    pub fn manage_slot(self) -> PinManageSlot {
        match self.slot() {
            PinSlot::Pin1 => PinManageSlot::Pin1,
            PinSlot::Pin2 => PinManageSlot::Pin2,
        }
    }

    /// The digits the code presented may have on the card in use.
    fn presented_digits(self, state: &UiState) -> Option<RangeInclusive<usize>> {
        if self.uses_puk() {
            puk_digits(state)
        } else {
            pin_digits(state, self.slot())
        }
    }

    /// Whether the three entries are filled in within the card's
    /// lengths: the code presented, and the new PIN typed twice alike
    /// and differing from the current one.
    #[must_use]
    pub fn complete(self, state: &UiState, entries: [&str; 3]) -> bool {
        let [presented, new, again] = entries;
        let new_digits = pin_digits(state, self.slot());
        let presented_fits = fits_card(presented, self.presented_digits(state).as_ref())
            && (self.uses_puk() || presented != new);
        presented_fits && fits_card(new, new_digits.as_ref()) && new == again
    }

    /// The most digits each of the three fields keeps on the card in use.
    #[must_use]
    pub fn field_limits(self, state: &UiState) -> [usize; 3] {
        let new = most(pin_digits(state, self.slot()));
        [most(self.presented_digits(state)), new, new]
    }

    /// Whether the card in a reader here lets the task run: the counter
    /// the task spends is at or above the retry floor.
    #[must_use]
    pub fn available(self, state: &UiState) -> bool {
        if state.busy || !state.selected_card_is_local {
            return false;
        }
        let scheme = active_scheme(state);
        match self {
            Self::ChangePin1 => state.pin1_change_available,
            Self::ChangePin2 => state.pin2_change_available,
            Self::ResetPin1 | Self::ResetPin2 => state
                .puk_status
                .is_some_and(|status| check_puk_retry_floor(status, scheme).is_ok()),
        }
    }

    /// The button that runs the task.
    #[must_use]
    pub fn action(self) -> &'static str {
        match self {
            Self::ChangePin1 => "Change Basic PIN 1",
            Self::ChangePin2 => "Change Signature PIN 2",
            Self::ResetPin1 => "Reset Basic PIN 1",
            Self::ResetPin2 => "Reset Signature PIN 2",
        }
    }
}

/// One entry of the attempts row: a counter below full.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttemptsEntry {
    /// "Basic PIN 1", "Signature PIN 2" or "PUK", then the count or the state.
    pub text: String,
    /// Whether the counter is below the retry floor or blocked: drawn in
    /// red beside a mark.
    pub below_floor: bool,
}

/// The counters of the card in a reader here that are below full; the
/// row is not shown while this is empty.
#[must_use]
pub fn attempts_below_full(state: &UiState) -> Vec<AttemptsEntry> {
    let scheme = active_scheme(state);
    let limit = scheme.pin_retry_limit();
    let pin = |name: &str, slot: PinSlot, status: Option<PinStatus>| {
        let value = match status? {
            PinStatus::Verified => return None,
            PinStatus::Remaining(retries) if retries.get() >= limit => return None,
            PinStatus::Remaining(retries) if retries.is_exhausted() => "blocked".to_owned(),
            PinStatus::Remaining(retries) => format!("{}/{limit}", retries.get()),
            PinStatus::Locked => "blocked".to_owned(),
            PinStatus::NoInfo | PinStatus::Other(_) => "unknown".to_owned(),
        };
        Some(AttemptsEntry {
            text: format!("{name} {value}"),
            below_floor: pin_below_floor(slot, status, scheme),
        })
    };
    let puk = |status: Option<PukStatus>| {
        let value = match status? {
            PukStatus::Remaining(retries) if retries.get() >= limit => return None,
            PukStatus::Remaining(retries) if retries.is_exhausted() => "blocked".to_owned(),
            PukStatus::Remaining(retries) => format!("{}/{limit}", retries.get()),
            PukStatus::Locked => "blocked".to_owned(),
            PukStatus::Invalidated => "invalidated".to_owned(),
            PukStatus::NoInfo | PukStatus::Other(_) => "unknown".to_owned(),
        };
        Some(AttemptsEntry {
            text: format!("{PUK} {value}"),
            below_floor: puk_refused(status, scheme)
                || puk_tries(status) == Some(NO_TRIES)
                || matches!(status, Some(PukStatus::Invalidated)),
        })
    };
    if !state.selected_card_is_local {
        return Vec::new();
    }
    [
        pin("Basic PIN 1", PinSlot::Pin1, state.pin1_status),
        pin("Signature PIN 2", PinSlot::Pin2, state.pin2_status),
        puk(state.puk_status),
    ]
    .into_iter()
    .flatten()
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    use refineid_client::card_check::CardCheckReport;
    use refineid_lib_core::apdu::status_word::PinRetries;
    use refineid_lib_core::identity::{CredentialIdentity, Surname};
    use refineid_rapp_core::ids::PairId;

    use crate::model::{ManagedCard, PairedPhone};

    const HOLDER: &str = "Tormanen";

    fn retries(count: u8) -> PinRetries {
        PinRetries::from_nibble(count).expect("retry nibble")
    }

    fn card(source: CardSource) -> ManagedCard {
        let identity = CredentialIdentity::new()
            .with_surname(Surname::new(HOLDER.to_owned()).expect("surname"));
        ManagedCard {
            source,
            report: CardCheckReport {
                reader: "Synthetic Card Reader".to_owned(),
                identity,
                atr_hex: "3b00".to_owned(),
                token_info: refineid_lib_core::pkcs15::TokenInfo::default(),
                card_access: refineid_lib_core::card_access::CardAccess::default(),
                certs: Vec::new(),
                pin_reference_scheme: PinReferenceScheme::Citizen,
                pin1: None,
                pin2: None,
                puk: None,
                pin1_policy: None,
                pin2_policy: None,
                puk_policy: None,
                pin1_changed: None,
                pin2_changed: None,
                emrtd: None,
                emrtd_error: None,
            },
            activation_context: None,
        }
    }

    fn phone() -> PairedPhone {
        PairedPhone {
            pair_id: PairId::from_array(*b"synthetic-pair-1"),
            name: "custodian-1".to_owned(),
            platform: "Android".to_owned(),
            signs_documents: true,
        }
    }

    fn local_card_state() -> UiState {
        UiState {
            reader: ReaderPresence::Card,
            has_local_card: true,
            selected_card_is_local: true,
            cards: vec![card(CardSource::Local)],
            selected_card: Some(0),
            ..UiState::default()
        }
    }

    #[test]
    fn with_remote_use_off_the_line_speaks_of_the_readers_here() {
        let mut state = UiState::default();
        assert_eq!(IdentityLine::derive(&state).text(), CONNECT_READER);
        assert_eq!(WindowContent::derive(&state), WindowContent::LineOnly);
        state.reader = ReaderPresence::Empty;
        assert_eq!(IdentityLine::derive(&state).text(), INSERT_CARD);
        state.reader = ReaderPresence::Card;
        assert_eq!(IdentityLine::derive(&state), IdentityLine::Reading);
        state.card_unread = true;
        assert_eq!(IdentityLine::derive(&state).text(), CARD_NOT_READY);
        assert!(IdentityLine::derive(&state).is_warning());
        assert!(toolbar_opens_pin_codes(&state));
    }

    #[test]
    fn a_card_here_names_its_holder_and_overrides_the_phone() {
        let mut state = local_card_state();
        state.remote_use = true;
        state.phone = Some(phone());
        assert_eq!(IdentityLine::derive(&state).text(), HOLDER);
        assert_eq!(WindowContent::derive(&state), WindowContent::Documents);
        assert!(asks_pin2_here(&state));
    }

    #[test]
    fn the_paired_phone_line_follows_the_apple_precedence() {
        let mut state = UiState {
            remote_use: true,
            reader: ReaderPresence::Empty,
            ..UiState::default()
        };
        assert_eq!(IdentityLine::derive(&state), IdentityLine::PairPhone);
        assert_eq!(WindowContent::derive(&state), WindowContent::PairingPrompt);
        state.phone_that_forgot = Some("custodian-1".to_owned());
        assert_eq!(
            IdentityLine::derive(&state).text(),
            "custodian-1 forgot this computer"
        );
        assert_eq!(WindowContent::derive(&state), WindowContent::PairingPrompt);

        // A paired phone whose card is not shown is not shown either: the
        // code entry is offered as with none paired.
        state.phone = Some(phone());
        state.phone_that_forgot = None;
        assert_eq!(IdentityLine::derive(&state), IdentityLine::PairPhone);
        assert_eq!(WindowContent::derive(&state), WindowContent::PairingPrompt);

        state.cards = vec![card(CardSource::Phone)];
        state.selected_card = Some(0);
        // A pairing without the signing grant asks for no PIN 2 here either.
        assert!(!asks_pin2_here(&state));
        state.pdf_documents = vec!["/documents/report.pdf".into()];
        assert!(!can_sign(&state));
        state.pdf_documents.clear();
        state.signature_supported = true;
        assert_eq!(IdentityLine::derive(&state).text(), "Tormanen (via phone)");
        assert_eq!(WindowContent::derive(&state), WindowContent::Documents);
        assert!(!asks_pin2_here(&state));
        state.pdf_documents = vec!["/documents/report.pdf".into()];
        assert!(can_sign(&state));
        state.pdf_documents.clear();
        assert!(!toolbar_opens_pin_codes(&state));

        state.phone_reader_empty = true;
        assert_eq!(
            IdentityLine::derive(&state).text(),
            INSERT_INTO_PHONE_READER
        );
    }

    #[test]
    fn waiting_documents_keep_the_drop_area_over_the_prompt() {
        let state = UiState {
            remote_use: true,
            pdf_documents: vec!["/documents/report.pdf".into()],
            ..UiState::default()
        };
        assert_eq!(WindowContent::derive(&state), WindowContent::Documents);
    }

    #[test]
    fn an_organization_card_has_its_own_activation_heading() {
        let mut state = UiState::default();
        assert_eq!(activation_heading(&state), IDENTITY_CARD_ACTIVATION);
        state.organization_card = true;
        assert_eq!(activation_heading(&state), ORGANISATION_CARD_ACTIVATION);
    }

    #[test]
    fn a_card_awaiting_activation_offers_no_pin_codes_or_reset() {
        let mut state = local_card_state();
        state.pin1_status = Some(PinStatus::Remaining(
            PinRetries::from_nibble(0).expect("count"),
        ));
        state.pin2_status = Some(PinStatus::Remaining(
            PinRetries::from_nibble(0).expect("count"),
        ));
        assert!(
            Recovery::derive(&state).is_some(),
            "a blocked PIN on an activated card"
        );
        assert!(toolbar_opens_pin_codes(&state));

        state.activation_available = true;
        assert_eq!(WindowContent::derive(&state), WindowContent::Activation);
        assert_eq!(Recovery::derive(&state), None);
        assert!(!toolbar_opens_pin_codes(&state));
        assert!(!toolbar_switches_remote_use(&state));
    }

    #[test]
    fn the_access_number_and_the_activation_replace_the_content() {
        let mut state = local_card_state();
        state.activation_available = true;
        assert_eq!(WindowContent::derive(&state), WindowContent::Activation);
        state.can_request = Some(CanRequest::Needed);
        assert_eq!(
            WindowContent::derive(&state),
            WindowContent::CardAccessNumber(CanRequest::Needed)
        );
    }

    #[test]
    fn the_attempts_row_lists_only_counters_below_full() {
        let mut state = local_card_state();
        state.pin1_status = Some(PinStatus::Remaining(retries(5)));
        state.pin2_status = Some(PinStatus::Verified);
        state.puk_status = Some(PukStatus::Remaining(retries(5)));
        assert!(attempts_below_full(&state).is_empty());
        assert_eq!(Recovery::derive(&state), None);
        assert_eq!(Recovery::tasks_for(&state), &PinTask::ALL);

        state.pin2_status = Some(PinStatus::Remaining(retries(4)));
        assert_eq!(
            attempts_below_full(&state),
            vec![AttemptsEntry {
                text: "Signature PIN 2 4/5".to_owned(),
                below_floor: false
            }]
        );
        assert_eq!(Recovery::derive(&state), None);
    }

    #[test]
    fn a_verified_counter_hides_no_other_counter_below_the_floor() {
        let mut state = local_card_state();
        state.pin1_status = Some(PinStatus::Verified);
        state.pin2_status = Some(PinStatus::Remaining(retries(1)));
        state.puk_status = Some(PukStatus::Remaining(retries(5)));
        assert_eq!(Recovery::derive(&state), Some(Recovery::ResetPin2));
        state.puk_status = Some(PukStatus::NoInfo);
        assert_eq!(Recovery::derive(&state), Some(Recovery::ResetPin2));
        state.pin2_status = Some(PinStatus::Remaining(retries(5)));
        assert_eq!(Recovery::derive(&state), None);
    }

    #[test]
    fn a_counter_below_the_floor_names_the_way_back() {
        let mut state = local_card_state();
        state.pin1_status = Some(PinStatus::Remaining(retries(1)));
        state.pin2_status = Some(PinStatus::Remaining(retries(5)));
        state.puk_status = Some(PukStatus::Remaining(retries(5)));
        let recovery = Recovery::derive(&state);
        assert_eq!(recovery, Some(Recovery::ResetPin1));
        assert_eq!(
            Recovery::ResetPin1.sentences(),
            [
                "RefineID does not use Basic PIN 1 on the last attempt.",
                "Reset Basic PIN 1 with the PUK, or use other software."
            ]
        );
        assert_eq!(
            Recovery::tasks_for(&state),
            &[PinTask::ResetPin1, PinTask::ResetPin2]
        );
        assert_eq!(Recovery::initial_task_for(&state), Some(PinTask::ResetPin1));
        assert_eq!(
            attempts_below_full(&state),
            vec![AttemptsEntry {
                text: "Basic PIN 1 1/5".to_owned(),
                below_floor: true
            }]
        );

        state.pin1_status = Some(PinStatus::Locked);
        assert_eq!(attempts_below_full(&state)[0].text, "Basic PIN 1 blocked");
        state.puk_status = Some(PukStatus::Remaining(retries(1)));
        assert_eq!(Recovery::derive(&state), Some(Recovery::UseOtherSoftware));
        assert!(Recovery::tasks_for(&state).is_empty());
        assert_eq!(Recovery::initial_task_for(&state), None);
    }

    /// A PIN at no tries left or blocked reads as blocked or never set:
    /// it is offered the reset like a PIN on its last attempt.
    #[test]
    fn a_pin_at_no_tries_left_or_blocked_opens_on_its_reset() {
        for status in [PinStatus::Remaining(retries(NO_TRIES)), PinStatus::Locked] {
            let mut state = local_card_state();
            state.pin1_status = Some(PinStatus::Remaining(retries(5)));
            state.pin2_status = Some(status);
            state.puk_status = Some(PukStatus::Remaining(retries(5)));
            let recovery = Recovery::derive(&state);
            assert_eq!(recovery, Some(Recovery::ResetPin2));
            assert_eq!(
                Recovery::tasks_for(&state),
                &[PinTask::ResetPin1, PinTask::ResetPin2]
            );
            assert_eq!(Recovery::initial_task_for(&state), Some(PinTask::ResetPin2));
            assert!(PinTask::ResetPin2.available(&state));
            assert_eq!(
                attempts_below_full(&state),
                vec![AttemptsEntry {
                    text: "Signature PIN 2 blocked".to_owned(),
                    below_floor: true
                }]
            );
        }
    }

    /// A PUK at no tries left or blocked is not the software's to close:
    /// the reset is offered and goes to the card. The counter stays
    /// marked in the attempts row.
    #[test]
    fn a_puk_at_no_tries_left_or_blocked_still_offers_the_reset() {
        for status in [PukStatus::Remaining(retries(NO_TRIES)), PukStatus::Locked] {
            let mut state = local_card_state();
            state.pin1_status = Some(PinStatus::Remaining(retries(5)));
            state.pin2_status = Some(PinStatus::Locked);
            state.puk_status = Some(status);
            let recovery = Recovery::derive(&state);
            assert_eq!(recovery, Some(Recovery::ResetPin2));
            assert_eq!(Recovery::initial_task_for(&state), Some(PinTask::ResetPin2));
            assert!(PinTask::ResetPin2.available(&state));
            assert!(attempts_below_full(&state).contains(&AttemptsEntry {
                text: "PUK blocked".to_owned(),
                below_floor: true
            }));

            state.pin2_status = Some(PinStatus::Remaining(retries(5)));
            assert_eq!(Recovery::derive(&state), None);
            assert_eq!(Recovery::tasks_for(&state), &PinTask::ALL);
            assert!(PinTask::ResetPin1.available(&state));
        }
    }

    /// The PUK's last try is refused whatever the PINs read, and when no
    /// PIN can be changed the window offers no task.
    #[test]
    fn a_puk_on_its_last_try_offers_no_task() {
        let mut state = local_card_state();
        state.pin2_status = Some(PinStatus::Locked);
        state.puk_status = Some(PukStatus::Remaining(retries(1)));
        assert_eq!(Recovery::derive(&state), Some(Recovery::UseOtherSoftware));
        assert!(Recovery::tasks_for(&state).is_empty());
        assert!(!PinTask::ResetPin2.available(&state));
    }

    #[test]
    fn a_task_is_complete_when_its_entries_fit() {
        let state = local_card_state();
        assert!(PinTask::ChangePin1.complete(&state, ["2719", "3842", "3842"]));
        assert!(!PinTask::ChangePin1.complete(&state, ["2719", "3842", "3843"]));
        assert!(!PinTask::ChangePin1.complete(&state, ["2719", "2719", "2719"]));
        assert!(!PinTask::ChangePin2.complete(&state, ["271946", "3842", "3842"]));
        assert!(PinTask::ResetPin2.complete(&state, ["27194638", "384251", "384251"]));
        assert!(!PinTask::ResetPin2.complete(&state, ["2719", "384251", "384251"]));
        assert!(activation_complete(
            &state,
            "2719463",
            ["3842", "3842"],
            ["384251", "384251"]
        ));
        assert!(!activation_complete(
            &state,
            "27194",
            ["3842", "3842"],
            ["384251", "384251"]
        ));
        assert_eq!(digits_only("27a19 46", 4), "2719");
    }

    #[test]
    fn a_card_listing_no_lengths_takes_the_fineid_bounds() {
        use refineid_lib_core::auth::{
            FINEID_PIN1_MIN_LENGTH, FINEID_PIN2_MIN_LENGTH, PUK_MAX_LENGTH, PUK_MIN_LENGTH,
        };
        let state = local_card_state();
        assert_eq!(
            pin_digits(&state, PinSlot::Pin1),
            Some(FINEID_PIN1_MIN_LENGTH..=PIN_MAX_LENGTH)
        );
        assert_eq!(
            pin_digits(&state, PinSlot::Pin2),
            Some(FINEID_PIN2_MIN_LENGTH..=PIN_MAX_LENGTH)
        );
        assert_eq!(puk_digits(&state), Some(PUK_MIN_LENGTH..=PUK_MAX_LENGTH));
        assert_eq!(
            PinTask::ResetPin1.field_limits(&state),
            [PUK_MAX_LENGTH, PIN_MAX_LENGTH, PIN_MAX_LENGTH]
        );
        assert_eq!(
            activation_field_limits(&state),
            [
                ActivationPinEight::LENGTH,
                PIN_MAX_LENGTH,
                PIN_MAX_LENGTH,
                PIN_MAX_LENGTH,
                PIN_MAX_LENGTH
            ]
        );
    }

    #[test]
    fn signing_takes_any_pin_length_and_the_card_decides() {
        assert_eq!(signing_pin_digits(), PIN_MIN_LENGTH..=PIN_MAX_LENGTH);
    }

    #[test]
    fn a_phone_card_has_no_pin_codes() {
        let mut state = UiState {
            cards: vec![card(CardSource::Phone)],
            selected_card: Some(0),
            pin1_status: Some(PinStatus::Remaining(retries(1))),
            ..UiState::default()
        };
        state.puk_status = Some(PukStatus::Remaining(retries(5)));
        state.pin2_status = Some(PinStatus::Remaining(retries(5)));
        assert_eq!(Recovery::derive(&state), None);
        assert!(attempts_below_full(&state).is_empty());
    }

    #[test]
    fn estonian_card_uses_three_try_limit_and_handles_initial_pin2_change_and_reset() {
        let mut estonian = card(CardSource::Local);
        estonian.report.pin_reference_scheme = PinReferenceScheme::Estonian;
        let limit = PinReferenceScheme::Estonian.pin_retry_limit();
        let mut state = UiState {
            reader: ReaderPresence::Card,
            has_local_card: true,
            cards: vec![estonian],
            selected_card: Some(0),
            selected_card_is_local: true,
            pin1_status: Some(PinStatus::Remaining(retries(limit))),
            pin2_status: Some(PinStatus::Remaining(retries(limit))),
            puk_status: Some(PukStatus::Remaining(retries(limit))),
            pin1_change_available: true,
            pin2_change_available: true,
            pin2_requires_change_before_signing: true,
            signature_supported: false,
            ..UiState::default()
        };
        assert!(
            attempts_below_full(&state).is_empty(),
            "pristine Estonian 3-try counters are full"
        );
        assert!(PinTask::ResetPin1.available(&state));
        assert!(PinTask::ResetPin2.available(&state));
        assert_eq!(Recovery::derive(&state), None);
        assert_eq!(
            WindowContent::derive(&state),
            WindowContent::Pin2ChangeRequired
        );
        assert_eq!(pin_codes_button_tone(&state), PinCodesButtonTone::Warning);
        assert_eq!(
            pin_codes_button_description(&state),
            CHANGE_PIN2_BEFORE_SIGNING
        );
        assert!(opens_pin_codes_automatically(&state));
        assert_eq!(
            Recovery::initial_task_for(&state),
            Some(PinTask::ChangePin2)
        );

        // Two tries left on a 3-try Estonian card is still above the 1-try floor.
        state.pin1_status = Some(PinStatus::Remaining(retries(limit - 1)));
        assert_eq!(Recovery::derive(&state), None);
        assert_eq!(
            attempts_below_full(&state),
            vec![AttemptsEntry {
                text: format!("Basic PIN 1 {}/{limit}", limit - 1),
                below_floor: false,
            }]
        );

        // One try left with unchanged DF 2F == 00 prioritizes critical
        // recovery over the "Change PIN 2" notice, because Change PIN 2 is
        // floor-refused and only Reset PIN 2 (or other software when PUK is
        // also on its last try) applies.
        state.pin2_status = Some(PinStatus::Remaining(retries(1)));
        state.pin2_change_available = false;
        state.signature_supported = true;
        state.card_serial = Some(refineid_lib_core::identity::TokenSerial::new(
            "454532303235".to_owned(),
        ));
        state.pdf_documents = vec!["/documents/report.pdf".into()];
        assert!(!can_sign(&state));
        assert_eq!(Recovery::derive(&state), Some(Recovery::ResetPin2));
        assert_eq!(WindowContent::derive(&state), WindowContent::Documents);
        assert_eq!(pin_codes_button_tone(&state), PinCodesButtonTone::Critical);
        assert_eq!(Recovery::initial_task_for(&state), Some(PinTask::ResetPin2));

        // With PUK also on its last try and PIN 2 at 1 try (and PIN 1 unable
        // to change), only other software applies; neither "Change PIN 2" nor
        // any PIN task is offered.
        state.pin1_change_available = false;
        state.puk_status = Some(PukStatus::Remaining(retries(1)));
        assert_eq!(Recovery::derive(&state), Some(Recovery::UseOtherSoftware));
        assert_eq!(WindowContent::derive(&state), WindowContent::Documents);
        assert_eq!(Recovery::initial_task_for(&state), None);

        // With PUK on its last try while EstEID PIN 2 is still healthy at 3
        // tries and unchanged (DF 2F == 00), PUK resets stay hidden and the
        // red PUK warning stands, while the main window still explains why
        // signing is blocked (`Pin2ChangeRequired`) and Change PIN 2 remains
        // available so the holder can still remediate initial PIN 2 without
        // touching the PUK.
        state.pin2_status = Some(PinStatus::Remaining(retries(limit)));
        state.pin2_change_available = true;
        state.pin1_change_available = true;
        state.puk_status = Some(PukStatus::Remaining(retries(1)));
        assert_eq!(Recovery::derive(&state), Some(Recovery::UseOtherSoftware));
        assert_eq!(
            WindowContent::derive(&state),
            WindowContent::Pin2ChangeRequired
        );
        assert_eq!(
            Recovery::tasks_for(&state),
            &[PinTask::ChangePin1, PinTask::ChangePin2]
        );
        assert_eq!(
            Recovery::initial_task_for(&state),
            Some(PinTask::ChangePin2)
        );

        // When neither PIN can be changed (e.g. PIN 2 is also on its last try
        // and PIN 1 cannot be changed), no PIN task is offered under
        // UseOtherSoftware.
        state.pin1_change_available = false;
        state.pin2_change_available = false;
        assert!(Recovery::tasks_for(&state).is_empty());
        assert_eq!(Recovery::initial_task_for(&state), None);

        // Local signing stays disabled if EF.TokenInfo gave no card serial
        // (avoids enabling Sign when the modal cannot bind a card), and
        // `local_card_identity_key` returns `None` rather than colliding on ATR.
        state.pin2_status = Some(PinStatus::Remaining(retries(limit)));
        state.puk_status = Some(PukStatus::Remaining(retries(limit)));
        state.pin2_requires_change_before_signing = false;
        assert!(can_sign(&state));
        state.card_serial = None;
        assert!(!can_sign(&state));
        let mut serial_less = card(CardSource::Local);
        serial_less.report.token_info.serial_number_hex = None;
        state.cards = vec![serial_less];
        state.selected_card = Some(0);
        assert_eq!(local_card_identity_key(&state), None);
    }

    #[test]
    fn modal_pin2_validation_respects_card_scheme_and_declared_lengths() {
        // Estonian card accepts 5-digit PIN 2 and rejects 4 digits.
        let mut estonian = card(CardSource::Local);
        estonian.report.pin_reference_scheme = PinReferenceScheme::Estonian;
        let estonian_state = UiState {
            reader: ReaderPresence::Card,
            has_local_card: true,
            selected_card_is_local: true,
            cards: vec![estonian],
            selected_card: Some(0),
            ..UiState::default()
        };
        assert!(!pin2_entry_complete(&estonian_state, "1234"));
        assert!(pin2_entry_complete(&estonian_state, "12345"));
        assert_eq!(signing_pin_max_length(&estonian_state), PIN_MAX_LENGTH);

        // Citizen card without EF.AOD requires at least 6 digits.
        let citizen_state = local_card_state();
        assert!(!pin2_entry_complete(&citizen_state, "12345"));
        assert!(pin2_entry_complete(&citizen_state, "123456"));

        // Explicit card-declared `pin_lengths` take precedence over the card's
        // scheme fallback (here enforcing a 6-digit minimum over an Estonian card).
        let mut overridden = estonian_state;
        overridden.pin_lengths = Some(CardPinLengths::not_listed(PinReferenceScheme::Citizen));
        assert!(!pin2_entry_complete(&overridden, "12345"));
        assert!(pin2_entry_complete(&overridden, "123456"));

        // Blocked / zero-attempt PINs are never offered as changeable, and
        // `initial_task_for` never opens on a disabled Change PIN 2 tab.
        const SAFE_RETRIES: u8 = 2;
        let est_card = &overridden.cards[0];
        assert!(!est_card.pin_change_available(PinSlot::Pin1, Some(&PinStatus::Locked)));
        assert!(
            !est_card.pin_change_available(PinSlot::Pin2, Some(&PinStatus::Remaining(retries(0))))
        );
        assert!(
            !est_card.pin_change_available(PinSlot::Pin2, Some(&PinStatus::Remaining(retries(1))))
        );
        assert!(est_card.pin_change_available(
            PinSlot::Pin2,
            Some(&PinStatus::Remaining(retries(SAFE_RETRIES)))
        ));

        let mut unchangeable_pin2 = local_card_state();
        unchangeable_pin2.pin2_requires_change_before_signing = true;
        unchangeable_pin2.pin1_change_available = true;
        unchangeable_pin2.pin2_change_available = false;
        assert_eq!(
            Recovery::initial_task_for(&unchangeable_pin2),
            Some(PinTask::ChangePin1)
        );
        unchangeable_pin2.pin1_change_available = false;
        assert_eq!(Recovery::initial_task_for(&unchangeable_pin2), None);
    }
}
