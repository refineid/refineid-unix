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

//! A synthetic reader backend and card for flow tests.
//!
//! The card answers by instruction byte, not by a fixed script, so a
//! flow test states the card's state (PIN counter, certificate) and
//! not the exact APDU sequence the flow sends.

use refineid_lib_core::apdu::iso7816::{ReadBinary, SelectByAidNoFci};
use refineid_lib_core::apdu::status_word::{PinRetries, StatusWord};
use refineid_lib_core::atr::{Atr, AtrError, MINIMAL_DIRECT_ATR};
use refineid_lib_core::auth::{PinReferenceScheme, PinSlot, VERIFY_INS};
use refineid_lib_core::backend::{ReaderAccessCap, ReaderBackend, ReaderId, ReaderInfo};
use refineid_lib_core::sign::RSA_3072_SIG_BYTES;
use refineid_lib_core::sign::commands::{MSE_INS, PSO_INS};
use refineid_lib_core::transport::{CardTransport, CommandApdu, ResponseApdu, TransportOutcome};
use refineid_lib_pcsc::PcscError;

use crate::card_sign::CardReset;

/// Synthetic reader name (AGENTS.md RULE #3).
pub(crate) const SYNTHETIC_READER: &str = "Synthetic Card Reader";

/// Offset of INS in a command APDU (ISO 7816-4 s5.1).
const INS_INDEX: usize = 1;
/// Offset of P1 in a command APDU (ISO 7816-4 s5.1).
const P1_INDEX: usize = 2;
/// Offset of P2 in a command APDU (ISO 7816-4 s5.1).
const P2_INDEX: usize = 3;
/// Length of the CLA INS P1 P2 header (ISO 7816-4 s5.1).
const HEADER_LEN: usize = 4;
/// Length of the counter-only VERIFY: the header and `Lc=00`, no PIN
/// (FINEID S1 v4.2 s3.5.1.1).
const PROBE_LEN: usize = HEADER_LEN + 1;
/// Fill byte of the card's synthetic PSO answers.
const ANSWER_FILL: u8 = b'S';
/// A PIN counter the retry floor serves (five through two tries).
pub(crate) const TRIES_SERVED: u8 = 5;
/// A PIN counter the retry floor refuses (one or no tries).
pub(crate) const TRIES_BELOW_FLOOR: u8 = 1;
/// ISO 7816-4 GET DATA instruction byte for PIN container records.
const GET_DATA_INS: u8 = 0xCB;
/// Exact EstEID 2025 PIN 2 `GET DATA` query (`00 CB 00 FF 05 A0 03 83 01 82 00`).
const ESTONIAN_PIN2_GET_DATA_APDU: &[u8] = &[
    0x00,
    GET_DATA_INS,
    0x00,
    0xFF,
    0x05,
    0xA0,
    0x03,
    0x83,
    0x01,
    refineid_lib_core::auth::PIN2_REFERENCE_ESTONIAN,
    0x00,
];
/// First byte of the two-byte `DF 2F` PIN-changed TLV tag.
const PIN_CHANGED_TAG_HI: u8 = 0xDF;
/// Second byte of the two-byte `DF 2F` PIN-changed TLV tag.
const PIN_CHANGED_TAG_LO: u8 = 0x2F;
/// Length of the one-byte `DF 2F` PIN-changed value.
const PIN_CHANGED_LEN: u8 = 0x01;
/// `DF 2F` value indicating an unchanged initial PIN.
const PIN_UNCHANGED_FLAG: u8 = 0x00;
/// `DF 2F` value indicating a changed PIN.
const PIN_CHANGED_FLAG: u8 = 0x01;
/// The certificate the card holds in every slot: the public DVV root,
/// a real certificate standing in for the card's own.
pub(crate) const CERTIFICATE: &[u8] = include_bytes!("../test-vectors/dvv-gov-root-ca-g3-rsa.der");
/// An alternate certificate standing in for a second card.
pub(crate) const ALT_CERTIFICATE: &[u8] =
    include_bytes!("../test-vectors/dvv-gov-root-ca-g3-ecc.der");

/// Synthetic EF.TokenInfo with serial "CARD-A":
/// 30 0b 02 01 00 04 06 43 41 52 44 2d 41
pub(crate) const TOKEN_INFO_A: &[u8] = &[
    0x30, 0x0b, 0x02, 0x01, 0x00, 0x04, 0x06, b'C', b'A', b'R', b'D', b'-', b'A',
];

/// Synthetic EF.TokenInfo with serial "CARD-B":
/// 30 0b 02 01 00 04 06 43 41 52 44 2d 42
pub(crate) const TOKEN_INFO_B: &[u8] = &[
    0x30, 0x0b, 0x02, 0x01, 0x00, 0x04, 0x06, b'C', b'A', b'R', b'D', b'-', b'B',
];

/// Discovered EstEID authentication key reference (distinct from fixed defaults).
pub(crate) const ESTONIAN_DISCOVERED_AUTH_KEY_REF: u8 = 0x81;
/// Discovered EstEID qualified-signature key reference (distinct from fixed defaults).
pub(crate) const ESTONIAN_DISCOVERED_SIGN_KEY_REF: u8 = 0x9F;

/// Length of a two-byte ISO 7816 file identifier.
const FID_LEN: usize = 2;
/// FID of `EF.TokenInfo` (`5032`).
const FID_TOKEN_INFO: [u8; FID_LEN] = [0x50, 0x32];
/// FID of `EF.ODF` (`5031`).
const FID_ODF: [u8; FID_LEN] = [0x50, 0x31];
/// FID of `EF.PrKDF` (`6002`).
const FID_PRKDF: [u8; FID_LEN] = [0x60, 0x02];
/// FID of `EF.AOD` (`6003`).
const FID_AOD: [u8; FID_LEN] = [0x60, 0x03];
/// FID of `EF.CDF` (`6004`).
const FID_CDF: [u8; FID_LEN] = [0x60, 0x04];
/// MF file identifier (`3F00`).
const FID_MF: [u8; FID_LEN] = [0x3F, 0x00];
/// EstEID authentication directory FID (`ADF1`).
const FID_ADF1: [u8; FID_LEN] = [0xAD, 0xF1];
/// EstEID signature directory FID (`ADF2`).
const FID_ADF2: [u8; FID_LEN] = [0xAD, 0xF2];
/// EstEID authentication certificate FID (`3401`).
const FID_ESTONIAN_AUTH_CERT: [u8; FID_LEN] = [0x34, 0x01];
/// EstEID qualified-signature certificate FID (`341F`).
const FID_ESTONIAN_SIGN_CERT: [u8; FID_LEN] = [0x34, 0x1F];
/// SELECT P1 for absolute path (`08`).
const SELECT_P1_ABS_PATH: u8 = 0x08;
/// SELECT P1 for MF / FID (`00`).
const SELECT_P1_MF_OR_FID: u8 = 0x00;
/// Offset of Lc in a Case 3 SELECT APDU.
const SELECT_LC_INDEX: usize = 4;
/// Offset of data in a Case 3 APDU.
const APDU_DATA_INDEX: usize = 5;
/// MSE:SET key-reference tag (`84`).
const MSE_KEY_REF_TAG: u8 = 0x84;
/// Length of a one-byte MSE:SET key-reference value.
const MSE_KEY_REF_LEN: u8 = 0x01;
/// ASN.1 SEQUENCE tag (`30`).
const TAG_SEQUENCE: u8 = 0x30;
/// ASN.1 OCTET STRING tag (`04`).
const TAG_OCTET_STRING: u8 = 0x04;
/// ASN.1 INTEGER tag (`02`).
const TAG_INTEGER: u8 = 0x02;
/// ASN.1 BIT STRING tag (`03`).
const TAG_BIT_STRING: u8 = 0x03;
/// ASN.1 ENUMERATED tag (`0A`).
const TAG_ENUMERATED: u8 = 0x0A;
/// ASN.1 context-specific constructed `[0]` (`A0`).
const TAG_CTX_CONSTRUCTED_0: u8 = 0xA0;
/// ASN.1 context-specific constructed `[1]` (`A1`).
const TAG_CTX_CONSTRUCTED_1: u8 = 0xA1;
/// ASN.1 context-specific constructed `[4]` for EF.ODF certificates (`A4`).
const TAG_ODF_CERTS: u8 = 0xA4;
/// ASN.1 context-specific constructed `[8]` for EF.ODF auth objects (`A8`).
const TAG_ODF_AUTH: u8 = 0xA8;
/// ASN.1 context-specific primitive `[0]` (`80`).
const TAG_CTX_PRIMITIVE_0: u8 = 0x80;
/// PKCS#15 `ascii-numeric` pinType value.
const PIN_TYPE_ASCII_NUMERIC: u8 = 0x01;
/// Unused bits for one-byte `KeyUsageFlags` with `sign` (bit 2).
const USAGE_SIGN_UNUSED: u8 = 0x05;
/// Byte 0 for `KeyUsageFlags` with `sign` (bit 2).
const USAGE_SIGN_BYTE: u8 = 0x20;
/// Unused bits for two-byte `KeyUsageFlags` with `nonRepudiation` (bit 9).
const USAGE_NON_REPUDIATION_UNUSED: u8 = 0x06;
/// Byte 0 (zero) for `KeyUsageFlags` with only `nonRepudiation`.
const USAGE_NON_REPUDIATION_B0: u8 = 0x00;
/// Byte 1 for `KeyUsageFlags` with `nonRepudiation` (bit 9).
const USAGE_NON_REPUDIATION_B1: u8 = 0x40;
/// Positive DER INTEGER sign-extension pad byte.
const DER_POS_INT_PAD: u8 = 0x00;
/// Empty PIN flags bit-string unused-bit count.
const PIN_FLAGS_UNUSED: u8 = 0x00;
/// Empty PIN flags bit-string byte.
const PIN_FLAGS_NONE: u8 = 0x00;
/// EstEID PIN 1 minimum length (`4`).
const EST_PIN1_MIN: u8 = 4;
/// EstEID PIN 2 minimum length (`5`).
const EST_PIN2_MIN: u8 = 5;
/// EstEID stored/max PIN length (`12`).
const EST_PIN_MAX: u8 = 12;
/// Auth object / key / cert shared PKCS#15 identifier (`01`).
const AUTH_OBJ_ID: [u8; 1] = [0x01];
/// Qualified sign object / key / cert shared PKCS#15 identifier (`02`).
const SIGN_OBJ_ID: [u8; 1] = [0x02];
/// Short DER TLV header overhead (`tag` + `length`).
const SHORT_TLV_OVERHEAD: usize = 2;
/// Sentinel value for unset MSE key reference.
const UNSET_KEY_REF: u8 = 0x00;
/// Status word returned when an MF selection violates a PACE secure channel.
const PACE_CHANNEL_LOST_SW: u16 = 0x6999;
/// High tag byte of the leading EstEID PIN-counter TLV (`DF 21`).
const TAG_PIN_COUNTER_HI: u8 = 0xDF;
/// Low tag byte of the leading EstEID PIN-counter TLV (`DF 21`).
const TAG_PIN_COUNTER_LO: u8 = 0x21;
/// Payload length of the leading EstEID PIN-counter TLV (`4`).
const PIN_COUNTER_TLV_LEN: u8 = 0x04;
/// EstEID PIN-counter byte indicating an unlimited usage counter (`FF`).
const PIN_COUNTER_UNLIMITED: u8 = 0xFF;
/// EstEID PIN-counter unblock-allowance byte (`A5`).
const PIN_COUNTER_UNBLOCK: u8 = 0xA5;
/// EstEID PIN-counter method reference for Signature PIN 2 (`82`).
const PIN_COUNTER_PIN2_METHOD: u8 = 0x82;
/// DER short-form maximum single-byte length (`127`).
const DER_SHORT_LEN_MAX: usize = 0x7F;
/// DER long-form single-byte length prefix (`81`).
const DER_LONG_LEN_1: u8 = 0x81;
/// DER long-form two-byte length prefix (`82`).
const DER_LONG_LEN_2: u8 = 0x82;
/// Full `P1=08` EstEID auth cert path below MF (`ADF1/3401`).
const ESTONIAN_AUTH_CERT_PATH: [u8; FID_LEN + FID_LEN] = [
    FID_ADF1[0],
    FID_ADF1[1],
    FID_ESTONIAN_AUTH_CERT[0],
    FID_ESTONIAN_AUTH_CERT[1],
];
/// Full `P1=08` EstEID sign cert path below MF (`ADF2/341F`).
const ESTONIAN_SIGN_CERT_PATH: [u8; FID_LEN + FID_LEN] = [
    FID_ADF2[0],
    FID_ADF2[1],
    FID_ESTONIAN_SIGN_CERT[0],
    FID_ESTONIAN_SIGN_CERT[1],
];

fn ber_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len().saturating_add(SHORT_TLV_OVERHEAD + FID_LEN));
    out.push(tag);
    if value.len() <= DER_SHORT_LEN_MAX {
        if let Ok(len) = u8::try_from(value.len()) {
            out.push(len);
        }
    } else if let Ok(len) = u8::try_from(value.len()) {
        out.push(DER_LONG_LEN_1);
        out.push(len);
    } else if let Ok(len) = u16::try_from(value.len()) {
        out.push(DER_LONG_LEN_2);
        out.extend_from_slice(&len.to_be_bytes());
    } else {
        unreachable!("synthetic DER fixture payload exceeds u16::MAX");
    }
    out.extend_from_slice(value);
    out
}

fn estonian_ef_odf() -> Vec<u8> {
    let entry = |tag: u8, fid: [u8; FID_LEN]| {
        ber_tlv(
            tag,
            &ber_tlv(TAG_SEQUENCE, &ber_tlv(TAG_OCTET_STRING, &fid)),
        )
    };
    let mut out = entry(TAG_CTX_CONSTRUCTED_0, FID_PRKDF);
    out.extend_from_slice(&entry(TAG_ODF_AUTH, FID_AOD));
    out.extend_from_slice(&entry(TAG_ODF_CERTS, FID_CDF));
    out
}

fn estonian_ef_cdf() -> Vec<u8> {
    let entry = |id: &[u8], df: [u8; FID_LEN], ef: [u8; FID_LEN]| {
        let mut path = Vec::new();
        path.extend_from_slice(&FID_MF);
        path.extend_from_slice(&df);
        path.extend_from_slice(&ef);
        let mut body = ber_tlv(TAG_SEQUENCE, &[]);
        body.extend_from_slice(&ber_tlv(TAG_SEQUENCE, &ber_tlv(TAG_OCTET_STRING, id)));
        body.extend_from_slice(&ber_tlv(
            TAG_CTX_CONSTRUCTED_1,
            &ber_tlv(
                TAG_SEQUENCE,
                &ber_tlv(TAG_SEQUENCE, &ber_tlv(TAG_OCTET_STRING, &path)),
            ),
        ));
        ber_tlv(TAG_SEQUENCE, &body)
    };
    let mut out = entry(&AUTH_OBJ_ID, FID_ADF1, FID_ESTONIAN_AUTH_CERT);
    out.extend_from_slice(&entry(&SIGN_OBJ_ID, FID_ADF2, FID_ESTONIAN_SIGN_CERT));
    out
}

fn estonian_ef_prkdf() -> Vec<u8> {
    let entry = |id: &[u8], usage: &[u8], key_ref: u8| {
        let mut attrs = ber_tlv(TAG_OCTET_STRING, id);
        attrs.extend_from_slice(&ber_tlv(TAG_BIT_STRING, usage));
        attrs.extend_from_slice(&ber_tlv(TAG_INTEGER, &[DER_POS_INT_PAD, key_ref]));
        let mut body = ber_tlv(TAG_SEQUENCE, &ber_tlv(TAG_OCTET_STRING, id));
        body.extend_from_slice(&ber_tlv(TAG_SEQUENCE, &attrs));
        body.extend_from_slice(&ber_tlv(
            TAG_CTX_CONSTRUCTED_1,
            &ber_tlv(
                TAG_SEQUENCE,
                &ber_tlv(TAG_SEQUENCE, &ber_tlv(TAG_OCTET_STRING, &[])),
            ),
        ));
        ber_tlv(TAG_CTX_CONSTRUCTED_0, &body)
    };
    let mut out = entry(
        &AUTH_OBJ_ID,
        &[USAGE_SIGN_UNUSED, USAGE_SIGN_BYTE],
        ESTONIAN_DISCOVERED_AUTH_KEY_REF,
    );
    out.extend_from_slice(&entry(
        &SIGN_OBJ_ID,
        &[
            USAGE_NON_REPUDIATION_UNUSED,
            USAGE_NON_REPUDIATION_B0,
            USAGE_NON_REPUDIATION_B1,
        ],
        ESTONIAN_DISCOVERED_SIGN_KEY_REF,
    ));
    out
}

fn estonian_ef_aod() -> Vec<u8> {
    let entry = |id: &[u8], min_len: u8, pin_ref: u8| {
        let mut attrs = ber_tlv(TAG_BIT_STRING, &[PIN_FLAGS_UNUSED, PIN_FLAGS_NONE]);
        attrs.extend_from_slice(&ber_tlv(TAG_ENUMERATED, &[PIN_TYPE_ASCII_NUMERIC]));
        attrs.extend_from_slice(&ber_tlv(TAG_INTEGER, &[min_len]));
        attrs.extend_from_slice(&ber_tlv(TAG_INTEGER, &[EST_PIN_MAX]));
        attrs.extend_from_slice(&ber_tlv(TAG_INTEGER, &[EST_PIN_MAX]));
        attrs.extend_from_slice(&ber_tlv(TAG_CTX_PRIMITIVE_0, &[pin_ref]));
        let mut body = ber_tlv(TAG_SEQUENCE, &[]);
        body.extend_from_slice(&ber_tlv(TAG_SEQUENCE, &ber_tlv(TAG_OCTET_STRING, id)));
        body.extend_from_slice(&ber_tlv(
            TAG_CTX_CONSTRUCTED_1,
            &ber_tlv(TAG_SEQUENCE, &attrs),
        ));
        ber_tlv(TAG_SEQUENCE, &body)
    };
    let mut out = entry(
        &AUTH_OBJ_ID,
        EST_PIN1_MIN,
        PinReferenceScheme::Estonian.reference(PinSlot::Pin1),
    );
    out.extend_from_slice(&entry(
        &SIGN_OBJ_ID,
        EST_PIN2_MIN,
        PinReferenceScheme::Estonian.reference(PinSlot::Pin2),
    ));
    out
}

/// The currently selected file on the card.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SelectedFile {
    Certificate,
    AuthCertificate,
    SignCertificate,
    TokenInfo,
    Odf,
    Cdf,
    PrKdf,
    Aod,
}

/// The card state a flow test sets up.
#[derive(Debug, Clone)]
pub(crate) struct SyntheticCard {
    /// What a counter-only VERIFY reports.
    pub(crate) pin_tries: PinRetries,
    /// Credential reference numbering the synthetic card answers to.
    pub(crate) scheme: PinReferenceScheme,
    /// The DER every certificate READ BINARY serves.
    pub(crate) certificate: &'static [u8],
    /// The DER EF.TokenInfo READ BINARY serves.
    pub(crate) token_info: Option<&'static [u8]>,
    /// The currently selected file.
    pub(crate) selected_file: SelectedFile,
    /// Whether to reject PIN verification attempts.
    pub(crate) reject_pin: bool,
    /// Optional `DF 2F` PIN-2 changed flag returned by `GET DATA` on Estonian cards.
    pub(crate) pin2_changed: Option<bool>,
    /// Reject `SELECT MF` to verify PACE-safe command sequences.
    pub(crate) forbid_mf_select: bool,
    /// Count of credential VERIFY (non-probe) and MSE/PSO APDUs observed.
    pub(crate) credential_or_sign_apdus: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    /// Last key reference byte sent in an `MSE:SET` command (`0` if none).
    pub(crate) last_mse_key_ref: std::sync::Arc<std::sync::atomic::AtomicU8>,
}

impl SyntheticCard {
    /// A card holding [`CERTIFICATE`] whose PIN counter reports `tries`.
    ///
    /// # Errors
    /// `tries` is not a counter value.
    pub(crate) fn with_tries(tries: u8) -> Result<Self, &'static str> {
        Ok(Self {
            pin_tries: PinRetries::from_nibble(tries).ok_or("not a counter value")?,
            scheme: PinReferenceScheme::Citizen,
            certificate: CERTIFICATE,
            token_info: Some(TOKEN_INFO_A),
            selected_file: SelectedFile::Certificate,
            reject_pin: false,
            pin2_changed: None,
            forbid_mf_select: false,
            credential_or_sign_apdus: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            last_mse_key_ref: std::sync::Arc::new(std::sync::atomic::AtomicU8::new(UNSET_KEY_REF)),
        })
    }

    /// An Estonian eID synthetic card serving ISO/IEC 7816-15 directory files
    /// (`EF.ODF` -> `EF.CDF`, `EF.PrKDF`, `EF.AOD`), distinct Auth/Qualified
    /// certificates and key references, and EstEID PIN/GET DATA (`DF 2F`) probes.
    ///
    /// # Errors
    /// `tries` is not a counter value.
    pub(crate) fn estonian(tries: u8) -> Result<Self, &'static str> {
        Ok(Self {
            pin_tries: PinRetries::from_nibble(tries).ok_or("not a counter value")?,
            scheme: PinReferenceScheme::Estonian,
            certificate: CERTIFICATE,
            token_info: Some(TOKEN_INFO_A),
            selected_file: SelectedFile::Certificate,
            reject_pin: false,
            pin2_changed: Some(false),
            forbid_mf_select: false,
            credential_or_sign_apdus: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            last_mse_key_ref: std::sync::Arc::new(std::sync::atomic::AtomicU8::new(UNSET_KEY_REF)),
        })
    }

    /// A card that rejects full PIN verification attempts with `tries` retries remaining.
    pub(crate) fn with_wrong_pin(tries: u8) -> Result<Self, &'static str> {
        Ok(Self {
            pin_tries: PinRetries::from_nibble(tries).ok_or("not a counter value")?,
            scheme: PinReferenceScheme::Citizen,
            certificate: CERTIFICATE,
            token_info: Some(TOKEN_INFO_A),
            selected_file: SelectedFile::Certificate,
            reject_pin: true,
            pin2_changed: None,
            forbid_mf_select: false,
            credential_or_sign_apdus: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            last_mse_key_ref: std::sync::Arc::new(std::sync::atomic::AtomicU8::new(UNSET_KEY_REF)),
        })
    }

    /// A second distinct card holding [`ALT_CERTIFICATE`] and serial "CARD-B".
    ///
    /// # Errors
    /// `tries` is not a counter value.
    pub(crate) fn card_b(tries: u8) -> Result<Self, &'static str> {
        Ok(Self {
            pin_tries: PinRetries::from_nibble(tries).ok_or("not a counter value")?,
            scheme: PinReferenceScheme::Citizen,
            certificate: ALT_CERTIFICATE,
            token_info: Some(TOKEN_INFO_B),
            selected_file: SelectedFile::Certificate,
            reject_pin: false,
            pin2_changed: None,
            forbid_mf_select: false,
            credential_or_sign_apdus: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            last_mse_key_ref: std::sync::Arc::new(std::sync::atomic::AtomicU8::new(UNSET_KEY_REF)),
        })
    }

    /// Number of credential VERIFY or signing (MSE/PSO) APDUs received.
    pub(crate) fn credential_or_sign_apdu_count(&self) -> usize {
        self.credential_or_sign_apdus
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Last key reference byte sent in `MSE:SET` (`0` if none observed).
    pub(crate) fn last_mse_key_ref(&self) -> u8 {
        self.last_mse_key_ref
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    fn answer(&mut self, apdu: &[u8]) -> ResponseApdu {
        let ins = apdu.get(INS_INDEX).copied();
        if ins == Some(VERIFY_INS) {
            const EMPTY_LC: u8 = 0x00;
            let is_probe = apdu.len() == HEADER_LEN
                || (apdu.len() == PROBE_LEN && apdu.get(HEADER_LEN) == Some(&EMPTY_LC));
            if !is_probe {
                self.credential_or_sign_apdus
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
            if self.scheme == PinReferenceScheme::Estonian {
                let p2 = apdu.get(P2_INDEX).copied();
                let allowed = p2 == Some(PinReferenceScheme::Estonian.reference(PinSlot::Pin1))
                    || p2 == Some(PinReferenceScheme::Estonian.reference(PinSlot::Pin2))
                    || p2 == Some(PinReferenceScheme::Estonian.puk_reference());
                if !allowed {
                    return respond(Vec::new(), StatusWord::ReferenceDataNotFound);
                }
            }
            return if is_probe || self.reject_pin {
                respond(
                    Vec::new(),
                    StatusWord::PinIncorrect {
                        retries: self.pin_tries,
                    },
                )
            } else {
                respond(Vec::new(), StatusWord::Success)
            };
        }
        if ins == Some(GET_DATA_INS) && self.scheme == PinReferenceScheme::Estonian {
            if apdu != ESTONIAN_PIN2_GET_DATA_APDU {
                return respond(Vec::new(), StatusWord::WrongParametersP1P2);
            }
            if let Some(changed) = self.pin2_changed {
                let flag = if changed {
                    PIN_CHANGED_FLAG
                } else {
                    PIN_UNCHANGED_FLAG
                };
                return respond(
                    vec![
                        TAG_PIN_COUNTER_HI,
                        TAG_PIN_COUNTER_LO,
                        PIN_COUNTER_TLV_LEN,
                        self.pin_tries.get(),
                        PIN_COUNTER_UNLIMITED,
                        PIN_COUNTER_UNBLOCK,
                        PIN_COUNTER_PIN2_METHOD,
                        PIN_CHANGED_TAG_HI,
                        PIN_CHANGED_TAG_LO,
                        PIN_CHANGED_LEN,
                        flag,
                    ],
                    StatusWord::Success,
                );
            }
            return respond(Vec::new(), StatusWord::ReferenceDataNotFound);
        }
        if ins == Some(ReadBinary::INS) {
            return self.read_binary(apdu);
        }
        if ins == Some(PSO_INS) {
            self.credential_or_sign_apdus
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            return respond(vec![ANSWER_FILL; RSA_3072_SIG_BYTES], StatusWord::Success);
        }
        if ins == Some(SelectByAidNoFci::INS) {
            let p1 = apdu.get(P1_INDEX).copied();
            let data_len = usize::from(apdu.get(SELECT_LC_INDEX).copied().unwrap_or(0));
            let data = apdu
                .get(APDU_DATA_INDEX..APDU_DATA_INDEX.saturating_add(data_len))
                .unwrap_or(&[]);
            if self.forbid_mf_select
                && (data.starts_with(&FID_MF)
                    || (p1 == Some(SELECT_P1_MF_OR_FID) && data.is_empty()))
            {
                return respond(Vec::new(), StatusWord::from_u16(PACE_CHANNEL_LOST_SW));
            }
            if data == FID_TOKEN_INFO {
                self.selected_file = SelectedFile::TokenInfo;
            } else if self.scheme == PinReferenceScheme::Estonian && data == FID_ODF {
                self.selected_file = SelectedFile::Odf;
            } else if self.scheme == PinReferenceScheme::Estonian && data == FID_CDF {
                self.selected_file = SelectedFile::Cdf;
            } else if self.scheme == PinReferenceScheme::Estonian && data == FID_PRKDF {
                self.selected_file = SelectedFile::PrKdf;
            } else if self.scheme == PinReferenceScheme::Estonian && data == FID_AOD {
                self.selected_file = SelectedFile::Aod;
            } else if self.scheme == PinReferenceScheme::Estonian && p1 == Some(SELECT_P1_ABS_PATH)
            {
                if data == ESTONIAN_AUTH_CERT_PATH {
                    self.selected_file = SelectedFile::AuthCertificate;
                } else if data == ESTONIAN_SIGN_CERT_PATH {
                    self.selected_file = SelectedFile::SignCertificate;
                } else {
                    return respond(Vec::new(), StatusWord::FileNotFound);
                }
            } else {
                self.selected_file = SelectedFile::Certificate;
            }
            return respond(Vec::new(), StatusWord::Success);
        }
        if ins == Some(MSE_INS) {
            self.credential_or_sign_apdus
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.last_mse_key_ref
                .store(UNSET_KEY_REF, std::sync::atomic::Ordering::SeqCst);
            let data_len = usize::from(apdu.get(SELECT_LC_INDEX).copied().unwrap_or(0));
            let data = apdu
                .get(APDU_DATA_INDEX..APDU_DATA_INDEX.saturating_add(data_len))
                .unwrap_or(&[]);
            let mut offset = 0usize;
            while let (Some(&tag), Some(&len)) = (data.get(offset), data.get(offset + 1)) {
                let value_start = offset.saturating_add(SHORT_TLV_OVERHEAD);
                let value_end = value_start.saturating_add(usize::from(len));
                if value_end > data.len() {
                    break;
                }
                if tag == MSE_KEY_REF_TAG
                    && len == MSE_KEY_REF_LEN
                    && let Some(&key_ref) = data.get(value_start)
                {
                    self.last_mse_key_ref
                        .store(key_ref, std::sync::atomic::Ordering::SeqCst);
                }
                offset = value_end;
            }
            return respond(Vec::new(), StatusWord::Success);
        }
        respond(Vec::new(), StatusWord::FileNotFound)
    }

    fn read_binary(&self, apdu: &[u8]) -> ResponseApdu {
        let (Some(&high), Some(&low), Some(&le)) =
            (apdu.get(P1_INDEX), apdu.get(P2_INDEX), apdu.last())
        else {
            return respond(Vec::new(), StatusWord::FileNotFound);
        };
        let owned;
        let (data, confirm_eof): (&[u8], bool) = match self.selected_file {
            SelectedFile::TokenInfo => (self.token_info.unwrap_or(&[]), false),
            SelectedFile::Certificate | SelectedFile::SignCertificate => (self.certificate, false),
            SelectedFile::AuthCertificate => (ALT_CERTIFICATE, false),
            SelectedFile::Odf => {
                owned = estonian_ef_odf();
                (&owned, true)
            }
            SelectedFile::Cdf => {
                owned = estonian_ef_cdf();
                (&owned, true)
            }
            SelectedFile::PrKdf => {
                owned = estonian_ef_prkdf();
                (&owned, true)
            }
            SelectedFile::Aod => {
                owned = estonian_ef_aod();
                (&owned, true)
            }
        };
        let offset = usize::from(u16::from_be_bytes([high, low]));
        let requested = if le == 0 {
            usize::from(u8::MAX) + 1
        } else {
            usize::from(le)
        };
        let end = offset.saturating_add(requested).min(data.len());
        let body = data.get(offset..end).map_or_else(Vec::new, <[u8]>::to_vec);
        let sw = if confirm_eof && end >= data.len() {
            StatusWord::EndOfFile
        } else {
            StatusWord::Success
        };
        respond(body, sw)
    }
}

fn respond(body: Vec<u8>, status: StatusWord) -> ResponseApdu {
    let [sw1, sw2] = status.as_u16().to_be_bytes();
    ResponseApdu { body, sw1, sw2 }
}

impl CardTransport for SyntheticCard {
    type Error = String;

    fn transmit_outcome(&mut self, apdu: &CommandApdu) -> Result<TransportOutcome, Self::Error> {
        Ok(TransportOutcome::Response(self.answer(apdu.as_bytes())))
    }

    fn atr(&self) -> Result<Atr, AtrError> {
        Atr::new(MINIMAL_DIRECT_ATR)
    }
}

impl CardReset for SyntheticCard {
    fn reset_card(&mut self) -> Result<(), PcscError> {
        Ok(())
    }
}

/// Readers and the card in them.
pub(crate) struct SyntheticBackend {
    /// What enumeration reports.
    pub(crate) readers: Vec<ReaderInfo>,
    /// The card every session opens.
    pub(crate) card: SyntheticCard,
}

impl SyntheticBackend {
    /// One synthetic reader, with `card` inserted or not.
    pub(crate) fn one_reader(card_present: bool, card: SyntheticCard) -> Self {
        Self {
            readers: vec![ReaderInfo {
                id: ReaderId::new(SYNTHETIC_READER.to_owned()),
                card_present,
            }],
            card,
        }
    }
}

impl ReaderBackend for SyntheticBackend {
    type Transport = SyntheticCard;
    type Error = PcscError;

    fn enumerate(&self) -> Result<Vec<ReaderInfo>, Self::Error> {
        Ok(self.readers.clone())
    }

    fn open_session(
        &self,
        _reader: &ReaderId,
        _access: ReaderAccessCap,
    ) -> Result<Self::Transport, Self::Error> {
        Ok(self.card.clone())
    }
}

/// A thread-safe reader backend allowing card swap and card removal for testing.
#[derive(Clone)]
pub(crate) struct SwappableBackend {
    pub(crate) readers: std::sync::Arc<std::sync::Mutex<Vec<ReaderInfo>>>,
    pub(crate) card: std::sync::Arc<std::sync::Mutex<Option<SyntheticCard>>>,
}

impl SwappableBackend {
    pub(crate) fn new(card: SyntheticCard) -> Self {
        Self {
            readers: std::sync::Arc::new(std::sync::Mutex::new(vec![ReaderInfo {
                id: ReaderId::new(SYNTHETIC_READER.to_owned()),
                card_present: true,
            }])),
            card: std::sync::Arc::new(std::sync::Mutex::new(Some(card))),
        }
    }

    pub(crate) fn swap_card(&self, card: SyntheticCard) {
        if let Ok(mut c) = self.card.lock() {
            *c = Some(card);
        }
        if let Ok(mut r) = self.readers.lock()
            && let Some(reader) = r.first_mut()
        {
            reader.card_present = true;
        }
    }

    pub(crate) fn remove_card(&self) {
        if let Ok(mut c) = self.card.lock() {
            *c = None;
        }
        if let Ok(mut r) = self.readers.lock()
            && let Some(reader) = r.first_mut()
        {
            reader.card_present = false;
        }
    }
}

impl ReaderBackend for SwappableBackend {
    type Transport = SyntheticCard;
    type Error = PcscError;

    fn enumerate(&self) -> Result<Vec<ReaderInfo>, Self::Error> {
        self.readers
            .lock()
            .map(|r| r.clone())
            .map_err(|_| PcscError::Transport("readers lock poisoned".to_owned()))
    }

    fn open_session(
        &self,
        _reader: &ReaderId,
        _access: ReaderAccessCap,
    ) -> Result<Self::Transport, Self::Error> {
        let guard = self
            .card
            .lock()
            .map_err(|_| PcscError::Transport("card lock poisoned".to_owned()))?;
        guard
            .clone()
            .ok_or_else(|| PcscError::Transport("no card in reader".to_owned()))
    }
}
