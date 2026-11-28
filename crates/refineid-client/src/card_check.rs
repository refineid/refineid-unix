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

//! `refineid card`: unified per-card readout.
//!
//! Walks every FINEID-responding reader (filterable via
//! `--reader SUBSTR`) and produces one report block per card.
//! The report always includes:
//!
//! - ATR, EF.TokenInfo, PACE protocol info from EF.CardAccess,
//!   identity derived from the auth-cert subject;
//! - every cert slot's full metadata (subject / issuer CN,
//!   serial, SHA-256 fingerprint, validity, public-key and
//!   signature algorithms, key usage, AIA / CRL / OCSP / SAN
//!   extensions);
//! - chain walk against the on-card root with the AIA-fetched
//!   intermediate; with revocation status from the CRL and
//!   OCSP (both signature-verified against the issuer key);
//! - PIN1 / PIN2 and PUK retry-counter probes (counter-safe
//!   forms, FINEID S1 v4.2 sections 3.5 and 3.15).
//!
//! `--offline` suppresses every network fetch (CRL + OCSP +
//! AIA caIssuers); cert metadata + chain checks against the
//! on-card root + PIN probes still print. `--crl-file PATH`
//! replaces the CRL fetch with a pre-fetched file.
//!
//! When a CAN is supplied (through the no-echo terminal prompt
//! that the bare-command CLI runs), the
//! eMRTD application is also opened: MRZ, face / signature
//! images, EF.SOD, DG14 / DG15 metadata, Active Authentication
//! and Chip Authentication round-trip outcomes, document
//! expiry, and the BSI TR-03135-1 §4.6.4.5 issuing-state
//! cross-check.

use alloc::fmt;
use std::path::PathBuf;

/// Helpers hosted on a unit struct (typing-discipline: no
/// free fns with borrowed parameters; see
/// `doc/typing-discipline.md`).
struct CardCheckHelpers;

use refineid_lib_core::apdu::status_word::StatusWord;
use refineid_lib_core::auth::{
    CredentialPolicyCounters, PinOps as _, PinReferenceScheme, PinSlot, PinStatus, PukStatus,
    UnblockingCounter, UsageCounter,
};
use refineid_lib_core::backend::{ReaderAccessCap, ReaderBackend as _, ReaderPickError};
use refineid_lib_core::card_access::{CardAccess, CardAccessOps as _};
use refineid_lib_core::cert_state::CertDer;
use refineid_lib_core::crypto::digest::Sha256;
use refineid_lib_core::emrtd::{EmrtdError, EmrtdPersonalData, read_personal_data};
use refineid_lib_core::identity::CredentialIdentity;
use refineid_lib_core::pkcs15::{
    CertSlot, FineidReaderPick, FineidReaderPicker as _, Pkcs15Error, Pkcs15Ops as _, TokenInfo,
};
use refineid_lib_core::secure_messaging::SmTransport;
use refineid_lib_core::x509::{
    Certificate, DateTime, KeyUsage, OwnedCert, PublicKeyAlgorithm, SignatureAlgorithm,
    extract_ca_issuers_urls, extract_crl_distribution_urls, extract_extended_key_usage,
    extract_key_usage, extract_ocsp_urls, extract_subject_alt_emails,
    parse_subject_public_key_info,
};
use refineid_lib_pcsc::{PcscBackend, PcscError};

use refineid_doc_sign::CertificateExt as _;
use refineid_doc_sign::crl::{self, OwnedCrl};
use refineid_doc_sign::ocsp::{self, OcspResponseStatus};
use refineid_doc_sign::revocation::{
    RevocationStatus, check_against_crl, check_against_ocsp_response,
};
use refineid_doc_sign::verification::AnchorRole;
use refineid_doc_sign::x509::OwnedCert as AnchorCert;

use crate::http;
use crate::trusted_lists::{AnchorSource, Refresh, RunAnchors};
use crate::user_agent;

/// Hard ceiling on a fetched CRL response body. Real DVV CRLs
/// are ~13 MB today; 32 MiB leaves headroom.
const CRL_MAX_BYTES: usize = 32 * 1024 * 1024;
/// Issuer certs and OCSP responses are small (<= 8 KiB).
const SMALL_HTTP_MAX_BYTES: usize = 64 * 1024;
/// Why a chain check is skipped when no issuing CA certificate is at
/// hand.
const NO_INTERMEDIATE: &str =
    "no issuing CA certificate: none fetched from AIA caIssuers, none on the card";
/// Why a chain is reported unanchored when no trusted list is at
/// hand: a state of this computer, not of the card.
const NOT_ANCHORED_NO_LISTS: &str = "not anchored: trusted lists not fetched";
/// What a chain check that ran without the Finnish list says before
/// the list's own failure: the lists that did arrive cannot speak for
/// a FINEID chain, and a download failure says nothing about the card.
const FINNISH_LIST_UNAVAILABLE: &str = "Finnish trusted list unavailable";
/// Why a chain fails when the lists at hand name nothing on it.
const NOT_ANCHORED: &str = "not anchored: no certificate on the chain is a certificate-issuing service the trusted lists name";

/// Inputs to one `refineid card` invocation.
#[derive(Debug, Clone, Default)]
pub struct CardCheckOptions<'a> {
    /// Optional substring match against reader names. `None`
    /// walks every FINEID-responding reader. `Some(s)` filters
    /// to readers whose name contains `s`.
    pub reader_filter: Option<String>,
    /// When `true`, suppress every network fetch (CRL + OCSP +
    /// AIA caIssuers).
    pub offline: bool,
    /// Six-digit Card Access Number from the card front.
    /// `Some` runs the eMRTD section; `None` skips it.
    pub can: Option<&'a refineid_lib_core::can::Can>,
    /// Pre-fetched CRL file. When set, replaces the CRL fetch.
    pub crl_file: Option<PathBuf>,
    /// Directory to dump each slot's cert DER to.
    pub save_cert_dir: Option<PathBuf>,
    /// "Now" used for freshness + days-until-expiry. Defaults
    /// to the system clock through [`now_date_time`].
    pub now: Option<DateTime>,
}

/// One reader's worth of `refineid card` output.
#[derive(Debug, Clone)]
pub struct CardCheckReport {
    /// PC/SC reader name the card was talked to through; populated
    /// from `ReaderId::as_str().to_owned()`. Tier 0 `String`
    /// inside Tier 1 `ReaderId` upstream; the bound (non-empty,
    /// platform-supplied) is enforced where `ReaderId` is built,
    /// not by the field type. Tighter form would be `ReaderId`
    /// directly.
    pub reader: String,
    /// Person identity extracted from the auth cert's subject DN
    /// per FINEID S2 §6.3.8.3 (surname / given names / PEUIN /
    /// `DoB` / email when present).
    pub identity: CredentialIdentity,
    /// Lowercase hex rendering of the card's ISO 7816-3 Answer
    /// to Reset bytes (length 4..=33 per ISO 7816-3 §8). Tier 0
    /// `String` -- the structure (TS, T0, interface, historical)
    /// is decoded into `Atr` elsewhere; this field carries the
    /// wire form for the report's text output.
    pub atr_hex: String,
    /// PKCS#15 `EF.TokenInfo` contents (label, manufacturer,
    /// serial). Empty `TokenInfo::default()` when the read failed.
    pub token_info: TokenInfo,
    /// `EF.CardAccess` contents (ICAO Doc 9303-11 `SecurityInfos`:
    /// PACE parameter sets, chip authentication info, etc.) Empty
    /// `CardAccess::default()` when the read failed.
    pub card_access: CardAccess,
    /// One [`CertReport`] per slot the card returned a DER for.
    /// Order is `CertSlot::all()` iteration order; mandatory
    /// authentication-cert slot is always first.
    pub certs: Vec<CertReport>,
    /// Which credential reference numbering the card answered to:
    /// citizen (FINEID S1 v4.2 §3.5.2) or organizational
    /// (FINEID S4-2 v4.0 §4.2), resolved by counter-safe probes.
    pub pin_reference_scheme: PinReferenceScheme,
    /// PIN1 (authentication PIN) retry counter probe outcome.
    /// `None` when the counter-safe empty-Lc VERIFY didn't return
    /// a status word.
    pub pin1: Option<PinStatus>,
    /// PIN2 (non-repudiation PIN) retry counter probe outcome.
    /// `None` when the counter-safe empty-Lc VERIFY didn't return
    /// a status word.
    pub pin2: Option<PinStatus>,
    /// Shared PUK retry counter queried through the PUK PIN-container
    /// reference. `None` when the counter-safe `GET DATA`
    /// DATA command did not return a status word.
    pub puk: Option<PukStatus>,
    /// Card-reported PIN1 successful-use and recovery allowances.
    pub pin1_policy: Option<CredentialPolicyCounters>,
    /// Card-reported PIN2 successful-use and recovery allowances.
    pub pin2_policy: Option<CredentialPolicyCounters>,
    /// Card-reported shared-PUK successful-use allowance.
    pub puk_policy: Option<CredentialPolicyCounters>,
    /// PIN1 "PIN changed" flag probe outcome per FINEID S1 v4.2
    /// §3.15.2 Table 19 (`DF 2F`). `Some(true)` if PIN1 has been
    /// changed since manufacture (factory-set value rewritten),
    /// `Some(false)` if still at the factory value (the PIN
    /// awaits activation), `None` if the card did not return the
    /// flag (no PIN container for the reference, or the "Return
    /// PIN changed flag" parameter was not set at personalization).
    /// Counter-safe; no try-counter mutation.
    pub pin1_changed: Option<bool>,
    /// Same as [`pin1_changed`](Self::pin1_changed) for PIN2.
    pub pin2_changed: Option<bool>,
    /// `Some` when a CAN was supplied and the eMRTD reads
    /// completed.
    pub emrtd: Option<EmrtdPersonalData>,
    /// `Some` when a CAN was supplied but the eMRTD read failed
    /// (`BadCan`, SM glitch, parse error). The report still
    /// ships so the rest of the per-card data is visible.
    pub emrtd_error: Option<String>,
}

impl CardCheckReport {
    /// Whether this card requires changing its initial Signature PIN 2 before
    /// document signing is allowed (EstEID 2025 `DF 2F == 00`), while PIN 2
    /// is not already blocked or exhausted.
    ///
    /// An unreadable `DF 2F` flag (`pin2_changed == None`, e.g. on pre-2025
    /// EstEID cards that do not expose the Thales PIN container) returns
    /// `false`; the live signing path always re-queries `DF 2F` directly
    /// before `VERIFY` and propagates transport errors without spending a try.
    #[must_use]
    pub const fn pin2_requires_change_before_signing(&self) -> bool {
        let pin2_blocked = matches!(self.pin2, Some(PinStatus::Locked))
            || matches!(
                self.pin2,
                Some(PinStatus::Remaining(retries)) if retries.is_exhausted()
            );
        matches!(self.pin_reference_scheme, PinReferenceScheme::Estonian)
            && self.pin2.is_some()
            && matches!(self.pin2_changed, Some(false))
            && !pin2_blocked
    }
}

/// One certificate slot's worth of output.
#[derive(Debug, Clone)]
pub struct CertReport {
    /// Which certificate slot this report covers. Rendered via
    /// [`CertSlot::label`] at display time ("Authentication",
    /// "Signature", "Root CA", ...) unless [`Self::discovered_fid`]
    /// records an ISO/IEC 7816-15 discovered file identifier.
    pub slot: CertSlot,
    /// Leaf EF file identifier discovered via ISO/IEC 7816-15
    /// (`EF.DIR -> EF.ODF -> EF.CDF`) when the certificate was not
    /// read from a fixed FINEID slot file identifier.
    pub discovered_fid: Option<[u8; 2]>,
    /// Common Name attribute from the cert's subject DN per
    /// RFC 5280 §4.1.2.6. `None` if absent / unparseable.
    pub subject_cn: Option<refineid_lib_core::identity::CommonName>,
    /// Common Name attribute from the cert's issuer DN per
    /// RFC 5280 §4.1.2.4. `None` if absent / unparseable.
    pub issuer_cn: Option<refineid_lib_core::identity::CommonName>,
    /// X.509 INTEGER serial number per RFC 5280 §4.1.2.2 (positive
    /// integer, up to 20 octets). Tier 1 newtype carrying the
    /// signed-integer-bytes invariant from the BER parser.
    pub serial: refineid_lib_core::identity::CertSerial,
    /// SHA-256 of the full DER encoding -- the value a published
    /// fingerprint is compared against and the value `--save-cert-dir` files
    /// are named after.
    pub sha256: Sha256,
    /// `notBefore` field of the `TBSCertificate` per RFC 5280
    /// §4.1.2.5; the earliest UTC instant at which the cert is
    /// valid.
    pub not_before: DateTime,
    /// `notAfter` field of the `TBSCertificate` per RFC 5280
    /// §4.1.2.5; the latest UTC instant at which the cert is
    /// valid.
    pub not_after: DateTime,
    /// Signed days from "now" (the `VerifyContext::now`) to
    /// `not_after`. Negative when the cert has already expired.
    /// Tier 0 `i64` -- arithmetic count, no domain wrapper.
    pub days_until_expiry: i64,
    /// Parsed `SubjectPublicKeyInfo` algorithm per RFC 5280
    /// §4.1.2.7 (RSA modulus bits, EC named curve, etc.). `None`
    /// when the SPKI parse failed.
    pub key_alg: Option<PublicKeyAlgorithm>,
    /// Decoded `keyUsage` extension per RFC 5280 §4.2.1.3. `None`
    /// when the extension is absent (rare for FINEID end-entity
    /// certs).
    pub key_usage: Option<KeyUsage>,
    /// `extendedKeyUsage` OIDs in dotted-decimal form per RFC 5280
    /// §4.2.1.12. Tier 0 `Vec<String>` -- the typed form is
    /// `Vec<Oid<'a>>`; tighter form would be a typed
    /// `ExtendedKeyUsage` enum set.
    pub eku: Vec<String>,
    /// `cRLDistributionPoints` HTTP/HTTPS URLs per RFC 5280
    /// §4.2.1.13. LDAP DPs and non-HTTP schemes are filtered
    /// at parse time.
    pub crl_urls: Vec<refineid_lib_core::text::Uri>,
    /// `authorityInfoAccess` OCSP URLs per RFC 5280 §4.2.2.1
    /// (accessMethod = `id-ad-ocsp`).
    pub ocsp_urls: Vec<refineid_lib_core::text::Uri>,
    /// `authorityInfoAccess` caIssuers URLs per RFC 5280 §4.2.2.1
    /// (accessMethod = `id-ad-caIssuers`). Used to fetch the
    /// intermediate cert for chain construction.
    pub ca_issuers_urls: Vec<refineid_lib_core::text::Uri>,
    /// `rfc822Name` SAN entries per RFC 5280 §4.2.1.6, each
    /// validated as RFC 822 form by `EmailAddress::new` at parse.
    pub san_emails: Vec<refineid_lib_core::identity::EmailAddress>,
    /// Decoded signature algorithm from the cert's
    /// `signatureAlgorithm` field per RFC 5280 §4.1.1.2.
    pub signature_alg: SignatureAlgorithm,
    /// Chain-walk outcome: leaf, then the AIA intermediate or the
    /// on-card issuing CA, judged against the trusted lists'
    /// certificate-issuing anchors with the on-card root as path
    /// material. `None` for the root cert itself (no chain to walk).
    pub chain_check: Option<SignatureCheck>,
    /// CRL-based revocation outcome. `None` for the root cert or
    /// when `--offline` suppresses the CRL fetch.
    pub crl_check: Option<CheckOutcome>,
    /// OCSP-based revocation outcome. `None` for the root cert
    /// or when `--offline` suppresses the OCSP POST.
    pub ocsp_check: Option<CheckOutcome>,
}

/// Result of one cryptographic signature check (cert -> issuer,
/// CRL signature, OCSP response signature, OCSP nonce match).
#[derive(Debug, Clone)]
pub enum SignatureCheck {
    /// Signature verified mathematically against the expected key.
    Ok,
    /// Precondition wasn't met (no key, no signature, offline
    /// mode, ...). The wrapped string is a human-readable reason.
    /// Tier 0 `String` -- presentational; reasons aren't compared.
    Skipped(String),
    /// Signature was checked but didn't verify. The wrapped string
    /// names the failing hop (e.g. "leaf -> intermediate: `<err>`").
    /// Tier 0 `String`; presentational.
    Failed(String),
}

/// Outcome of one revocation check (CRL or OCSP) for one cert.
#[derive(Debug, Clone)]
pub enum CheckOutcome {
    /// Fetch and parse succeeded; carries the revocation verdict
    /// plus auxiliary signature / nonce checks.
    Status {
        /// Origin label: URL string for live fetches,
        /// `(pre-fetched file)` for `--crl-file`. Tier 0 `String`;
        /// presentational.
        source: String,
        /// Decoded RFC 5280 §5.3.1 / RFC 6960 §4.2.1 status:
        /// Unknown, Good, Revoked{at, reason}, Stale, Inapplicable.
        status: RevocationStatus,
        /// Signature verification of the CRL / OCSP response
        /// itself against the issuer's SPKI.
        signature: SignatureCheck,
        /// OCSP-only: nonce echo check per RFC 8954. `None` for
        /// CRL outcomes (no nonce concept).
        nonce: Option<SignatureCheck>,
    },
    /// Fetch or parse failed; the verdict can't be computed.
    Skipped {
        /// Same `source` semantics as the `Status` variant.
        source: String,
        /// Human-readable reason ("fetch failed: `<io err>`",
        /// "CRL parse: `<ber err>`", ...). Tier 0 `String`;
        /// presentational.
        why: String,
    },
}

/// Error returned from `check_all` / `check_for_reader`.
#[derive(Debug)]
pub enum CardCheckError {
    /// Reader enumeration / filter resolution failed (no readers,
    /// no FINEID-responding reader, ambiguous filter, ...).
    ReaderPick(ReaderPickError),
    /// The card sealed PKCS#15 behind PACE (contactless
    /// interface) and no CAN was supplied to open it. Unlike the
    /// eMRTD section, which is simply skipped without a CAN, the
    /// whole readout lives behind PKCS#15 -- so there is nothing
    /// to report until PACE runs.
    NeedCan,
    /// PACE failed with the wrong-CAN signature: card-reported
    /// authentication failure or a mutual-auth tag mismatch.
    BadCan,
    /// PACE establishment failed for a non-CAN reason. Tier 0
    /// `String`; presentational copy of the upstream error.
    Pace(String),
    /// PC/SC connect / transmit error on a specific reader.
    Pcsc(PcscError),
    /// Reading the *mandatory* authentication cert from EF.4331
    /// failed. The wrapped string is the upstream error message.
    /// Tier 0 `String` -- presentational; the typed source is the
    /// underlying transport error rendered via `to_string()`.
    CertRead(String),
    /// X.509 DER parse failed on a slot we just read off the card.
    /// Tier 0 `String`; presentational copy of the BER parser
    /// error.
    CertParse(String),
    /// The OS CSPRNG was unavailable when drawing an OCSP request
    /// nonce. A dead RNG means no crypto on this host can be trusted,
    /// so the check aborts rather than send a replayable request.
    /// Tier 0 `String`; presentational copy of the `rng::Error`.
    Rng(String),
    /// `--crl-file` / `--save-cert-dir` I/O error.
    CrlRead {
        /// Filesystem path the read was attempted against.
        path: PathBuf,
        /// Underlying `std::io::Error` (`NotFound`,
        /// `PermissionDenied`, ...).
        source: std::io::Error,
    },
}

impl fmt::Display for CardCheckError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ReaderPick(e) => write!(f, "{e}"),
            Self::Pcsc(e) => write!(f, "PC/SC: {e}"),
            Self::CertRead(s) => write!(f, "cert read: {s}"),
            Self::CertParse(s) => write!(f, "cert parse: {s}"),
            Self::Rng(s) => write!(f, "OS RNG unavailable: {s}"),
            Self::CrlRead { path, source } => {
                write!(f, "CRL read {}: {source}", path.display())
            }
            Self::NeedCan => write!(
                f,
                "contactless card: everything on this card is sealed behind \
                 PACE; enter the CAN printed on the front of a personal \
                 card so the readout can open a secure channel"
            ),
            Self::BadCan => write!(f, "PACE failed: the CAN did not match the card"),
            Self::Pace(s) => write!(f, "PACE: {s}"),
        }
    }
}

/// Hoist [`refineid_lib_core::pace::PaceError`] onto
/// [`CardCheckError`], classifying wrong-CAN exactly as the
/// eMRTD and sign paths do: a card-reported authentication
/// failure or a mutual-auth tag mismatch both mean the
/// CAN-derived key disagreed with the card.
fn pace_err_to_check_error<TE: fmt::Display>(
    e: &refineid_lib_core::pace::PaceError<TE>,
) -> CardCheckError {
    #[expect(
        clippy::wildcard_enum_match_arm,
        reason = "PaceError is #[non_exhaustive]; the fallback arm absorbs every non-CAN variant into the presentational Pace(String)"
    )]
    match e {
        refineid_lib_core::pace::PaceError::Sw(_, sw)
            if StatusWord::from_u16(*sw) == StatusWord::AuthenticationFailed =>
        {
            CardCheckError::BadCan
        }
        refineid_lib_core::pace::PaceError::AuthMismatch => CardCheckError::BadCan,
        _ => CardCheckError::Pace(format!("{e}")),
    }
}

impl core::error::Error for CardCheckError {}

impl From<PcscError> for CardCheckError {
    fn from(e: PcscError) -> Self {
        Self::Pcsc(e)
    }
}

impl From<ReaderPickError> for CardCheckError {
    fn from(e: ReaderPickError) -> Self {
        Self::ReaderPick(e)
    }
}

/// Walk every FINEID-responding reader (or the subset filtered
/// by `options.reader_filter`) and produce one
/// [`CardCheckReport`] per card.
///
/// # Errors
/// PC/SC enumeration / reader-pick errors, or any per-card
/// failure (cert read, CRL file read, etc.).
pub fn check_all(
    backend: PcscBackend,
    options: &CardCheckOptions<'_>,
) -> Result<Vec<CardCheckReport>, CardCheckError> {
    let filter = options
        .reader_filter
        .clone()
        .map(refineid_lib_core::backend::ReaderFilter::new);
    let mut picks = backend.enumerate_fineid_readers(filter.as_ref())?;
    if picks.is_empty() {
        // Nothing answered the PKCS#15 probe. Over contactless
        // that is expected rather than "no card": the application
        // is sealed until PACE runs, so the probe can never see
        // it. Fall back to the readers whose card serves
        // EF.CardAccess -- the one file exposed pre-PACE -- and
        // let `check_for_reader` open the channel. The identity
        // is empty because none is knowable before PACE; the
        // report's cert section carries it once the channel is up.
        picks = backend
            .enumerate_contactless_readers(filter.as_ref())?
            .into_iter()
            .map(|reader_id| FineidReaderPick {
                reader_id,
                identity: CredentialIdentity::new(),
            })
            .collect();
    }
    if picks.is_empty() {
        return Ok(Vec::new());
    }
    // The anchors every card's chain is judged against: the trusted
    // lists' certificate-issuing services, from the cache alone under
    // `--offline`. No list at hand leaves every chain unanchored, and
    // the report says so without calling it a failure of the card.
    let now = options.now.unwrap_or_else(now_date_time);
    let refresh = if options.offline {
        Refresh::CacheOnly
    } else {
        Refresh::WhenDue
    };
    let anchors = crate::trusted_lists::user_anchors(now, refresh);
    let mut out = Vec::with_capacity(picks.len());
    for pick in picks {
        out.push(check_for_reader(backend, pick, options, now, &anchors)?);
    }
    Ok(out)
}

/// EF.SOD DER bytes from a parsed eMRTD read.
#[derive(Clone, Copy)]
struct SodDer<'a> {
    /// Borrowed EF.SOD DER from the eMRTD readout.
    bytes: &'a [u8],
}

impl<'a> SodDer<'a> {
    /// Project the optional EF.SOD field out of the typed eMRTD readout.
    fn from_personal_data(data: &'a EmrtdPersonalData) -> Option<Self> {
        data.sod_der.as_deref().map(|bytes| Self { bytes })
    }

    /// Borrow the EF.SOD DER bytes for the CMS parser boundary.
    const fn as_bytes(self) -> &'a [u8] {
        self.bytes
    }
}

/// Per-card check for one already-probed reader.
///
/// `pick` carries the reader id + identity from the FINEID
/// probe so the per-card section can lead with "we're talking
/// to `identity` in `reader`" before any I/O lands.
///
/// # Errors
/// PC/SC connect failure, mandatory-slot cert-read failure, or
/// `--crl-file` read failure.
/// Read every available cert slot from `transport`. The
/// Authentication slot is mandatory; everything else falls back to
/// a `note:` line if the read fails.
/// Everything in the readout that lives behind the PKCS#15
/// application: token info, every cert slot's DER, and the
/// counter-safe PIN / PUK probes.
///
/// Collected as a unit because the whole block shares one
/// precondition -- the PKCS#15 application must be reachable.
/// On the contact interface that is true straight after connect;
/// over contactless it only becomes true inside a PACE secure
/// channel, and this struct is what
/// [`read_pkcs15_section`] returns from either.
/// One certificate DER read from a card slot, preserving an ISO/IEC
/// 7816-15 discovered leaf FID when the certificate did not come from a
/// fixed FINEID file identifier.
struct SlotDer {
    /// Logical certificate slot.
    slot: CertSlot,
    /// Leaf EF file identifier discovered via ISO/IEC 7816-15, if any.
    discovered_fid: Option<[u8; 2]>,
    /// Raw certificate DER bytes.
    der: CertDer,
}

struct Pkcs15Section {
    /// EF.TokenInfo contents; defaulted when unreadable.
    token_info: TokenInfo,
    /// Every provisioned cert slot's DER.
    slot_ders: Vec<SlotDer>,
    /// Which credential reference numbering the card answered to
    /// (citizen S1 v4.2 vs organizational S4-2 v4.0).
    pin_reference_scheme: PinReferenceScheme,
    /// PIN1 status from the counter-safe probe.
    pin1: Option<PinStatus>,
    /// PIN2 status from the counter-safe probe.
    pin2: Option<PinStatus>,
    /// PUK status from the counter-safe probe.
    puk: Option<PukStatus>,
    /// PIN1 policy counters (max / remaining), when published.
    pin1_policy: Option<CredentialPolicyCounters>,
    /// PIN2 policy counters (max / remaining), when published.
    pin2_policy: Option<CredentialPolicyCounters>,
    /// PUK policy counters (max / remaining), when published.
    puk_policy: Option<CredentialPolicyCounters>,
    /// PIN1 changed-from-issue flag, when the card publishes it.
    pin1_changed: Option<bool>,
    /// PIN2 changed-from-issue flag, when the card publishes it.
    pin2_changed: Option<bool>,
}

/// Reach the PKCS#15 application on `transport` and read the
/// whole gated section from it.
///
/// On the contact interface the application is available
/// straight after connect. Over contactless the card seals it
/// until PACE has run, answering this first SELECT with SW 6982;
/// on that answer the CAN opens a secure channel and the
/// identical readout runs inside it.
///
/// Takes the transport **by value** and drops it on return, so
/// this PKCS#15 session is closed before the caller opens the
/// separate eMRTD one.
///
/// # Errors
/// [`CardCheckError::NeedCan`] when the card is sealed and no CAN
/// was supplied, PACE failures, or a failed authentication-slot
/// cert read.
fn open_pkcs15_section(
    mut transport: refineid_lib_pcsc::PcscCard,
    can: Option<&refineid_lib_core::can::Can>,
) -> Result<Pkcs15Section, CardCheckError> {
    match transport.select_pkcs15_application() {
        Ok(()) => read_pkcs15_section(&mut transport, false),
        Err(Pkcs15Error::Sw(sw))
            if StatusWord::from_u16(sw) == StatusWord::SecurityNotSatisfied =>
        {
            let Some(can) = can else {
                return Err(CardCheckError::NeedCan);
            };
            // Start PACE from a clean card: the probe SELECT above
            // left it outside MF (MSE:Set AT then answers SW 6999),
            // and an earlier failed PACE leaves the CAN suspended,
            // which the card reports exactly like a wrong CAN until
            // it is power-cycled (BSI TR-03110-3 §2.4).
            transport
                .reset()
                .map_err(|e| CardCheckError::Pace(format!("reset before PACE: {e}")))?;
            transport
                .select_mf()
                .map_err(|e| CardCheckError::Pace(format!("SELECT MF before PACE: {e}")))?;
            let session = refineid_lib_core::pace::run_pace_with_can(&mut transport, *can)
                .map_err(|e| pace_err_to_check_error(&e))?;
            let mut sm = SmTransport::new(transport, session);
            sm.select_pkcs15_application()
                .map_err(|e| CardCheckError::Pace(format!("select pkcs15 app under SM: {e}")))?;
            read_pkcs15_section(&mut sm, true)
        }
        Err(e) => Err(CardCheckError::CertRead(format!("select pkcs15 app: {e}"))),
    }
}

/// Read the PKCS#15-gated part of the readout off `transport`.
///
/// Generic over [`CardTransport`] so the identical sequence runs
/// on the plain contact channel and inside a PACE
/// `SmTransport` on contactless -- the ops traits are blanket-
/// implemented for any `CardTransport`, so there is one copy of
/// this choreography, not two.
///
/// # Errors
/// Only a failed **authentication**-slot cert read is fatal
/// (mirroring [`read_all_cert_slots`]); every probe here is
/// best-effort and degrades to `None`.
fn read_pkcs15_section<T: refineid_lib_core::transport::CardTransport>(
    transport: &mut T,
    secure_channel: bool,
) -> Result<Pkcs15Section, CardCheckError> {
    let token_info = transport.read_token_info().unwrap_or_default();
    // Resolve credential reference numbering first (citizen S1 v4.2,
    // organizational S4-2 v4.0, or EstEID 2025) so certificate discovery
    // uses the card's native layout and preserves PACE secure channels.
    // Transport/channel failures propagate rather than silently degrading
    // to the Citizen fallback.
    let pin_reference_scheme = transport
        .resolve_pin_reference_scheme()
        .map_err(|e| CardCheckError::CertRead(format!("resolve pin scheme: {e}")))?;
    let discovered_slots = read_all_cert_slots(transport, secure_channel, pin_reference_scheme)?;
    let slot_ders = discovered_slots.certs;
    let qualified_aid = discovered_slots.qualified_aid;
    let mut selected_aid = discovered_slots.selected_aid;
    // PIN status probes (counter-safe empty-Lc VERIFY form).
    // Best-effort; failure surfaces as `None`.
    //
    // The Apple-reference sequence has established that the
    // counter-safe PIN1 and PIN2 VERIFY probes work inside the
    // PACE channel. The PUK GET DATA probe can answer 6988 and
    // make the next protected command fail with 6999, so PUK
    // and the DF.5016-only policy/changed probes stay disabled
    // on a secure channel.
    if pin_reference_scheme == PinReferenceScheme::Estonian
        && selected_aid
            .as_ref()
            .is_some_and(|aid| aid.as_bytes() != refineid_lib_core::pkcs15::PKCS15_AID)
    {
        transport
            .select_pkcs15_application()
            .map_err(|e| CardCheckError::CertRead(format!("re-select pkcs15 app: {e}")))?;
        selected_aid = None;
    }
    let pin1 = transport
        .pin_status_with_scheme(PinSlot::Pin1, pin_reference_scheme)
        .ok();
    let puk = (!secure_channel || pin_reference_scheme == PinReferenceScheme::Estonian)
        .then(|| transport.puk_status_with_scheme(pin_reference_scheme).ok())
        .flatten();
    if pin_reference_scheme == PinReferenceScheme::Estonian
        && let Some(aid) = qualified_aid.as_ref()
        && aid.as_bytes() != refineid_lib_core::pkcs15::PKCS15_AID
    {
        transport
            .select_core_application(aid)
            .map_err(|e| CardCheckError::CertRead(format!("select qualified app: {e}")))?;
        selected_aid = Some(aid.clone());
    }
    let pin2 = transport
        .pin_status_with_scheme(PinSlot::Pin2, pin_reference_scheme)
        .ok();
    let supports_fineid_pin_container = pin_reference_scheme == PinReferenceScheme::Citizen;
    let pin1_policy = supports_fineid_pin_container
        .then(|| transport.pin_policy_counters(PinSlot::Pin1).ok().flatten())
        .flatten();
    let pin2_policy = (!secure_channel && supports_fineid_pin_container)
        .then(|| transport.pin_policy_counters(PinSlot::Pin2).ok().flatten())
        .flatten();
    let puk_policy = (!secure_channel && supports_fineid_pin_container)
        .then(|| transport.puk_policy_counters().ok().flatten())
        .flatten();
    // PIN-changed flag probes (FINEID S1 v4.2 §3.15.2; EstEID 2025
    // GED24035_015 §8.3.4; counter-safe GET DATA on the PIN container).
    // EstEID 2025 reads GET DATA inside the qualified credential's
    // application without touching DF.5016, so it works over PACE contactless
    // channels as well.
    let pin1_changed = supports_fineid_pin_container
        .then(|| {
            transport
                .pin_changed_flag_with_scheme(PinSlot::Pin1, pin_reference_scheme)
                .ok()
                .flatten()
        })
        .flatten();
    let pin2_changed = (pin_reference_scheme == PinReferenceScheme::Estonian
        || (!secure_channel && supports_fineid_pin_container))
        .then(|| {
            transport
                .pin_changed_flag_with_scheme(PinSlot::Pin2, pin_reference_scheme)
                .ok()
                .flatten()
        })
        .flatten();
    if pin_reference_scheme == PinReferenceScheme::Estonian
        && selected_aid
            .as_ref()
            .is_some_and(|aid| aid.as_bytes() != refineid_lib_core::pkcs15::PKCS15_AID)
    {
        let _ = transport.select_pkcs15_application();
    }
    if secure_channel && pin_reference_scheme != PinReferenceScheme::Estonian {
        eprintln!(
            "note: PUK and DF.5016-only policy counters not probed because \
             that query can end the PACE channel (contactless)"
        );
    }
    Ok(Pkcs15Section {
        token_info,
        slot_ders,
        pin_reference_scheme,
        pin1,
        pin2,
        puk,
        pin1_policy,
        pin2_policy,
        puk_policy,
        pin1_changed,
        pin2_changed,
    })
}

struct DiscoveredCertSlots {
    certs: Vec<SlotDer>,
    qualified_aid: Option<refineid_lib_core::apdu::primitives::Aid>,
    selected_aid: Option<refineid_lib_core::apdu::primitives::Aid>,
}

fn read_all_cert_slots<T: refineid_lib_core::transport::CardTransport>(
    transport: &mut T,
    secure_channel: bool,
    pin_reference_scheme: PinReferenceScheme,
) -> Result<DiscoveredCertSlots, CardCheckError> {
    let mut slot_ders: Vec<SlotDer> = Vec::new();
    if pin_reference_scheme == PinReferenceScheme::Estonian {
        // EstEID cards publish certificate paths through ISO/IEC 7816-15
        // (`EF.ODF` inside `PKCS15_AID`, falling back to `EF.DIR` only on
        // contact); skip fixed FINEID FIDs so PACE stays intact and fixed
        // slots can never shadow directory-discovered certificates.
        let mut selected_aid = None;
        let mut qualified_aid = None;
        match transport.discover_authentication_certificate(secure_channel) {
            Ok((der, profile)) => {
                selected_aid = Some(profile.application_aid().clone());
                slot_ders.push(SlotDer {
                    slot: CertSlot::Authentication,
                    discovered_fid: Some(*profile.auth_cert_path().file().as_bytes()),
                    der,
                });
            }
            Err(err) if refineid_lib_core::pkcs15::is_slot_absent_error(&err) => {}
            Err(err) => return Err(CardCheckError::CertRead(err.to_string())),
        }
        match transport.discover_qualified_signature_certificate(secure_channel) {
            Ok((der, profile)) => {
                let aid = profile.application_aid().clone();
                selected_aid = Some(aid.clone());
                qualified_aid = Some(aid);
                slot_ders.push(SlotDer {
                    slot: CertSlot::Signature,
                    discovered_fid: Some(*profile.sign_cert_path().file().as_bytes()),
                    der,
                });
            }
            Err(err) if refineid_lib_core::pkcs15::is_slot_absent_error(&err) => {}
            Err(err) => return Err(CardCheckError::CertRead(err.to_string())),
        }
        return Ok(DiscoveredCertSlots {
            certs: slot_ders,
            qualified_aid,
            selected_aid,
        });
    }

    for slot in refineid_lib_core::pkcs15::ALL_CERT_SLOTS {
        // Over a PACE channel, reaching a slot via the MF tears
        // the channel down and takes the rest of the readout --
        // including the PIN counters -- with it. Skip those
        // slots rather than trade them for everything else.
        if secure_channel && slot.requires_mf_traversal() {
            eprintln!(
                "note: {} cert not read: reaching it selects the MF, which \
                 ends the PACE channel (contactless)",
                slot.label()
            );
            continue;
        }
        match transport.read_certificate(slot) {
            Ok(der) => slot_ders.push(SlotDer {
                slot,
                discovered_fid: None,
                der,
            }),
            // Absent slot: the SELECT returns FileNotFound (SW 0x6A82),
            // which means "not provisioned" rather than a real failure.
            Err(Pkcs15Error::Sw(sw)) if StatusWord::from_u16(sw) == StatusWord::FileNotFound => {}
            Err(e) => {
                if slot == CertSlot::Authentication {
                    return Err(CardCheckError::CertRead(e.to_string()));
                }
                eprintln!("note: {} cert unavailable: {e}", slot.label());
            }
        }
    }
    Ok(DiscoveredCertSlots {
        certs: slot_ders,
        qualified_aid: None,
        selected_aid: None,
    })
}

/// Save each slot's certificate DER to `dir/EF.<fid>.der`.
fn save_slot_ders(dir: &std::path::Path, slot_ders: &[SlotDer]) -> Result<(), CardCheckError> {
    std::fs::create_dir_all(dir).map_err(|source| CardCheckError::CrlRead {
        path: dir.to_path_buf(),
        source,
    })?;
    for entry in slot_ders {
        let [fid_hi, fid_lo] = entry
            .discovered_fid
            .unwrap_or_else(|| *entry.slot.fid().as_bytes());
        let path = dir.join(format!("EF.{fid_hi:02x}{fid_lo:02x}.der"));
        std::fs::write(&path, entry.der.as_bytes())
            .map_err(|source| CardCheckError::CrlRead { path, source })?;
    }
    Ok(())
}

/// Optional eMRTD personal-data read against a second transport
/// session. Returns `(Some(data), None)` on success, `(None,
/// Some(message))` on read failure, and `(None, None)` when no
/// CAN is configured.
fn read_emrtd_section_for(
    backend: PcscBackend,
    reader_id: &refineid_lib_core::backend::ReaderId,
    can: Option<refineid_lib_core::can::Can>,
) -> (Option<EmrtdPersonalData>, Option<String>) {
    let Some(can) = can else {
        return (None, None);
    };
    match backend.open_session(reader_id, ReaderAccessCap::Read) {
        Ok(transport) => match read_personal_data(transport, can) {
            Ok(data) => (Some(data), None),
            Err(EmrtdError::BadCan) => (
                None,
                Some(
                    "CAN did not match this card -- verify the printed CAN on the card front"
                        .to_owned(),
                ),
            ),
            Err(e) => (None, Some(format!("{e}"))),
        },
        Err(e) => (None, Some(format!("PC/SC: {e}"))),
    }
}

/// Run the full `card check` flow against one reader the
/// FINEID-aware picker already confirmed.
///
/// Two transport sessions:
///
///   1. PKCS#15 session for ATR, `CardAccess`, `TokenInfo`, every
///      cert slot's DER, and PIN1 / PIN2 retry-counter probes.
///   2. Optional eMRTD session (DG1/2/11/12/14, SOD). Separate
///      open because PACE consumes a fresh card state and we
///      want the rest of the report to ship even if the eMRTD
///      read fails (wrong CAN, missing card profile, etc.).
pub(crate) fn check_for_reader(
    backend: PcscBackend,
    pick: FineidReaderPick,
    options: &CardCheckOptions<'_>,
    now: DateTime,
    anchors: &RunAnchors,
) -> Result<CardCheckReport, CardCheckError> {
    let FineidReaderPick {
        reader_id,
        identity,
    } = pick;

    // PKCS#15 session: ATR + CardAccess + TokenInfo + every
    // cert slot's DER + PIN1 / PIN2 probes. One transport open,
    // one drop.
    let mut transport = backend.open_session(&reader_id, ReaderAccessCap::Read)?;
    // Diagnostic readout: show the parsed ATR's wire bytes, or the
    // parse error inline (never fatal -- this is a readout).
    let atr_hex = refineid_lib_core::transport::CardTransport::atr(&transport).map_or_else(
        |e| format!("<unparseable: {e}>"),
        |atr| hex::encode(atr.to_wire_bytes()),
    );
    let card_access = transport.read_card_access().unwrap_or_default();

    let pre_fetched_crl: Option<Vec<u8>> = match &options.crl_file {
        Some(path) => Some(
            std::fs::read(path).map_err(|source| CardCheckError::CrlRead {
                path: path.clone(),
                source,
            })?,
        ),
        None => None,
    };

    let section = open_pkcs15_section(transport, options.can)?;
    let Pkcs15Section {
        token_info,
        slot_ders,
        pin_reference_scheme,
        pin1,
        pin2,
        puk,
        pin1_policy,
        pin2_policy,
        puk_policy,
        pin1_changed,
        pin2_changed,
    } = section;

    if let Some(dir) = &options.save_cert_dir {
        save_slot_ders(dir, &slot_ders)?;
    }

    let slot_der = |slot: CertSlot| -> Option<&CertDer> {
        slot_ders
            .iter()
            .find(|entry| entry.slot == slot)
            .map(|entry| &entry.der)
    };
    let root_der = slot_der(CertSlot::RootCa);
    let issuing_ca_der = slot_der(CertSlot::IssuingCaEcc);
    // The card's CA certificates are kept until they expire
    // (refineid-core, doc/security/certificate-custody.md): what the
    // card served and the rule admits goes to the per-user cache, so a
    // signing reads neither from the card again.
    if let Some(cache) = crate::ca_certificates::CaCache::user() {
        let admitted = crate::ca_certificates::admit(
            issuing_ca_der.map(CertDer::as_bytes),
            root_der.map(CertDer::as_bytes),
            now,
        );
        if let Err(error) = cache.store(&admitted) {
            let kind = error.kind();
            refineid_dev_errors::report!(Cli, "CA certificates not cached", kind);
        }
    }
    let root_cert_owned: Option<OwnedCert> =
        root_der.and_then(|der| OwnedCert::from_der(der.as_bytes()).ok());
    let issuing_ca_owned: Option<OwnedCert> =
        issuing_ca_der.and_then(|der| OwnedCert::from_der(der.as_bytes()).ok());

    let ctx = VerifyContext {
        offline: options.offline,
        now,
        pre_fetched_crl: pre_fetched_crl.as_deref(),
        root: root_cert_owned.as_ref(),
        issuing_ca: issuing_ca_owned.as_ref(),
        anchors,
    };
    let mut certs = Vec::new();
    for entry in &slot_ders {
        certs.push(build_cert_report(
            entry.slot,
            entry.discovered_fid,
            &entry.der,
            &ctx,
        )?);
    }

    // Optional eMRTD section. Separate transport session because
    // PACE consumes a clean card state, and we want the rest of
    // the report to ship even if the eMRTD read fails (e.g.
    // BadCan against a wrong-card guess in multi-card mode).
    let (emrtd, emrtd_error) = read_emrtd_section_for(backend, &reader_id, options.can.copied());

    Ok(CardCheckReport {
        reader: reader_id.as_str().to_owned(),
        identity,
        atr_hex,
        token_info,
        card_access,
        certs,
        pin_reference_scheme,
        pin1,
        pin2,
        puk,
        pin1_policy,
        pin2_policy,
        puk_policy,
        pin1_changed,
        pin2_changed,
        emrtd,
        emrtd_error,
    })
}

/// Parsed AIA caIssuers certificate fetched for a leaf slot.
struct AiaIssuerCert {
    /// Owning parse of the fetched caIssuers DER.
    cert: OwnedCert,
}

impl AiaIssuerCert {
    /// Parse fetched AIA caIssuers DER into an owning certificate.
    fn from_der(bytes: &[u8]) -> Result<Self, String> {
        OwnedCert::from_der(bytes)
            .map(|cert| Self { cert })
            .map_err(|e| e.to_string())
    }

    /// Borrow the parsed certificate view.
    fn view(&self) -> Certificate<'_> {
        self.cert.view()
    }
}

/// Fetch/parse state for the AIA caIssuers certificate.
enum AiaIssuerCertStatus {
    /// No caIssuers bytes were fetched for this slot.
    Unavailable,
    /// Fetched bytes did not parse as a certificate.
    ParseFailed(String),
    /// Fetched bytes parsed into a certificate.
    Parsed(AiaIssuerCert),
}

/// Per-card verify-time inputs shared across the cert reports.
///
/// Built once at the start of [`check_for_reader`] and threaded
/// through every [`build_cert_report`] call so each per-slot
/// report sees the same wall-clock time, CRL bytes, on-card
/// root, and offline policy.
struct VerifyContext<'a> {
    /// Refuse network calls (OCSP, CRL fetch). Pinned to
    /// CLI `--offline`. Pre-fetched data still applies.
    offline: bool,
    /// Snapshot of "now" used by every validity check; defaults
    /// to wall clock at session start so a long-running scan
    /// doesn't drift across slots.
    now: DateTime,
    /// Bytes of a CRL pre-fetched from `--crl-file PATH`, if
    /// any. Shared so multiple slots issued by the same CA
    /// don't re-parse the CRL.
    pre_fetched_crl: Option<&'a [u8]>,
    /// Parsed on-card root CA cert (`EF.4334`), when present: path
    /// material for the chain walk, an anchor only when the lists
    /// name it.
    root: Option<&'a OwnedCert>,
    /// Parsed on-card issuing CA cert (`EF.4336`), when present: the
    /// intermediate when no AIA caIssuers certificate was fetched.
    issuing_ca: Option<&'a OwnedCert>,
    /// The trusted lists' anchors and where they came from.
    anchors: &'a RunAnchors,
}

impl VerifyContext<'_> {
    /// Whether the certificate `der` is a certificate-issuing anchor
    /// of the trusted lists at `now`.
    fn is_anchor(&self, der: &[u8]) -> bool {
        AnchorCert::from_der(der).is_ok_and(|cert| {
            self.anchors
                .anchors
                .is_anchor(cert.view(), AnchorRole::CertificateIssuing, self.now)
        })
    }
}

use refineid_lib_core::crypto::digest::Sha256 as CertSha256;

/// Build one [`CertReport`] entry for a slot whose DER bytes
/// have already been read off the card.
///
/// Aggregates everything the report needs to display per slot:
/// subject/issuer CN, serial, SHA-256 fingerprint, signature
/// algorithm, key algorithm, AIA/CDP/SAN extensions, key
/// usage, EKU, validity, OCSP / CRL outcomes, and revocation
/// status. `ctx` carries the per-card invariants
/// (`now`, root, offline policy) so each call works against the
/// same reference clock.
fn build_cert_report(
    slot: CertSlot,
    discovered_fid: Option<[u8; 2]>,
    der: &CertDer,
    ctx: &VerifyContext<'_>,
) -> Result<CertReport, CardCheckError> {
    let cert_owned = OwnedCert::from_der(der.as_bytes())
        .map_err(|e| CardCheckError::CertParse(e.to_string()))?;
    let cert = cert_owned.view();
    let subject_cn = cert.subject.common_name();
    let issuer_cn = cert.issuer.common_name();
    let serial = refineid_lib_core::x509::cert_serial(&cert);
    let sha256 = CertSha256::of(der.as_bytes());
    let signature_alg = SignatureAlgorithm::from_oid(cert.signature_alg_oid);

    let key_alg = parse_subject_public_key_info(cert.spki.as_der());
    let (crl_urls, ocsp_urls, ca_issuers_urls, san_emails, key_usage, eku) =
        cert.extensions.map_or_else(
            || {
                (
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    None,
                    Vec::new(),
                )
            },
            |exts| {
                (
                    extract_crl_distribution_urls(exts),
                    extract_ocsp_urls(exts),
                    extract_ca_issuers_urls(exts),
                    extract_subject_alt_emails(exts),
                    extract_key_usage(exts),
                    extract_extended_key_usage(exts),
                )
            },
        );

    let issuer_cert = if slot == CertSlot::RootCa || ctx.offline {
        AiaIssuerCertStatus::Unavailable
    } else if let Some(url) = ca_issuers_urls.first() {
        http::get(url, SMALL_HTTP_MAX_BYTES, user_agent::honest()).map_or(
            AiaIssuerCertStatus::Unavailable,
            |bytes| match AiaIssuerCert::from_der(&bytes) {
                Ok(cert) => AiaIssuerCertStatus::Parsed(cert),
                Err(e) => AiaIssuerCertStatus::ParseFailed(e),
            },
        )
    } else {
        AiaIssuerCertStatus::Unavailable
    };

    let chain_check = if slot == CertSlot::RootCa {
        None
    } else {
        Some(run_chain_check(&cert, &issuer_cert, ctx))
    };

    let crl_check = if ctx.offline || slot == CertSlot::RootCa {
        None
    } else {
        run_crl_check(&cert, &crl_urls, ctx, &issuer_cert)
    };
    let ocsp_check = if ctx.offline || slot == CertSlot::RootCa {
        None
    } else {
        run_ocsp_check(&cert, &ocsp_urls, &issuer_cert, ctx)?
    };

    let days_until_expiry = days_between(ctx.now, cert.not_after);

    Ok(CertReport {
        slot,
        discovered_fid,
        subject_cn,
        issuer_cn,
        serial,
        sha256,
        not_before: cert.not_before,
        not_after: cert.not_after,
        days_until_expiry,
        key_alg,
        key_usage,
        eku,
        crl_urls,
        ocsp_urls,
        ca_issuers_urls,
        san_emails,
        signature_alg,
        chain_check,
        crl_check,
        ocsp_check,
    })
}

/// Judge the leaf's chain against the trusted lists' anchors.
///
/// FINEID S4-1 v4.2 §4.5 puts the DVV root and the issuing
/// intermediate in the card's MF, and the Finnish trusted list names
/// DVV's services by their issuing CA certificates, where the card's
/// chain starts. The intermediate is the AIA caIssuers certificate
/// when one was fetched, else whichever on-card CA (`EF.4336`,
/// `EF.4334`) has the leaf's issuer as its subject: a dual-algorithm
/// card holds only the ECC issuing CA, which did not issue its RSA
/// leaves. The chain is anchored when the leaf, the intermediate, or the on-card
/// root that verifiably issued the intermediate is a
/// certificate-issuing anchor at `ctx.now`. The on-card root is path
/// material, never an anchor by itself.
///
/// Returns `Ok` when every hop verifies and the chain is anchored;
/// `Skipped` when no trusted list is at hand, the Finnish one is not
/// among those that are, or no intermediate is, states of this
/// computer and not of the card; `Failed` when a hop does not verify,
/// or the lists at hand, the Finnish one among them, name nothing on
/// the chain.
fn run_chain_check(
    leaf: &Certificate<'_>,
    intermediate_cert: &AiaIssuerCertStatus,
    ctx: &VerifyContext<'_>,
) -> SignatureCheck {
    if ctx.is_anchor(leaf.raw_der) {
        return SignatureCheck::Ok;
    }
    let fetched = match intermediate_cert {
        AiaIssuerCertStatus::Parsed(cert) => Some(&cert.cert),
        AiaIssuerCertStatus::Unavailable | AiaIssuerCertStatus::ParseFailed(_) => None,
    };
    let issued_the_leaf = |cert: &&OwnedCert| cert.view().subject.as_der() == leaf.issuer.as_der();
    let on_card = ctx
        .issuing_ca
        .filter(issued_the_leaf)
        .or_else(|| ctx.root.filter(issued_the_leaf));
    let Some(intermediate_owned) = fetched.or(on_card) else {
        if matches!(ctx.anchors.source, AnchorSource::Unavailable(_)) {
            return SignatureCheck::Skipped(NOT_ANCHORED_NO_LISTS.to_owned());
        }
        return SignatureCheck::Skipped(match intermediate_cert {
            AiaIssuerCertStatus::ParseFailed(e) => format!("intermediate parse: {e}"),
            AiaIssuerCertStatus::Unavailable | AiaIssuerCertStatus::Parsed(_) => {
                NO_INTERMEDIATE.to_owned()
            }
        });
    };
    let intermediate = intermediate_owned.view();
    if let Err(e) = leaf.verify_signed_by(intermediate) {
        return SignatureCheck::Failed(format!("leaf -> intermediate: {e}"));
    }
    if ctx.is_anchor(intermediate.raw_der) {
        return SignatureCheck::Ok;
    }
    if let Some(root) = ctx.root
        && intermediate.verify_signed_by(root.view()).is_ok()
        && ctx.is_anchor(root.view().raw_der)
    {
        return SignatureCheck::Ok;
    }
    match (ctx.anchors.source, ctx.anchors.finnish_gap) {
        (AnchorSource::Unavailable(_), _) => {
            SignatureCheck::Skipped(NOT_ANCHORED_NO_LISTS.to_owned())
        }
        (AnchorSource::Lists { .. }, Some(gap)) => {
            SignatureCheck::Skipped(format!("{FINNISH_LIST_UNAVAILABLE}: {gap}"))
        }
        (AnchorSource::Lists { .. }, None) => SignatureCheck::Failed(NOT_ANCHORED.to_owned()),
    }
}

/// Look up `cert` in the cert's CRL distribution point.
///
/// RFC 5280 §5 -- CRL retrieval is at most one HTTP GET per
/// run; the first URL from the CDP is tried, with a
/// pre-fetched local file taking precedence. The CRL is
/// signature-verified against the issuer before its
/// `revokedCertificates` list is consulted. Returns `None`
/// when there's no CRL source to consult; otherwise one of
/// the [`CheckOutcome`] variants describing the lookup.
fn run_crl_check(
    cert: &Certificate<'_>,
    crl_urls: &[refineid_lib_core::text::Uri],
    ctx: &VerifyContext<'_>,
    issuer_cert: &AiaIssuerCertStatus,
) -> Option<CheckOutcome> {
    let (source, bytes) = if let Some(b) = ctx.pre_fetched_crl {
        ("(pre-fetched file)".to_owned(), b.to_vec())
    } else {
        let url = crl_urls.first()?;
        match http::get(url, CRL_MAX_BYTES, user_agent::honest()) {
            Ok(b) => (url.to_string(), b),
            Err(e) => {
                return Some(CheckOutcome::Skipped {
                    source: url.to_string(),
                    why: format!("fetch failed: {e}"),
                });
            }
        }
    };
    let crl_owned = match OwnedCrl::from_der(&bytes) {
        Ok(c) => c,
        Err(e) => {
            return Some(CheckOutcome::Skipped {
                source,
                why: format!("CRL parse: {e}"),
            });
        }
    };
    let crl = crl_owned.view();
    // Trust by construction: verify the CRL signature FIRST. The
    // revocation list can only be consulted via the resulting
    // VerifiedCrl, so an unverifiable CRL yields no status (Skipped).
    let verified = match verify_crl(&crl, issuer_cert) {
        Ok(v) => v,
        Err(why) => return Some(CheckOutcome::Skipped { source, why }),
    };
    Some(CheckOutcome::Status {
        source,
        status: check_against_crl(*cert, &verified, ctx.now),
        signature: SignatureCheck::Ok,
        nonce: None,
    })
}

/// Verify a CRL's signature against its claimed issuer and return
/// the [`crl::VerifiedCrl`] -- the only handle from which a
/// revocation list can be consulted.
///
/// RFC 5280 §5.1.1.2. Requires DN equality between CRL issuer and
/// the supplied issuer cert's subject before the cryptographic
/// verify -- a CRL whose issuer doesn't match the chain's
/// intermediate is by definition not the right CRL to consult.
fn verify_crl<'a>(
    crl: &crl::Crl<'a>,
    issuer_cert: &AiaIssuerCertStatus,
) -> Result<crl::VerifiedCrl<'a>, String> {
    let issuer_owned = match issuer_cert {
        AiaIssuerCertStatus::Parsed(cert) => cert,
        AiaIssuerCertStatus::Unavailable => {
            return Err("no AIA caIssuers cert to verify against".to_owned());
        }
        AiaIssuerCertStatus::ParseFailed(e) => return Err(format!("intermediate parse: {e}")),
    };
    let issuer = issuer_owned.view();
    if crl.issuer != issuer.subject {
        return Err("CRL issuer DN does not match AIA intermediate's subject".to_owned());
    }
    crl::VerifiedCrl::verify(crl, issuer).map_err(|e| format!("{e}"))
}

/// Issue an OCSP query for `cert` against its responder URL.
///
/// RFC 6960 + RFC 8954 (nonce). One HTTP POST per call; the
/// request includes a 16-byte fresh nonce when the OS RNG is
/// available so responders that echo nonces (RFC 8954
/// requires support) defeat replay of a stale signed
/// response. Returns `None` when the cert has no OCSP URL.
/// Surfaces every failure mode (parse, transport, signature,
/// nonce mismatch) as a structured [`CheckOutcome`] so the
/// report can attribute the outcome to a specific cause.
fn run_ocsp_check(
    cert: &Certificate<'_>,
    ocsp_urls: &[refineid_lib_core::text::Uri],
    issuer_cert: &AiaIssuerCertStatus,
    ctx: &VerifyContext<'_>,
) -> Result<Option<CheckOutcome>, CardCheckError> {
    let Some(first_url) = ocsp_urls.first() else {
        return Ok(None);
    };
    let ocsp_url = first_url.to_string();
    let issuer_cert_owned = match issuer_cert {
        AiaIssuerCertStatus::Parsed(cert) => cert,
        AiaIssuerCertStatus::Unavailable => {
            return Ok(Some(CheckOutcome::Skipped {
                source: ocsp_url,
                why: "no AIA caIssuers cert; cannot derive issuer key hash".to_owned(),
            }));
        }
        AiaIssuerCertStatus::ParseFailed(e) => {
            return Ok(Some(CheckOutcome::Skipped {
                source: ocsp_url,
                why: format!("issuer parse: {e}"),
            }));
        }
    };
    let issuer_cert = issuer_cert_owned.view();
    // Typed flow: the validated SpkiDer yields the issuer-key hash
    // directly (total -- the raw key bytes never surface as a `&[u8]`
    // here, and there is no "did not parse" branch: the SpkiDer in
    // `issuer_cert.spki` was validated when the issuer cert parsed).
    let key_hash = ocsp::IssuerKeyHash::from_subject_public_key(&issuer_cert.spki);
    let name_hash = ocsp::IssuerNameHash::from_name(cert.issuer);
    let serial = cert.serial();
    // A dead OS RNG means nothing on this host can be trusted: abort the
    // whole check rather than send a replayable, nonce-less request. Same
    // fail-closed posture as the PACE / AA / CA draws in lib-core.
    let nonce = ocsp::OcspNonce::random().map_err(|e| CardCheckError::Rng(e.to_string()))?;
    let request = ocsp::build_request_with_nonce(name_hash, key_hash, &serial, &nonce);
    let body = match http::post(
        first_url,
        "application/ocsp-request",
        request.as_der(),
        SMALL_HTTP_MAX_BYTES,
        user_agent::honest(),
    ) {
        Ok(b) => b,
        Err(e) => {
            return Ok(Some(CheckOutcome::Skipped {
                source: ocsp_url,
                why: format!("OCSP POST: {e}"),
            }));
        }
    };
    let response_owned = match ocsp::OwnedOcspResponse::from_der(&body) {
        Ok(r) => r,
        Err(e) => {
            return Ok(Some(CheckOutcome::Skipped {
                source: ocsp_url,
                why: format!("OCSP parse: {e}"),
            }));
        }
    };
    let response = response_owned.view();
    if response.status != OcspResponseStatus::Successful {
        return Ok(Some(CheckOutcome::Skipped {
            source: ocsp_url,
            why: format!("OCSP responseStatus: {:?}", response.status),
        }));
    }
    let Some(basic) = response.basic.as_ref() else {
        return Ok(Some(CheckOutcome::Skipped {
            source: ocsp_url,
            why: "OCSP response was not basic-OCSP".to_owned(),
        }));
    };
    // Trust by construction: verify the responder signature FIRST.
    // A revocation status can only be read from the resulting
    // VerifiedOcspResponse, so an unverifiable reply yields no status
    // at all (Skipped) -- never a "good status, signature failed".
    let verified = match verify_ocsp_response(basic, &issuer_cert) {
        Ok(v) => v,
        Err(why) => {
            return Ok(Some(CheckOutcome::Skipped {
                source: ocsp_url,
                why: format!("OCSP signature: {why}"),
            }));
        }
    };
    Ok(Some(CheckOutcome::Status {
        source: ocsp_url,
        status: check_against_ocsp_response(*cert, &verified, ctx.now),
        signature: SignatureCheck::Ok,
        nonce: Some(ocsp_nonce_check(&nonce, basic)),
    }))
}

/// Compare the OCSP responder's echoed nonce against the one we
/// sent (RFC 8954), reporting Ok / mismatch / skipped.
fn ocsp_nonce_check(
    nonce: &ocsp::OcspNonce,
    basic: &ocsp::BasicOcspResponse<'_>,
) -> SignatureCheck {
    let echoed = basic.nonce.as_ref().map(ocsp::ResponseNonce::as_bytes);
    match echoed {
        Some(returned) if returned == nonce.as_bytes() => SignatureCheck::Ok,
        Some(returned) => SignatureCheck::Failed(format!(
            "nonce mismatch: sent {} got {}",
            hex::encode(nonce.as_bytes()),
            hex::encode(returned)
        )),
        None => SignatureCheck::Skipped(
            "responder did not echo the nonce (RFC 8954 makes it optional)".to_owned(),
        ),
    }
}

/// Verify the OCSP responder signature and return the
/// [`ocsp::VerifiedOcspResponse`] -- the only handle from which a
/// revocation status can be read.
///
/// RFC 6960 §4.2.2.2. The responder may sign directly with the CA
/// key, or with a delegated cert the CA has cross-signed. Both
/// paths are tried: first the issuer's public key, then every cert
/// embedded in the response (checking it chains to the issuer
/// before trusting its signature).
fn verify_ocsp_response<'a>(
    basic: &ocsp::BasicOcspResponse<'a>,
    issuer: &Certificate<'_>,
) -> Result<ocsp::VerifiedOcspResponse<'a>, String> {
    if let Ok(verified) = ocsp::VerifiedOcspResponse::verify(basic, *issuer, *issuer) {
        return Ok(verified);
    }
    for embedded_der in &basic.embedded_cert_ders {
        let Ok(embedded_owned) = OwnedCert::from_der(embedded_der) else {
            continue;
        };
        let embedded = embedded_owned.view();
        if let Ok(verified) = ocsp::VerifiedOcspResponse::verify(basic, embedded, *issuer) {
            return Ok(verified);
        }
    }
    Err("response signature did not verify against CA or any embedded responder cert".to_owned())
}

/// Days from `a` to `b` (positive when `b` is in the future).
#[must_use]
#[expect(
    clippy::arithmetic_side_effects,
    clippy::integer_division,
    reason = "der::DateTime is bounded to year 9999, so its Unix-second count fits i64; the difference and /86400 cannot overflow."
)]
pub fn days_between(a: DateTime, b: DateTime) -> i64 {
    let secs = |t: DateTime| i64::try_from(t.unix_duration().as_secs()).unwrap_or(i64::MAX);
    (secs(b) - secs(a)) / 86_400
}

/// The current system-clock instant as a UTC [`DateTime`].
///
/// Total by saturation: a pre-1970 clock maps to the Unix epoch, a
/// post-9999 clock to [`DateTime::INFINITY`] -- neither reachable on
/// a sane host.
#[must_use]
pub fn now_date_time() -> DateTime {
    use core::time::Duration;
    use std::time::{SystemTime, UNIX_EPOCH};
    let secs: u64 = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    DateTime::from_unix_duration(Duration::from_secs(secs)).unwrap_or(DateTime::INFINITY)
}

// ---------- Display ----------

impl CardCheckReport {
    /// Write the "Reader & card" header section (reader id,
    /// ATR, card serial).
    ///
    /// First section in the `Display` output; comes before any
    /// trust-relevant data so the reader knows which physical
    /// card the rest of the report describes.
    fn fmt_reader_card(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "Reader & card:")?;
        writeln!(f, "reader:           {}", self.reader)?;
        writeln!(f, "ATR:              {}", self.atr_hex)?;
        if let Some(serial) = self.identity.best_serial() {
            writeln!(f, "card serial:      {serial}")?;
        }
        writeln!(f)
    }

    /// Write the "Identity" section listing the cardholder
    /// attributes extracted from the auth-cert subject DN
    /// (CN, given/family name, FINUID, etc.).
    ///
    /// Reads `(no auth-cert subject readable)` when the
    /// identity probe couldn't parse anything -- a malformed
    /// auth cert or no auth slot.
    fn fmt_identity(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "Identity:")?;
        if self.identity.is_empty() {
            writeln!(f, "(no auth-cert subject readable)")?;
        } else {
            writeln!(f, "{}", self.identity.to_kv_string())?;
        }
        writeln!(f)
    }

    /// Write the "Card metadata (PKCS#15)" section: token-info
    /// label, manufacturer id, and each `SecurityInfo` from
    /// EF.CardAccess (PACE protocol/version/parameter).
    ///
    /// EF.CardAccess is read at session open without
    /// authentication; this section therefore lights up even
    /// when the cardholder hasn't entered a PIN/CAN yet.
    fn fmt_card_metadata(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "Card metadata (PKCS#15):")?;
        if let Some(label) = &self.token_info.label {
            writeln!(f, "label:            {label}")?;
        }
        if let Some(manuf) = &self.token_info.manufacturer_id {
            writeln!(f, "manufacturer:     {manuf}")?;
        }
        for info in &self.card_access.security_infos {
            writeln!(
                f,
                "PACE protocol:    {} v{} ({})",
                info.protocol.label(),
                info.version,
                info.parameter_label()
            )?;
        }
        writeln!(f)
    }

    /// Write the "Cert slots" section: one block per
    /// `CertReport` (auth, signature, alt slots, root).
    ///
    /// Blank-separated between entries so the operator can
    /// visually slice the output by slot when scanning across
    /// multiple cards. `(no certificates)` reads when the slot
    /// scan returned an empty list.
    fn fmt_cert_slots(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "Cert slots:")?;
        if self.certs.is_empty() {
            writeln!(f, "(no certificates)")?;
        }
        for (i, c) in self.certs.iter().enumerate() {
            if i > 0 {
                writeln!(f)?;
            }
            writeln!(
                f,
                "[cert {}: {}]",
                i.saturating_add(1),
                c.slot_header_label()
            )?;
            write!(f, "{c}")?;
        }
        writeln!(f)
    }

    /// Write the retry-counter section for PIN1, PIN2, and the
    /// shared PUK, plus the PIN-changed flags on citizen FINEID cards.
    ///
    /// The retry-counter probe uses the counter-safe empty-Lc
    /// VERIFY form per FINEID S1 v4.2 §3.5.4, so this
    /// section is safe to run on every `card check` -- it
    /// never decrements the counter.
    fn fmt_pin_counters(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "PIN retry counters:")?;
        writeln!(
            f,
            "PIN references:           {}",
            match self.pin_reference_scheme {
                PinReferenceScheme::Citizen => "citizen (FINEID S1)",
                PinReferenceScheme::Organizational => "organizational (FINEID S4-2)",
                PinReferenceScheme::Estonian => "Estonian eID (EF.AOD)",
            }
        )?;
        match self.pin_reference_scheme {
            PinReferenceScheme::Citizen => {
                writeln!(
                    f,
                    "Basic PIN 1:             {} (changed since manufacture: {}; usage: {}; unblocks: {})",
                    CardCheckHelpers::render_pin_status(self.pin1.as_ref()),
                    CardCheckHelpers::render_pin_changed(self.pin1_changed),
                    CardCheckHelpers::render_usage_counter(self.pin1_policy.as_ref()),
                    CardCheckHelpers::render_unblocking_counter(self.pin1_policy.as_ref()),
                )?;
                writeln!(
                    f,
                    "Signature PIN 2:         {} (changed since manufacture: {}; usage: {}; unblocks: {})",
                    CardCheckHelpers::render_pin_status(self.pin2.as_ref()),
                    CardCheckHelpers::render_pin_changed(self.pin2_changed),
                    CardCheckHelpers::render_usage_counter(self.pin2_policy.as_ref()),
                    CardCheckHelpers::render_unblocking_counter(self.pin2_policy.as_ref()),
                )?;
                writeln!(
                    f,
                    "PUK (shared recovery):    {} (usage: {})",
                    CardCheckHelpers::render_puk_status(self.puk.as_ref()),
                    CardCheckHelpers::render_usage_counter(self.puk_policy.as_ref()),
                )
            }
            PinReferenceScheme::Organizational => {
                writeln!(
                    f,
                    "Basic PIN 1:             {}",
                    CardCheckHelpers::render_pin_status(self.pin1.as_ref()),
                )?;
                writeln!(
                    f,
                    "Signature PIN 2:         {}",
                    CardCheckHelpers::render_pin_status(self.pin2.as_ref()),
                )?;
                writeln!(
                    f,
                    "PUK (shared recovery):    {}",
                    CardCheckHelpers::render_puk_status(self.puk.as_ref()),
                )
            }
            PinReferenceScheme::Estonian => {
                writeln!(
                    f,
                    "Basic PIN 1:             {}",
                    CardCheckHelpers::render_pin_status(self.pin1.as_ref()),
                )?;
                writeln!(
                    f,
                    "Signature PIN 2:         {} (changed since manufacture: {})",
                    CardCheckHelpers::render_pin_status(self.pin2.as_ref()),
                    CardCheckHelpers::render_pin_changed(self.pin2_changed),
                )?;
                if self.pin2_requires_change_before_signing() {
                    let pin2_changeable = self.pin2.is_some_and(|status| {
                        refineid_lib_core::auth::check_retry_floor(
                            PinSlot::Pin2,
                            status,
                            PinReferenceScheme::Estonian,
                        )
                        .is_ok()
                    });
                    if pin2_changeable {
                        writeln!(
                            f,
                            "                         Change PIN 2 so you can sign documents."
                        )?;
                    } else {
                        writeln!(
                            f,
                            "                         Signature PIN 2 is on its last attempt; reset PIN 2 with the PUK before signing."
                        )?;
                    }
                }
                writeln!(
                    f,
                    "PUK (shared recovery):    {}",
                    CardCheckHelpers::render_puk_status(self.puk.as_ref()),
                )
            }
        }
    }

    /// Write the optional eMRTD section (MRZ, DG11/12 fields,
    /// images, security files).
    ///
    /// Three states: present + parsed (emit the full eMRTD
    /// block), absent + error (emit a "FAILED:" line so the
    /// operator can see the read failed), absent + no error
    /// (emit nothing -- the section is opt-in).
    fn fmt_emrtd_block(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (&self.emrtd, &self.emrtd_error) {
            (Some(emrtd), _) => {
                writeln!(f)?;
                CardCheckHelpers::write_emrtd_section(f, emrtd)
            }
            (None, Some(err)) => {
                writeln!(f)?;
                writeln!(f, "eMRTD (read via PACE):")?;
                writeln!(f, "FAILED: {err}")
            }
            (None, None) => Ok(()),
        }
    }
}

impl fmt::Display for CardCheckReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.fmt_reader_card(f)?;
        self.fmt_identity(f)?;
        self.fmt_card_metadata(f)?;
        self.fmt_cert_slots(f)?;
        self.fmt_pin_counters(f)?;
        self.fmt_emrtd_block(f)
    }
}

impl CardCheckHelpers {
    /// Write the MRZ section of the eMRTD report (document
    /// type, country, number, names, DOB, expiry, sex).
    ///
    /// Format mirrors the on-card MRZ field order so a reader
    /// can cross-check against ICAO 9303-3 TD1 line layouts.
    /// Issuing-state coherence is appended when the SOD lets
    /// us cross-check the MRZ country against the DSC issuer.
    fn write_emrtd_mrz(f: &mut fmt::Formatter<'_>, emrtd: &EmrtdPersonalData) -> fmt::Result {
        let m = &emrtd.mrz;
        writeln!(
            f,
            "doc type / country:  {} / {}",
            m.document_type, m.issuing_country
        )?;
        writeln!(f, "document number:     {}", m.document_number)?;
        writeln!(
            f,
            "names:               {} / {}",
            m.primary_identifier.spaced(),
            m.secondary_identifier.spaced()
        )?;
        writeln!(f, "date of birth:       {}", m.date_of_birth)?;
        // The MRZ "date of expiry" is the *document's* expiry, not the
        // holder's -- label it as the card's so it doesn't read as a
        // person attribute sitting next to name / date of birth.
        writeln!(
            f,
            "card expiry:         {}",
            Self::render_mrz_expiry(&m.date_of_expiry)
        )?;
        writeln!(
            f,
            "sex:                 {} ({})",
            // ICAO 9303-3 §4.2.4: MRZ sex byte is one ASCII char
            // from {'M', 'F', '<'}; `char::from(u8)` is lossless.
            char::from(m.sex.as_mrz_byte()),
            m.sex
        )?;
        if let Some(line) =
            render_country_cross_check(&m.issuing_country, SodDer::from_personal_data(emrtd))
        {
            writeln!(f, "issuing state check: {line}")?;
        }
        Ok(())
    }

    /// Write the eMRTD images line (DG2 face JPEG/JPEG2000,
    /// DG7 signature image, DG11/12 document images).
    ///
    /// Reports format + byte length only -- the image bytes
    /// themselves go to `--save-cert-dir` when that flag is
    /// set. Each image type has a stable line so the
    /// operator can diff against a known-good card.
    fn write_emrtd_images(f: &mut fmt::Formatter<'_>, emrtd: &EmrtdPersonalData) -> fmt::Result {
        match &emrtd.face {
            Some(refineid_lib_core::emrtd::DocumentImage::Jpeg(b)) => {
                writeln!(f, "face image (DG2):    JPEG, {} bytes", b.len())?;
            }
            Some(refineid_lib_core::emrtd::DocumentImage::Jpeg2000(b)) => {
                writeln!(f, "face image (DG2):    JPEG2000, {} bytes", b.len())?;
            }
            None => writeln!(f, "face image (DG2):    <none>")?,
        }
        match (&emrtd.signature_image, &emrtd.dg7_der) {
            (Some(refineid_lib_core::emrtd::DocumentImage::Jpeg(b)), _) => {
                writeln!(f, "signature (DG7):     JPEG, {} bytes", b.len())?;
            }
            (Some(refineid_lib_core::emrtd::DocumentImage::Jpeg2000(b)), _) => {
                writeln!(f, "signature (DG7):     JPEG2000, {} bytes", b.len())?;
            }
            (None, Some(raw)) => {
                writeln!(
                    f,
                    "signature (DG7):     {} raw bytes (no JPEG/JP2 magic)",
                    raw.len()
                )?;
            }
            (None, None) => {}
        }
        Ok(())
    }

    /// Write the eMRTD security section: SOD / DG14 / DG15
    /// presence + parsed contents, plus AA and CA outcomes.
    ///
    /// ICAO 9303 Part 10 §4 -- SOD carries the DSC and the
    /// data-group digests, DG14 holds chip-auth
    /// security infos, DG15 the AA public key. Each block
    /// surfaces a byte count + structured parse so the
    /// operator can audit coverage at a glance.
    fn write_emrtd_security(f: &mut fmt::Formatter<'_>, emrtd: &EmrtdPersonalData) -> fmt::Result {
        if let Some(sod) = &emrtd.sod_der {
            writeln!(f, "EF.SOD:              {} bytes", sod.len())?;
        }
        if let Some(dg14) = &emrtd.dg14_der {
            writeln!(f, "DG14 (security):     {} bytes", dg14.len())?;
            if let Ok(dg14_typed) = refineid_lib_core::emrtd::Dg14Bytes::try_from(dg14.as_slice()) {
                for info in refineid_lib_core::emrtd::parse_dg14(dg14_typed) {
                    render_dg14_info(f, &info)?;
                }
            }
        }
        if let Some(dg15) = &emrtd.dg15_der {
            writeln!(f, "DG15 (AA pubkey):    {} bytes", dg15.len())?;
            if let Ok(dg15_typed) = refineid_lib_core::emrtd::Dg15Bytes::try_from(dg15.as_slice())
                && let Some(alg) = parse_subject_public_key_info(
                    &refineid_lib_core::emrtd::parse_dg15_spki(dg15_typed),
                )
            {
                writeln!(f, "                     {}", alg.label())?;
            }
        }
        if let Some(aa) = &emrtd.aa_result {
            writeln!(f, "Active Auth (DG15):  {}", Self::render_aa_outcome(aa))?;
        }
        if let Some(ca) = &emrtd.ca_result {
            writeln!(f, "Chip Auth (DG14):    {}", Self::render_ca_outcome(ca))?;
        }
        Ok(())
    }

    /// Top-level dispatcher for the full eMRTD section.
    ///
    /// Composes the MRZ -> images -> security sub-blocks in
    /// that order; called once from [`CardCheckReport::fmt_emrtd_block`]
    /// when an `EmrtdPersonalData` is present.
    fn write_emrtd_section(f: &mut fmt::Formatter<'_>, emrtd: &EmrtdPersonalData) -> fmt::Result {
        writeln!(f, "eMRTD (read via PACE):")?;
        Self::write_emrtd_mrz(f, emrtd)?;
        Self::write_emrtd_images(f, emrtd)?;
        Self::write_emrtd_security(f, emrtd)
    }
}

impl CertReport {
    /// Label printed in the `[cert N: ...]` header. Uses the discovered
    /// ISO/IEC 7816-15 file identifier when present instead of assuming
    /// a fixed FINEID file identifier.
    #[must_use]
    fn slot_header_label(&self) -> std::borrow::Cow<'_, str> {
        match self.discovered_fid {
            Some([hi, lo]) if self.slot == CertSlot::Authentication => {
                std::borrow::Cow::Owned(format!("authentication (ISO 7816-15 EF.{hi:02X}{lo:02X})"))
            }
            _ => std::borrow::Cow::Borrowed(self.slot.label()),
        }
    }
}

impl fmt::Display for CertReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "  subject CN:       {}",
            self.subject_cn.as_deref().unwrap_or("<absent>")
        )?;
        writeln!(
            f,
            "  issuer CN:        {}",
            self.issuer_cn.as_deref().unwrap_or("<absent>")
        )?;
        writeln!(f, "  serial:           {}", self.serial)?;
        writeln!(f, "  sha256:           {}", self.sha256)?;
        writeln!(
            f,
            "  not before:       {}",
            crate::text::fmt_rfc3339(self.not_before)
        )?;
        writeln!(
            f,
            "  not after:        {}  ({} day{} remaining)",
            crate::text::fmt_rfc3339(self.not_after),
            self.days_until_expiry,
            if self.days_until_expiry == 1 { "" } else { "s" },
        )?;
        if let Some(alg) = self.key_alg {
            writeln!(f, "  public key:       {}", alg.label())?;
        }
        writeln!(f, "  signature alg:    {}", self.signature_alg.label())?;
        if let Some(ku) = self.key_usage {
            writeln!(f, "  key usage:        {}", ku.label())?;
        }
        if !self.eku.is_empty() {
            writeln!(f, "  extended use:     {}", self.eku.join(", "))?;
        }
        for url in &self.crl_urls {
            writeln!(f, "  CRL:              {url}")?;
        }
        for url in &self.ocsp_urls {
            writeln!(f, "  OCSP:             {url}")?;
        }
        for url in &self.ca_issuers_urls {
            writeln!(f, "  CA issuers:       {url}")?;
        }
        for e in &self.san_emails {
            writeln!(f, "  email (SAN):      {e}")?;
        }
        if let Some(check) = &self.chain_check {
            writeln!(
                f,
                "  chain verified:   {}",
                CardCheckHelpers::fmt_signature_check(check)
            )?;
        }
        if let Some(check) = &self.crl_check {
            fmt_check_outcome(f, CheckOutcomeSection::Crl, check)?;
        }
        if let Some(check) = &self.ocsp_check {
            fmt_check_outcome(f, CheckOutcomeSection::Ocsp, check)?;
        }
        Ok(())
    }
}

impl CardCheckHelpers {
    /// Format a [`SignatureCheck`] outcome as a single line.
    ///
    /// `ok` (verified), `skipped (...)` (preconditions
    /// missing), `FAILED (...)` (verification ran and rejected).
    /// The variant text is sourced verbatim from the
    /// underlying check so the operator sees the actual
    /// failure reason, not a translated one.
    fn fmt_signature_check(check: &SignatureCheck) -> String {
        match check {
            SignatureCheck::Ok => "ok".to_owned(),
            SignatureCheck::Skipped(why) => format!("skipped ({why})"),
            SignatureCheck::Failed(why) => format!("FAILED ({why})"),
        }
    }
}

/// Report section for a CRL or OCSP probe.
#[derive(Clone, Copy)]
enum CheckOutcomeSection {
    /// CRL probe section.
    Crl,
    /// OCSP probe section.
    Ocsp,
}

impl CheckOutcomeSection {
    /// Indented prefix for the transport ("via") line.
    const VIA_LINE: &'static str = "    via:            ";

    /// First line prefix for this report section.
    const fn label_line(self) -> &'static str {
        match self {
            Self::Crl => "  CRL check:        ",
            Self::Ocsp => "  OCSP check:       ",
        }
    }
}

/// Render a `CheckOutcome` for a CRL or OCSP probe as the
/// report block (section line + source line + indented fields).
///
/// The CRL and OCSP blocks share this formatter because their
/// outcome shapes are isomorphic (source URL, revocation
/// verdict, signature check, optional nonce check); only the
/// labels differ. Keeping the format in one function means
/// the two sections stay visually aligned in the report.
fn fmt_check_outcome(
    f: &mut fmt::Formatter<'_>,
    section: CheckOutcomeSection,
    outcome: &CheckOutcome,
) -> fmt::Result {
    let label_line = section.label_line();
    let via_line = CheckOutcomeSection::VIA_LINE;
    match outcome {
        CheckOutcome::Status {
            source,
            status,
            signature,
            nonce,
        } => {
            writeln!(
                f,
                "{label_line}{}",
                CardCheckHelpers::fmt_revocation(status)
            )?;
            writeln!(f, "{via_line}{source}")?;
            writeln!(
                f,
                "    signature:    {}",
                CardCheckHelpers::fmt_signature_check(signature)
            )?;
            if let Some(nonce) = nonce {
                writeln!(
                    f,
                    "    nonce:        {}",
                    CardCheckHelpers::fmt_signature_check(nonce)
                )?;
            }
        }
        CheckOutcome::Skipped { source, why } => {
            writeln!(f, "{label_line}skipped ({why})")?;
            writeln!(f, "{via_line}{source}")?;
        }
    }
    Ok(())
}

impl CardCheckHelpers {
    /// Render a [`RevocationStatus`] verdict in the form the
    /// report expects.
    ///
    /// `good` / `unknown` are plain words; `REVOKED` includes
    /// the revocation timestamp and reason code (with the
    /// RFC 5280 §5.3.1 reason label); `stale` indicates the
    /// CRL passed `nextUpdate`; `inapplicable` carries the
    /// caller-supplied reason (e.g. "self-issued root").
    fn fmt_revocation(s: &RevocationStatus) -> String {
        match s {
            RevocationStatus::Good => "good".to_owned(),
            RevocationStatus::Revoked { at, reason } => format!(
                "REVOKED at {} (reason: {})",
                crate::text::fmt_rfc3339(*at),
                reason.map_or_else(|| "<none>".to_owned(), |r| r.to_string())
            ),
            RevocationStatus::Unknown => "unknown".to_owned(),
            RevocationStatus::Inapplicable(why) => format!("inapplicable ({why})"),
            RevocationStatus::Stale => "stale (past nextUpdate)".to_owned(),
            RevocationStatus::NotYetValid => "not yet valid (thisUpdate in future)".to_owned(),
        }
    }
}

impl CardCheckHelpers {
    /// Convert a [`PinStatus`] (or absent probe) into the
    /// human string the PIN-counter section emits.
    ///
    /// `Verified` here means the slot has been verified
    /// earlier in the session (refineid never verifies during
    /// `card check`); `Remaining(n)` is the retry counter;
    /// `Locked` indicates a `63C0` or equivalent (needs PUK).
    /// `None` collapses to "(probe failed)" -- the probe is
    /// best-effort so missing data isn't a hard error.
    fn render_pin_status(s: Option<&PinStatus>) -> String {
        match s {
            Some(PinStatus::Verified) => "verified (this session)".to_owned(),
            Some(PinStatus::Remaining(n)) => format!("{n} retries left"),
            Some(PinStatus::NoInfo) => "no retry information (probably exhausted)".to_owned(),
            Some(PinStatus::Locked) => "BLOCKED -- needs PUK unblock".to_owned(),
            Some(PinStatus::Other(sw)) => format!("unexpected SW={:#06X}", sw.as_u16()),
            None => "(probe failed)".to_owned(),
        }
    }

    /// Convert the typed PUK retry-query outcome to operator text.
    fn render_puk_status(s: Option<&PukStatus>) -> String {
        match s {
            Some(PukStatus::Remaining(n)) => format!("{n} retries left"),
            Some(PukStatus::NoInfo) => "no retry information".to_owned(),
            Some(PukStatus::Locked) => "BLOCKED -- card replacement required".to_owned(),
            Some(PukStatus::Invalidated) => {
                "INVALIDATED -- selected PIN cannot be recovered".to_owned()
            }
            Some(PukStatus::Other(sw)) => format!("unexpected SW={sw:#06X}"),
            None => "(probe failed)".to_owned(),
        }
    }

    /// Human rendering of the card-reported successful-use allowance.
    fn render_usage_counter(policy: Option<&CredentialPolicyCounters>) -> String {
        match policy.map(|value| value.usage) {
            Some(UsageCounter::Exhausted) => "exhausted".to_owned(),
            Some(UsageCounter::Limited(remaining)) => format!("{remaining} left"),
            Some(UsageCounter::NoLimit) => "no limit".to_owned(),
            None => "not reported".to_owned(),
        }
    }

    /// Human rendering of the card-reported PIN recovery allowance.
    fn render_unblocking_counter(policy: Option<&CredentialPolicyCounters>) -> String {
        match policy.map(|value| value.unblocking) {
            Some(UnblockingCounter::Exhausted) => "exhausted".to_owned(),
            Some(UnblockingCounter::Limited(remaining)) => format!("{remaining} left"),
            Some(UnblockingCounter::NoLimit) => "no limit".to_owned(),
            None => "not reported".to_owned(),
        }
    }

    /// Human label for the PIN-changed-since-factory flag.
    ///
    /// FINEID S1 v4.2 §3.15.2 specifies a card-resident
    /// boolean reflecting whether the cardholder has ever
    /// changed the slot's PIN from its factory value. `None`
    /// covers a card that does not return `DF2F` -- the
    /// indeterminate result is surfaced explicitly, not silently
    /// treated as "no".
    const fn render_pin_changed(flag: Option<bool>) -> &'static str {
        match flag {
            Some(true) => "yes",
            Some(false) => "no (still factory value)",
            None => "indeterminate (card did not return DF2F)",
        }
    }
}

/// Render a typed MRZ expiry as `YYYY-MM-DD` plus a "valid for
/// N days" / "EXPIRED N days ago" suffix, per BSI TR-03135-1
/// §4.7.1.
///
/// Century resolution comes from `MrzDate` (50/50 split per
/// ICAO 9303-3 §4.5). For the FINEID expiry-date use case this
/// matches the near-future heuristic for any YY < 50 -- which
/// is true for every FINEID expiry we'll see this side of 2050.
impl CardCheckHelpers {
    /// Render an MRZ expiry as `YYYY-MM-DD` plus a
    /// validity-window suffix.
    ///
    /// BSI TR-03135-1 §4.7.1 -- the report distinguishes "valid;
    /// N days remaining" from "EXPIRED N days ago". MRZ century
    /// resolution is already done by the `MrzDate`
    /// constructor (50/50 split per ICAO 9303-3 §4.5).
    #[must_use]
    fn render_mrz_expiry(date: &refineid_lib_core::identity::MrzDate) -> String {
        // The MrzDate already holds an Iso8601::Date with the year
        // resolved at construction. Read the components through the
        // semantic projection.
        let iso = date.date();
        let now = now_date_time();
        let Ok(expiry) = DateTime::new(iso.year(), iso.month(), iso.day(), 0, 0, 0) else {
            return format!("{iso}  (invalid date)");
        };
        let days = days_between(now, expiry);
        // ISO 8601 Display on the inner Date renders YYYY-MM-DD.
        let resolved = format!("{iso}");
        if days >= 0 {
            format!("{resolved}  (valid; {days} days remaining)")
        } else {
            format!("{resolved}  (EXPIRED {} days ago)", days.saturating_neg())
        }
    }
}

/// Cross-check DG1's [`IcaoCountry`] issuing-state code against
/// the embedded DSC's [`IsoAlpha2`] `countryName`. Per BSI
/// TR-03135-1 §4.6.4.5.
///
/// [`IcaoCountry`]: refineid_lib_core::country::IcaoCountry
/// [`IsoAlpha2`]: refineid_lib_core::country::IsoAlpha2
#[must_use]
fn render_country_cross_check(
    dg1_icao: &refineid_lib_core::country::IcaoCountry,
    sod_der: Option<SodDer<'_>>,
) -> Option<String> {
    let sod = sod_der?;
    let signed_owned = refineid_lib_core::cms::OwnedSignedData::from_der(sod.as_bytes()).ok()?;
    let signed = signed_owned.view();
    let dsc_der = signed.certificates_der.first()?;
    let dsc_owned = OwnedCert::from_der(dsc_der).ok()?;
    let dsc = dsc_owned.view();
    let dsc_country = refineid_lib_core::x509::name_country(dsc.issuer)?;
    let expected_iso = dg1_icao.to_iso_alpha2();
    match expected_iso {
        Some(iso) if iso == dsc_country => Some(format!(
            "{dg1_icao} matches DSC issuer {dsc_country} (ICAO->ISO mapping)"
        )),
        Some(iso) => Some(format!(
            "{dg1_icao} -> {iso} but DSC issuer says {dsc_country} -- MISMATCH"
        )),
        None => Some(format!(
            "{dg1_icao}: no ICAO->ISO mapping in our table (DSC says {dsc_country})"
        )),
    }
}

/// Write one parsed `Dg14SecurityInfo` line into the eMRTD
/// security report block.
///
/// DG14 enumerates the chip-authentication / terminal-
/// authentication / PACE protocols the chip supports
/// (ICAO 9303 Part 11 §9.2.6). Each variant renders to a
/// labelled line; unknown OID variants emit the raw OID hex
/// rather than dropping silently.
fn render_dg14_info(
    f: &mut fmt::Formatter<'_>,
    info: &refineid_lib_core::emrtd::Dg14SecurityInfo,
) -> fmt::Result {
    use refineid_lib_core::emrtd::Dg14SecurityInfo;
    match info {
        Dg14SecurityInfo::ChipAuthenticationInfo {
            protocol_label,
            version,
            ..
        } => {
            let v = version.map_or_else(String::new, |n| format!(" v{n}"));
            writeln!(f, "                     CA protocol: {protocol_label}{v}")?;
        }
        Dg14SecurityInfo::ChipAuthenticationPublicKeyInfo { spki_der, .. } => {
            let alg = parse_subject_public_key_info(spki_der)
                .map_or_else(|| "unknown".to_owned(), PublicKeyAlgorithm::label);
            writeln!(f, "                     CA pubkey:   {alg}")?;
        }
        Dg14SecurityInfo::TerminalAuthenticationInfo { .. } => {
            writeln!(
                f,
                "                     TA info:     present (citizen reader can't use)"
            )?;
        }
        Dg14SecurityInfo::PaceInfo { .. } => {
            writeln!(
                f,
                "                     PACE info:   present (also in EF.CardAccess)"
            )?;
        }
        Dg14SecurityInfo::Other { oid } => {
            writeln!(f, "                     other OID:   {}", hex::encode(oid))?;
        }
    }
    Ok(())
}

impl CardCheckHelpers {
    /// Render a Chip-Authentication outcome as a one-line
    /// string for the eMRTD security block.
    ///
    /// BSI TR-03110-3 §3.4 (CA protocol). The outcome
    /// distinguishes a successful rekey + post-rekey MAC'd
    /// probe ("not cloned") from each failure mode (MSE
    /// rejected, GA rejected, post-rekey probe failed,
    /// unsupported curve / protocol).
    fn render_ca_outcome(o: &refineid_lib_core::ca::CaOutcome) -> String {
        use refineid_lib_core::ca::CaOutcome;
        match o {
            CaOutcome::Verified { protocol_label } => {
                format!(
                    "verified via {protocol_label} -- chip not cloned (post-rekey probe MAC'd ok)"
                )
            }
            CaOutcome::VerificationFailed { detail } => {
                format!("rekey done but post-rekey probe FAILED: {detail}")
            }
            CaOutcome::MseRejected { sw } => {
                format!("card rejected MSE:Set AT (SW={sw:#06X})")
            }
            CaOutcome::GaRejected { sw } => {
                format!("card rejected General Authenticate (SW={sw:#06X})")
            }
            CaOutcome::NoSupportedProtocol => {
                "no supported CA protocol in DG14 (skipped)".to_owned()
            }
            CaOutcome::UnsupportedCurve => "CA pubkey curve not supported (skipped)".to_owned(),
        }
    }
}

impl CardCheckHelpers {
    /// Render an Active-Authentication outcome as a one-line
    /// string for the eMRTD security block.
    ///
    /// ICAO 9303 Part 11 §6.1 (AA protocol). Reports the hash
    /// algorithm and M1 length when verification succeeded;
    /// otherwise names the failure (SPKI parse, INTERNAL
    /// AUTHENTICATE rejected, sig verify failed, AA disabled).
    fn render_aa_outcome(o: &refineid_lib_core::aa::AaOutcome) -> String {
        use refineid_lib_core::aa::AaOutcome;
        use refineid_lib_core::crypto::digest::HashAlg;
        let hash_label = |h: HashAlg| match h {
            HashAlg::Sha1 => "SHA-1",
            HashAlg::Sha256 => "SHA-256",
            HashAlg::Sha384 => "SHA-384",
            HashAlg::Sha512 => "SHA-512",
        };
        match o {
            AaOutcome::Verified { hash, m1_len } => format!(
                "verified ({} hash, {} bytes M1) -- chip not cloned",
                hash_label(*hash),
                m1_len,
            ),
            AaOutcome::CardRejected { sw } => {
                format!("card rejected INTERNAL AUTHENTICATE (SW={sw:#06X})")
            }
            AaOutcome::SignatureInvalid { detail } => {
                format!("signature INVALID -- {detail}")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    //! Unit tests for the pure policy/orchestration logic in
    //! `card_check`: the chain walk against trusted-list anchors,
    //! CRL verdict orchestration, and the human-string renderers.
    //!
    //! No card or network is touched. Certificates and CRLs are
    //! built as DER in-process; the few signature verifications
    //! that must succeed reuse the public DVV G3 roots and G4E
    //! issuing CA kept as fixtures in `test-vectors/`, since a
    //! self-signed root verifies against itself and the G4E
    //! intermediate verifies under the ECC root. Nothing in
    //! `test-vectors/` is an anchor of the production code; a
    //! test names what it anchors on with [`TrustAnchors::new`].
    //! Crate-private typed values (`CommonName`,
    //! `IsoAlpha2`, `CertSerial`) are obtained by parsing built
    //! certs, exactly as production does -- their constructors are
    //! `pub(crate)` to `refineid-lib-core`.
    //!
    //! Tests return [`TestResult`] and propagate through `?` per
    //! the crate-wide no-panic test convention (`test_util`).

    use super::AnchorCert;
    use super::{
        AiaIssuerCert, AiaIssuerCertStatus, CardCheckError, CardCheckHelpers, CardCheckReport,
        CertDer, CheckOutcome, CheckOutcomeSection, FINNISH_LIST_UNAVAILABLE, NO_INTERMEDIATE,
        NOT_ANCHORED, NOT_ANCHORED_NO_LISTS, SignatureCheck, VerifyContext, build_cert_report,
        days_between, fmt_check_outcome, now_date_time, run_chain_check, verify_crl,
    };
    use crate::test_util::{TestResult, check, check_true};
    use crate::trusted_lists::{AnchorSource, FinnishListGap, RunAnchors};
    use alloc::fmt;
    use refineid_doc_sign::crl::OwnedCrl;
    use refineid_doc_sign::revocation::{InapplicableReason, RevocationStatus};
    use refineid_doc_sign::verification::trusted_list::{ListFailure, TrustedListError};
    use refineid_doc_sign::verification::{AnchorRole, GrantedPeriod, TrustAnchor, TrustAnchors};
    use refineid_lib_core::aa::AaOutcome;
    use refineid_lib_core::apdu::status_word::PinRetries;
    use refineid_lib_core::auth::{
        CredentialPolicyCounters, PinReferenceScheme, PinStatus, PukStatus, UnblockingCounter,
        UsageCounter,
    };
    use refineid_lib_core::ca::CaOutcome;
    use refineid_lib_core::card_access::CardAccess;
    use refineid_lib_core::crypto::digest::HashAlg;
    use refineid_lib_core::identity::{CredentialIdentity, MrzDate};
    use refineid_lib_core::pkcs15::{CertSlot, TokenInfo};
    use refineid_lib_core::x509::{DateTime, OwnedCert};

    // ---------- DER construction toolkit ----------
    //
    // Minimal, lint-clean (no panics / casts / indexing) BER/DER
    // builders. They produce structurally-valid TLVs; signature
    // bytes are padding -- the functions under test that verify
    // signatures are driven with the real self-signed roots
    // instead.

    /// `id-at-commonName` OID body (2.5.4.3).
    const OID_CN: [u8; 3] = [0x55, 0x04, 0x03];
    /// `sha256WithRSAEncryption` OID body (1.2.840.113549.1.1.11).
    const OID_SHA256_RSA: [u8; 9] = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B];
    const DER_SHORT_FORM_LIMIT: usize = 0x80;
    const DER_LEN_LONG_ONE: u8 = 0x81;
    const DER_LEN_LONG_TWO: u8 = 0x82;
    const DER_TAG_INTEGER: u8 = 0x02;
    const DER_TAG_OBJECT_IDENTIFIER: u8 = 0x06;
    const DER_TAG_UTF8_STRING: u8 = 0x0C;
    const DER_TAG_UTC_TIME: u8 = 0x17;
    const DER_TAG_SEQUENCE: u8 = 0x30;
    const DER_TAG_SET: u8 = 0x31;
    const DER_TAG_CONTEXT_3: u8 = 0xA3;
    const DER_NULL: [u8; 2] = [0x05, 0x00];
    const CERT_VERSION_V3: [u8; 5] = [0xA0, 0x03, 0x02, 0x01, 0x02];
    const FIXTURE_SPKI_BITS: [u8; 7] = [0x03, 0x05, 0x00, 0xAA, 0xBB, 0xCC, 0xDD];
    const FIXTURE_SIGNATURE_BITS: [u8; 7] = [0x03, 0x05, 0x00, 0xDE, 0xAD, 0xBE, 0xEF];
    const CRL_VERSION_V2: [u8; 1] = [0x01];

    /// Shared DER byte builder for synthetic test fixtures.
    #[derive(Clone)]
    struct FixtureDer(Vec<u8>);

    impl FixtureDer {
        fn empty() -> Self {
            Self(Vec::new())
        }

        fn from_array<const N: usize>(bytes: [u8; N]) -> Self {
            Self(bytes.to_vec())
        }

        fn as_slice(&self) -> &[u8] {
            self.0.as_slice()
        }

        fn len(&self) -> usize {
            self.0.len()
        }

        fn push_der(&mut self, der: &Self) {
            self.0.extend_from_slice(der.as_slice());
        }

        fn push_array<const N: usize>(&mut self, bytes: [u8; N]) {
            self.0.extend_from_slice(&bytes);
        }
    }

    /// The public self-signed DVV G3 RSA root.
    const DVV_ROOT_RSA_DER: &[u8] = include_bytes!("../test-vectors/dvv-gov-root-ca-g3-rsa.der");
    /// The public self-signed DVV G3 ECC root.
    const DVV_ROOT_ECC_DER: &[u8] = include_bytes!("../test-vectors/dvv-gov-root-ca-g3-ecc.der");
    /// The DVV G4E issuing CA, issued by the ECC root.
    const DVV_ISSUING_CA_DER: &[u8] =
        include_bytes!("../test-vectors/fineid-intermediate-01-citizen-g4e.der");

    /// Append a DER definite-length octet sequence for `n`.
    /// Handles the short form, one-byte long form, and two-byte
    /// long form -- enough for every fixture here (all < 64 KiB).
    fn push_len(out: &mut Vec<u8>, n: usize) {
        match u8::try_from(n) {
            Ok(short) if n < DER_SHORT_FORM_LIMIT => out.push(short),
            Ok(short) => out.extend_from_slice(&[DER_LEN_LONG_ONE, short]),
            // Two-byte long form; every fixture here is < 64 KiB.
            Err(_) => {
                let [hi, lo] = u16::try_from(n).unwrap_or(0).to_be_bytes();
                out.extend_from_slice(&[DER_LEN_LONG_TWO, hi, lo]);
            }
        }
    }

    /// Build a single TLV (`tag` + DER length + `value`).
    fn tlv(tag: u8, value: &FixtureDer) -> FixtureDer {
        let mut out = Vec::with_capacity(value.len().saturating_add(4));
        out.push(tag);
        push_len(&mut out, value.len());
        out.extend_from_slice(value.as_slice());
        FixtureDer(out)
    }

    /// Build a single TLV from a fixed-size fixture byte array.
    fn tlv_array<const N: usize>(tag: u8, value: [u8; N]) -> FixtureDer {
        tlv(tag, &FixtureDer::from_array(value))
    }

    /// Wrap `body` as an OID TLV.
    fn oid_tlv<const N: usize>(body: &[u8; N]) -> FixtureDer {
        tlv_array(DER_TAG_OBJECT_IDENTIFIER, *body)
    }

    /// `AlgorithmIdentifier` for `sha256WithRSAEncryption` with the
    /// `NULL` parameters, as a SEQUENCE TLV.
    fn sig_alg_seq() -> FixtureDer {
        let mut body = oid_tlv(&OID_SHA256_RSA);
        body.push_array(DER_NULL);
        tlv(DER_TAG_SEQUENCE, &body)
    }

    /// One `RelativeDistinguishedName` (SET of one ATV) for the
    /// given attribute type OID, value string-tag, and value bytes.
    fn rdn<const OID_LEN: usize, const VAL_LEN: usize>(
        oid_body: &[u8; OID_LEN],
        val_tag: u8,
        val: &[u8; VAL_LEN],
    ) -> FixtureDer {
        let mut atv = oid_tlv(oid_body);
        atv.push_der(&tlv_array(val_tag, *val));
        let atv_seq = tlv(DER_TAG_SEQUENCE, &atv);
        tlv(DER_TAG_SET, &atv_seq)
    }

    /// `RDNSequence` carrying only `CN=cn` (`UTF8String`).
    fn dn_cn<const N: usize>(cn: &[u8; N]) -> FixtureDer {
        tlv(DER_TAG_SEQUENCE, &rdn(&OID_CN, DER_TAG_UTF8_STRING, cn))
    }

    /// A `UTCTime` TLV from a `YYMMDDHHMMSS` string (Z-terminated).
    fn utc_time<const N: usize>(yymmddhhmmss: &[u8; N]) -> FixtureDer {
        let mut body = yymmddhhmmss.to_vec();
        body.push(b'Z');
        tlv(DER_TAG_UTC_TIME, &FixtureDer(body))
    }

    /// Build the smallest parseable v3 certificate DER from the
    /// given serial, issuer/subject DN bytes, and a pre-built
    /// `Extension`-list concatenation (already individual
    /// `Extension` SEQUENCEs, this wraps them in the outer
    /// SEQUENCE + `[3]`). The SPKI and signature are padding.
    fn build_cert<const SERIAL_LEN: usize>(
        serial: [u8; SERIAL_LEN],
        issuer_dn: &FixtureDer,
        subject_dn: &FixtureDer,
        extensions: Option<&FixtureDer>,
    ) -> FixtureDer {
        let sig_alg = sig_alg_seq();
        let spki = {
            let mut body = sig_alg.clone();
            body.push_array(FIXTURE_SPKI_BITS);
            tlv(DER_TAG_SEQUENCE, &body)
        };
        let validity = {
            let mut body = utc_time(b"200101000000");
            body.push_der(&utc_time(b"310101000000"));
            tlv(DER_TAG_SEQUENCE, &body)
        };
        let mut tbs_body = FixtureDer::empty();
        // version [0] EXPLICIT INTEGER 2 (v3)
        tbs_body.push_array(CERT_VERSION_V3);
        tbs_body.push_der(&tlv_array(DER_TAG_INTEGER, serial));
        tbs_body.push_der(&sig_alg);
        tbs_body.push_der(issuer_dn);
        tbs_body.push_der(&validity);
        tbs_body.push_der(subject_dn);
        tbs_body.push_der(&spki);
        if let Some(exts) = extensions {
            let ext_seq = tlv(DER_TAG_SEQUENCE, exts);
            tbs_body.push_der(&tlv(DER_TAG_CONTEXT_3, &ext_seq));
        }
        let tbs = tlv(DER_TAG_SEQUENCE, &tbs_body);
        let mut outer = tbs;
        outer.push_der(&sig_alg);
        outer.push_array(FIXTURE_SIGNATURE_BITS);
        tlv(DER_TAG_SEQUENCE, &outer)
    }

    /// Build a minimal parseable CRL whose `issuer` is `issuer_dn`.
    /// (`thisUpdate`/`nextUpdate` are present for structural validity;
    /// freshness is consulted by `check_against_crl`, not by the
    /// `verify_crl` path these fixtures drive.)
    fn build_crl(issuer_dn: &FixtureDer) -> FixtureDer {
        let sig_alg = sig_alg_seq();
        let mut tbs_body = tlv_array(DER_TAG_INTEGER, CRL_VERSION_V2);
        tbs_body.push_der(&sig_alg);
        tbs_body.push_der(issuer_dn);
        tbs_body.push_der(&utc_time(b"260520120000"));
        tbs_body.push_der(&utc_time(b"310520120000"));
        let tbs = tlv(DER_TAG_SEQUENCE, &tbs_body);
        let mut outer = tbs;
        outer.push_der(&sig_alg);
        outer.push_array(FIXTURE_SIGNATURE_BITS);
        tlv(DER_TAG_SEQUENCE, &outer)
    }

    // ---------- fixture helpers ----------

    /// The decoded DER of the self-signed UN CSCA 2 test vector
    /// (a public self-signed RSA root outside the pin table).
    fn un_root_der() -> Result<Vec<u8>, String> {
        crate::text::decode_cert_pem_or_der(include_bytes!(
            "../test-vectors/icao-pkd-un-csca-2.pem"
        ))
        .ok_or_else(|| "decode UN root PEM".to_owned())
    }

    /// The fixed time of every chain check here.
    fn fixture_now() -> Result<DateTime, String> {
        DateTime::new(2026, 6, 1, 0, 0, 0).map_err(|e| format!("now: {e}"))
    }

    /// Anchors trusted for certificate issuing without bound, as from
    /// lists fetched at the fixture time.
    fn listed(ders: &[&[u8]]) -> Result<RunAnchors, String> {
        let anchors = ders
            .iter()
            .map(|der| {
                let cert = AnchorCert::from_der(der).map_err(|e| format!("anchor parse: {e}"))?;
                TrustAnchor::new(
                    cert,
                    AnchorRole::CertificateIssuing,
                    vec![GrantedPeriod::unbounded()],
                )
                .map_err(|e| e.to_string())
            })
            .collect::<Result<Vec<_>, String>>()?;
        Ok(RunAnchors {
            anchors: TrustAnchors::new(anchors),
            source: AnchorSource::Lists {
                fetched_at: fixture_now()?,
                stale: false,
            },
            finnish_gap: None,
        })
    }

    /// Lists at hand without the Finnish one, which did not arrive.
    fn listed_without_finnish(ders: &[&[u8]]) -> Result<RunAnchors, String> {
        Ok(RunAnchors {
            finnish_gap: Some(FinnishListGap::Failed(ListFailure::NotFetched)),
            ..listed(ders)?
        })
    }

    /// No list at hand: nothing anchors anything.
    fn unlisted() -> RunAnchors {
        RunAnchors {
            anchors: TrustAnchors::default(),
            source: AnchorSource::Unavailable(TrustedListError::NotFetched),
            finnish_gap: None,
        }
    }

    /// A `VerifyContext` over the given on-card certificates and
    /// anchors; the time is fixed and the CRL slot empty.
    fn ctx<'a>(
        root: Option<&'a OwnedCert>,
        issuing_ca: Option<&'a OwnedCert>,
        anchors: &'a RunAnchors,
    ) -> Result<VerifyContext<'a>, String> {
        Ok(VerifyContext {
            offline: false,
            now: fixture_now()?,
            pre_fetched_crl: None,
            root,
            issuing_ca,
            anchors,
        })
    }

    fn parse(der: &[u8]) -> Result<OwnedCert, String> {
        OwnedCert::from_der(der).map_err(|e| format!("cert parse: {e}"))
    }

    fn fetched(der: &[u8]) -> Result<AiaIssuerCertStatus, String> {
        Ok(AiaIssuerCertStatus::Parsed(AiaIssuerCert::from_der(der)?))
    }

    /// Newtype that renders a [`CheckOutcome`] through the
    /// `fmt_check_outcome` formatter for assertion.
    struct ShowOutcome<'a>(&'a CheckOutcome);

    impl fmt::Display for ShowOutcome<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            fmt_check_outcome(f, CheckOutcomeSection::Crl, self.0)
        }
    }

    // ---------- The chain walk against the trusted lists ----------

    #[test]
    fn chain_check_ok_when_the_intermediate_is_a_list_anchor() -> TestResult {
        // The self-signed RSA root as leaf and intermediate: the hop
        // verifies and the intermediate is what the lists name.
        let leaf_owned = parse(DVV_ROOT_RSA_DER)?;
        let anchors = listed(&[DVV_ROOT_RSA_DER])?;
        let ctx = ctx(None, None, &anchors)?;
        check_true(
            matches!(
                run_chain_check(&leaf_owned.view(), &fetched(DVV_ROOT_RSA_DER)?, &ctx),
                SignatureCheck::Ok
            ),
            "a listed intermediate anchors the chain",
        )
    }

    #[test]
    fn chain_check_ok_when_the_leaf_itself_is_a_list_anchor() -> TestResult {
        // The on-card issuing CA slot: the certificate is the anchor,
        // with no intermediate to fetch.
        let leaf_owned = parse(DVV_ISSUING_CA_DER)?;
        let anchors = listed(&[DVV_ISSUING_CA_DER])?;
        let ctx = ctx(None, None, &anchors)?;
        check_true(
            matches!(
                run_chain_check(&leaf_owned.view(), &AiaIssuerCertStatus::Unavailable, &ctx),
                SignatureCheck::Ok
            ),
            "a listed leaf is anchored by itself",
        )
    }

    #[test]
    fn chain_check_uses_the_on_card_issuing_ca_when_nothing_was_fetched() -> TestResult {
        // Offline, or no AIA answer: the on-card EF.4336 stands in as
        // the intermediate. The ECC root plays it, having issued G4E.
        let leaf_owned = parse(DVV_ISSUING_CA_DER)?;
        let on_card = parse(DVV_ROOT_ECC_DER)?;
        let anchors = listed(&[DVV_ROOT_ECC_DER])?;
        let ctx = ctx(None, Some(&on_card), &anchors)?;
        check_true(
            matches!(
                run_chain_check(&leaf_owned.view(), &AiaIssuerCertStatus::Unavailable, &ctx),
                SignatureCheck::Ok
            ),
            "the on-card issuing CA closes the chain",
        )
    }

    #[test]
    fn an_on_card_issuing_ca_that_did_not_issue_the_leaf_is_no_failure() -> TestResult {
        // A dual-algorithm card offline: the RSA leaf's issuer is not
        // the ECC issuing CA on the card, so nothing is checked.
        let leaf_owned = parse(DVV_ROOT_RSA_DER)?;
        let on_card = parse(DVV_ISSUING_CA_DER)?;
        let anchors = listed(&[DVV_ROOT_ECC_DER])?;
        let ctx = ctx(None, Some(&on_card), &anchors)?;
        let outcome = run_chain_check(&leaf_owned.view(), &AiaIssuerCertStatus::Unavailable, &ctx);
        if let SignatureCheck::Skipped(why) = &outcome {
            check(why, &NO_INTERMEDIATE.to_owned(), "skipped, not failed")
        } else {
            Err(format!("expected Skipped, got {outcome:?}").into())
        }
    }

    #[test]
    fn no_list_and_no_intermediate_blames_the_lists() -> TestResult {
        let leaf_owned = parse(DVV_ROOT_RSA_DER)?;
        let anchors = unlisted();
        let ctx = ctx(None, None, &anchors)?;
        let outcome = run_chain_check(&leaf_owned.view(), &AiaIssuerCertStatus::Unavailable, &ctx);
        if let SignatureCheck::Skipped(why) = &outcome {
            check(
                why,
                &NOT_ANCHORED_NO_LISTS.to_owned(),
                "names the missing lists",
            )
        } else {
            Err(format!("expected Skipped, got {outcome:?}").into())
        }
    }

    #[test]
    fn chain_check_skipped_when_no_intermediate_is_at_hand() -> TestResult {
        let leaf_owned = parse(DVV_ISSUING_CA_DER)?;
        let anchors = listed(&[DVV_ROOT_ECC_DER])?;
        let ctx = ctx(None, None, &anchors)?;
        let outcome = run_chain_check(&leaf_owned.view(), &AiaIssuerCertStatus::Unavailable, &ctx);
        if let SignatureCheck::Skipped(why) = &outcome {
            check(
                why,
                &NO_INTERMEDIATE.to_owned(),
                "names the missing issuing CA",
            )
        } else {
            Err(format!("expected Skipped, got {outcome:?}").into())
        }
    }

    #[test]
    fn chain_check_skipped_when_intermediate_unparseable_and_none_on_card() -> TestResult {
        let leaf_owned = parse(DVV_ROOT_RSA_DER)?;
        let anchors = listed(&[DVV_ROOT_ECC_DER])?;
        let ctx = ctx(None, None, &anchors)?;
        let issuer = AiaIssuerCertStatus::ParseFailed("fixture parse failure".to_owned());
        let outcome = run_chain_check(&leaf_owned.view(), &issuer, &ctx);
        if let SignatureCheck::Skipped(why) = &outcome {
            check_true(
                why.contains("intermediate parse"),
                "names the parse failure",
            )
        } else {
            Err(format!("expected Skipped, got {outcome:?}").into())
        }
    }

    #[test]
    fn chain_check_failed_when_leaf_not_signed_by_intermediate() -> TestResult {
        // RSA root as leaf, ECC root as claimed intermediate: the
        // leaf -> intermediate hop cannot verify.
        let leaf_owned = parse(DVV_ROOT_RSA_DER)?;
        let anchors = listed(&[DVV_ROOT_ECC_DER])?;
        let ctx = ctx(None, None, &anchors)?;
        let outcome = run_chain_check(&leaf_owned.view(), &fetched(DVV_ROOT_ECC_DER)?, &ctx);
        if let SignatureCheck::Failed(why) = &outcome {
            check_true(
                why.contains("leaf -> intermediate"),
                "names the failing hop",
            )
        } else {
            Err(format!("expected Failed, got {outcome:?}").into())
        }
    }

    #[test]
    fn chain_check_skipped_when_no_list_is_at_hand() -> TestResult {
        // The hop verifies, but with no trusted list fetched nothing
        // can be anchored: the report blames the lists, not the card.
        let un = un_root_der()?;
        let leaf_owned = parse(&un)?;
        let root_owned = parse(DVV_ROOT_RSA_DER)?;
        let anchors = unlisted();
        let ctx = ctx(Some(&root_owned), None, &anchors)?;
        let outcome = run_chain_check(&leaf_owned.view(), &fetched(&un)?, &ctx);
        if let SignatureCheck::Skipped(why) = &outcome {
            check(
                why,
                &NOT_ANCHORED_NO_LISTS.to_owned(),
                "names the missing lists",
            )
        } else {
            Err(format!("expected Skipped, got {outcome:?}").into())
        }
    }

    #[test]
    fn chain_check_failed_when_the_lists_name_nothing_on_the_chain() -> TestResult {
        // The hop verifies and lists are at hand, but they name
        // neither the UN root nor the on-card DVV root: a hard Failed.
        let un = un_root_der()?;
        let leaf_owned = parse(&un)?;
        let root_owned = parse(DVV_ROOT_RSA_DER)?;
        let anchors = listed(&[DVV_ROOT_ECC_DER])?;
        let ctx = ctx(Some(&root_owned), None, &anchors)?;
        let outcome = run_chain_check(&leaf_owned.view(), &fetched(&un)?, &ctx);
        if let SignatureCheck::Failed(why) = &outcome {
            check(why, &NOT_ANCHORED.to_owned(), "names the unanchored chain")
        } else {
            Err(format!("expected Failed, got {outcome:?}").into())
        }
    }

    #[test]
    fn chain_check_skipped_when_only_the_finnish_list_is_missing() -> TestResult {
        // The hop verifies and other lists are at hand, but the
        // Finnish one did not arrive: no word on the card, so the row
        // is skipped with the list's reason, not FAILED.
        let un = un_root_der()?;
        let leaf_owned = parse(&un)?;
        let root_owned = parse(DVV_ROOT_RSA_DER)?;
        let anchors = listed_without_finnish(&[DVV_ROOT_ECC_DER])?;
        let ctx = ctx(Some(&root_owned), None, &anchors)?;
        let outcome = run_chain_check(&leaf_owned.view(), &fetched(&un)?, &ctx);
        check(
            &CardCheckHelpers::fmt_signature_check(&outcome),
            &format!(
                "skipped ({FINNISH_LIST_UNAVAILABLE}: {})",
                ListFailure::NotFetched
            ),
            "the row names the missing Finnish list and why",
        )
    }

    #[test]
    fn chain_check_failed_on_a_broken_hop_without_the_finnish_list() -> TestResult {
        // A leaf its intermediate did not sign fails whatever the
        // lists hold: a genuine chain failure stays FAILED.
        let leaf_owned = parse(DVV_ROOT_RSA_DER)?;
        let anchors = listed_without_finnish(&[DVV_ROOT_ECC_DER])?;
        let ctx = ctx(None, None, &anchors)?;
        let outcome = run_chain_check(&leaf_owned.view(), &fetched(DVV_ROOT_ECC_DER)?, &ctx);
        if let SignatureCheck::Failed(why) = &outcome {
            check_true(
                why.contains("leaf -> intermediate"),
                "names the failing hop",
            )
        } else {
            Err(format!("expected Failed, got {outcome:?}").into())
        }
    }

    #[test]
    fn the_on_card_root_alone_anchors_nothing() -> TestResult {
        // G4E under the ECC root, both from the card, with lists that
        // name neither: the on-card root is path material only.
        let leaf_owned = parse(DVV_ISSUING_CA_DER)?;
        let root_owned = parse(DVV_ROOT_ECC_DER)?;
        let anchors = listed(&[DVV_ROOT_RSA_DER])?;
        let ctx = ctx(Some(&root_owned), Some(&root_owned), &anchors)?;
        let outcome = run_chain_check(&leaf_owned.view(), &AiaIssuerCertStatus::Unavailable, &ctx);
        if let SignatureCheck::Failed(why) = &outcome {
            check(
                why,
                &NOT_ANCHORED.to_owned(),
                "the root anchors nothing by itself",
            )
        } else {
            Err(format!("expected Failed, got {outcome:?}").into())
        }
    }

    // ---------- CRL verdict orchestration ----------

    #[test]
    fn verify_crl_errors_without_issuer_cert() -> TestResult {
        let crl_der = build_crl(&dn_cn(b"Alice"));
        let owned =
            OwnedCrl::from_der(crl_der.as_slice()).map_err(|e| format!("crl parse: {e}"))?;
        let crl = owned.view();
        let issuer = AiaIssuerCertStatus::Unavailable;
        match verify_crl(&crl, &issuer) {
            Err(why) => check_true(why.contains("no AIA caIssuers"), "names the missing issuer"),
            Ok(_) => Err("verify_crl unexpectedly succeeded without an issuer".into()),
        }
    }

    #[test]
    fn verify_crl_errors_on_issuer_dn_mismatch() -> TestResult {
        let crl_der = build_crl(&dn_cn(b"Alice"));
        let owned =
            OwnedCrl::from_der(crl_der.as_slice()).map_err(|e| format!("crl parse: {e}"))?;
        let crl = owned.view();
        // Issuer cert subject is "Bob" -- different DN than the CRL issuer.
        let issuer = build_cert([0x01], &dn_cn(b"Bob"), &dn_cn(b"Bob"), None);
        let issuer = AiaIssuerCertStatus::Parsed(AiaIssuerCert::from_der(issuer.as_slice())?);
        match verify_crl(&crl, &issuer) {
            Err(why) => check_true(why.contains("does not match"), "names the DN mismatch"),
            Ok(_) => Err("verify_crl unexpectedly succeeded on a DN mismatch".into()),
        }
    }

    #[test]
    fn verify_crl_rejects_non_ca_issuer() -> TestResult {
        const FIXTURE_SERIAL: [u8; 1] = [1];
        let crl_der = build_crl(&dn_cn(b"Alice"));
        let owned =
            OwnedCrl::from_der(crl_der.as_slice()).map_err(|e| format!("crl parse: {e}"))?;
        let crl = owned.view();
        let issuer = build_cert(FIXTURE_SERIAL, &dn_cn(b"Issuer"), &dn_cn(b"Alice"), None);
        let issuer = AiaIssuerCertStatus::Parsed(AiaIssuerCert::from_der(issuer.as_slice())?);
        match verify_crl(&crl, &issuer) {
            Err(why) => check_true(
                why.contains("cRLSign"),
                "rejects issuer without CA basic constraints and cRLSign authorization",
            ),
            Ok(_) => Err("non-CA issuer must not verify a CRL".into()),
        }
    }

    #[test]
    fn verify_crl_reaches_signature_check_on_dn_match() -> TestResult {
        // Real CA issuer with matching subject DN passes both the DN
        // gate and CA/cRLSign authorization, reaching signature
        // verification where the padding signature fails.
        let issuer_owned = parse(DVV_ISSUING_CA_DER)?;
        let issuer_subject = FixtureDer(issuer_owned.view().subject.as_der().to_vec());
        let crl_der = build_crl(&issuer_subject);
        let owned =
            OwnedCrl::from_der(crl_der.as_slice()).map_err(|e| format!("crl parse: {e}"))?;
        let crl = owned.view();
        let issuer = fetched(DVV_ISSUING_CA_DER)?;
        match verify_crl(&crl, &issuer) {
            Err(why) => check_true(
                why.contains("CRL signature"),
                "reached the signature verify stage (not a precondition error)",
            ),
            Ok(_) => Err("padding-signed CRL must not verify".into()),
        }
    }

    #[test]
    fn fmt_check_outcome_renders_status_and_skipped() -> TestResult {
        let status = CheckOutcome::Status {
            source: "http://crl.example/test.crl".to_owned(),
            status: RevocationStatus::Good,
            signature: SignatureCheck::Ok,
            nonce: None,
        };
        let rendered = format!("{}", ShowOutcome(&status));
        check_true(rendered.contains("good"), "status renders the verdict")?;
        check_true(
            rendered.contains("signature:"),
            "status renders the signature line",
        )?;
        check_true(
            rendered.contains("http://crl.example/test.crl"),
            "status renders the source",
        )?;

        let skipped = CheckOutcome::Skipped {
            source: "(pre-fetched file)".to_owned(),
            why: "CRL parse: bad".to_owned(),
        };
        let rendered = format!("{}", ShowOutcome(&skipped));
        check_true(
            rendered.contains("skipped (CRL parse: bad)"),
            "skipped renders the reason",
        )
    }

    #[test]
    fn fmt_revocation_covers_each_status() -> TestResult {
        check(
            CardCheckHelpers::fmt_revocation(&RevocationStatus::Good).as_str(),
            "good",
            "Good",
        )?;
        check(
            CardCheckHelpers::fmt_revocation(&RevocationStatus::Unknown).as_str(),
            "unknown",
            "Unknown",
        )?;
        check_true(
            CardCheckHelpers::fmt_revocation(&RevocationStatus::Stale).contains("stale"),
            "Stale",
        )?;
        check_true(
            CardCheckHelpers::fmt_revocation(&RevocationStatus::NotYetValid)
                .contains("not yet valid"),
            "NotYetValid",
        )?;
        let at = DateTime::new(2026, 1, 2, 3, 4, 5).map_err(|e| format!("date: {e}"))?;
        check_true(
            CardCheckHelpers::fmt_revocation(&RevocationStatus::Revoked { at, reason: None })
                .contains("REVOKED at"),
            "Revoked",
        )?;
        check_true(
            CardCheckHelpers::fmt_revocation(&RevocationStatus::Inapplicable(
                InapplicableReason::CrlIssuerMismatch,
            ))
            .contains("inapplicable"),
            "Inapplicable",
        )
    }

    #[test]
    fn fmt_signature_check_covers_each_variant() -> TestResult {
        check(
            CardCheckHelpers::fmt_signature_check(&SignatureCheck::Ok).as_str(),
            "ok",
            "Ok",
        )?;
        check(
            CardCheckHelpers::fmt_signature_check(&SignatureCheck::Skipped("offline".to_owned()))
                .as_str(),
            "skipped (offline)",
            "Skipped",
        )?;
        check(
            CardCheckHelpers::fmt_signature_check(&SignatureCheck::Failed("bad sig".to_owned()))
                .as_str(),
            "FAILED (bad sig)",
            "Failed",
        )
    }

    // ---------- PIN / outcome / arithmetic renderers ----------

    #[test]
    fn render_pin_status_covers_each_variant() -> TestResult {
        check_true(
            CardCheckHelpers::render_pin_status(Some(&PinStatus::Verified)).contains("verified"),
            "Verified",
        )?;
        let three = PinRetries::from_nibble(3).ok_or("3 is a valid nibble")?;
        check_true(
            CardCheckHelpers::render_pin_status(Some(&PinStatus::Remaining(three)))
                .contains("3 retries left"),
            "Remaining",
        )?;
        check_true(
            CardCheckHelpers::render_pin_status(Some(&PinStatus::Locked)).contains("BLOCKED"),
            "Locked",
        )?;
        check_true(
            CardCheckHelpers::render_pin_status(Some(&PinStatus::NoInfo)).contains("no retry"),
            "NoInfo",
        )?;
        check_true(
            CardCheckHelpers::render_pin_status(None).contains("probe failed"),
            "absent probe",
        )
    }

    #[test]
    fn render_puk_status_covers_counter_and_terminal_states() -> TestResult {
        let four = PinRetries::from_nibble(4).ok_or("4 is a valid nibble")?;
        check_true(
            CardCheckHelpers::render_puk_status(Some(&PukStatus::Remaining(four)))
                .contains("4 retries left"),
            "PUK remaining",
        )?;
        check_true(
            CardCheckHelpers::render_puk_status(Some(&PukStatus::Locked)).contains("BLOCKED"),
            "PUK locked",
        )?;
        check_true(
            CardCheckHelpers::render_puk_status(Some(&PukStatus::Invalidated))
                .contains("INVALIDATED"),
            "PUK invalidated",
        )?;
        check_true(
            CardCheckHelpers::render_puk_status(None).contains("probe failed"),
            "PUK absent probe",
        )
    }

    #[test]
    fn render_policy_counters_reports_card_no_limit() -> TestResult {
        let policy = CredentialPolicyCounters {
            usage: UsageCounter::NoLimit,
            unblocking: UnblockingCounter::NoLimit,
        };
        check(
            CardCheckHelpers::render_usage_counter(Some(&policy)).as_str(),
            "no limit",
            "usage",
        )?;
        check(
            CardCheckHelpers::render_unblocking_counter(Some(&policy)).as_str(),
            "no limit",
            "unblocking",
        )
    }

    #[test]
    fn render_pin_changed_covers_each_state() -> TestResult {
        check(
            CardCheckHelpers::render_pin_changed(Some(true)),
            "yes",
            "changed",
        )?;
        check_true(
            CardCheckHelpers::render_pin_changed(Some(false)).contains("factory"),
            "factory",
        )?;
        check_true(
            CardCheckHelpers::render_pin_changed(None).contains("indeterminate"),
            "indeterminate",
        )
    }

    #[test]
    fn render_ca_outcome_covers_each_variant() -> TestResult {
        check_true(
            CardCheckHelpers::render_ca_outcome(&CaOutcome::Verified {
                protocol_label: "id-CA-ECDH-AES-CBC-CMAC-256",
            })
            .contains("not cloned"),
            "Verified",
        )?;
        check_true(
            CardCheckHelpers::render_ca_outcome(&CaOutcome::VerificationFailed {
                detail: "MAC mismatch".to_owned(),
            })
            .contains("FAILED"),
            "VerificationFailed",
        )?;
        check_true(
            CardCheckHelpers::render_ca_outcome(&CaOutcome::MseRejected { sw: 0x6A80 })
                .contains("MSE:Set AT"),
            "MseRejected",
        )?;
        check_true(
            CardCheckHelpers::render_ca_outcome(&CaOutcome::GaRejected { sw: 0x6A80 })
                .contains("General Authenticate"),
            "GaRejected",
        )?;
        check_true(
            CardCheckHelpers::render_ca_outcome(&CaOutcome::NoSupportedProtocol)
                .contains("no supported"),
            "NoSupportedProtocol",
        )?;
        check_true(
            CardCheckHelpers::render_ca_outcome(&CaOutcome::UnsupportedCurve)
                .contains("not supported"),
            "UnsupportedCurve",
        )
    }

    #[test]
    fn render_aa_outcome_covers_each_variant() -> TestResult {
        check_true(
            CardCheckHelpers::render_aa_outcome(&AaOutcome::Verified {
                hash: HashAlg::Sha256,
                m1_len: 202,
            })
            .contains("SHA-256"),
            "Verified",
        )?;
        check_true(
            CardCheckHelpers::render_aa_outcome(&AaOutcome::CardRejected { sw: 0x6982 })
                .contains("INTERNAL AUTHENTICATE"),
            "CardRejected",
        )?;
        check_true(
            CardCheckHelpers::render_aa_outcome(&AaOutcome::SignatureInvalid {
                detail: "bad trailer".to_owned(),
            })
            .contains("INVALID"),
            "SignatureInvalid",
        )
    }

    #[test]
    fn days_between_is_signed_and_symmetric() -> TestResult {
        let a = DateTime::new(2026, 1, 1, 0, 0, 0).map_err(|e| format!("a: {e}"))?;
        let b = DateTime::new(2026, 1, 11, 0, 0, 0).map_err(|e| format!("b: {e}"))?;
        check(&days_between(a, b), &10, "10 days forward")?;
        check(&days_between(b, a), &-10, "10 days backward is negative")?;
        check(&days_between(a, a), &0, "same instant is zero")
    }

    #[test]
    fn now_date_time_is_a_sane_recent_instant() -> TestResult {
        let now = now_date_time();
        check_true(now.year() >= 2024, "clock is not before 2024")?;
        check_true(now.year() <= 9999, "clock is within DateTime range")
    }

    #[test]
    fn render_mrz_expiry_distinguishes_valid_from_expired() -> TestResult {
        // YY < 50 resolves to the 2000s (ICAO 9303-3 sec.4.5). 2049 is
        // future relative to any plausible run date; 2020 is past.
        let future = MrzDate::from_mrz_yymmdd(*b"491231").map_err(|e| format!("future: {e}"))?;
        let rendered = CardCheckHelpers::render_mrz_expiry(&future);
        check_true(
            rendered.contains("2049-12-31"),
            "renders the resolved ISO date",
        )?;
        check_true(rendered.contains("valid"), "future expiry reads as valid")?;
        let past = MrzDate::from_mrz_yymmdd(*b"200101").map_err(|e| format!("past: {e}"))?;
        check_true(
            CardCheckHelpers::render_mrz_expiry(&past).contains("EXPIRED"),
            "past expiry reads as EXPIRED",
        )
    }

    #[test]
    fn card_check_error_display_is_prefixed() -> TestResult {
        let err = CardCheckError::CertParse("bad tag".to_owned());
        check(
            format!("{err}").as_str(),
            "cert parse: bad tag",
            "CertParse display",
        )?;
        let err = CardCheckError::Rng("no entropy".to_owned());
        check_true(
            format!("{err}").contains("OS RNG unavailable"),
            "Rng display",
        )
    }

    #[test]
    fn estonian_pin_counters_render_pin2_changed_flag_without_fineid_metadata() -> TestResult {
        const ESTONIAN_PRISTINE_RETRIES: u8 = 3;
        let pristine = PinRetries::from_nibble(ESTONIAN_PRISTINE_RETRIES)
            .ok_or("3 is a valid retry nibble")?;
        let mut report = CardCheckReport {
            reader: "Test Reader".to_owned(),
            identity: CredentialIdentity::new(),
            atr_hex: String::new(),
            token_info: TokenInfo::default(),
            card_access: CardAccess::default(),
            certs: Vec::new(),
            pin_reference_scheme: PinReferenceScheme::Estonian,
            pin1: Some(PinStatus::Remaining(pristine)),
            pin2: Some(PinStatus::Remaining(pristine)),
            puk: Some(PukStatus::Remaining(pristine)),
            pin1_policy: None,
            pin2_policy: None,
            puk_policy: None,
            pin1_changed: None,
            pin2_changed: Some(false),
            emrtd: None,
            emrtd_error: None,
        };
        check_true(
            report.pin2_requires_change_before_signing(),
            "unchanged Estonian PIN 2 requires change before signing",
        )?;
        let rendered = format!("{report}");
        check_true(
            rendered.contains("Estonian eID (EF.AOD)"),
            "names Estonian scheme",
        )?;
        check_true(
            rendered.contains("Basic PIN 1:             3 retries left\n"),
            "PIN1 shows retries without FINEID DF2F metadata",
        )?;
        check_true(
            rendered
                .contains("Signature PIN 2:         3 retries left (changed since manufacture:"),
            "PIN2 shows retries and changed flag",
        )?;
        check_true(
            rendered.contains("Change PIN 2 so you can sign documents."),
            "unchanged PIN2 prints signing blocker notice",
        )?;
        check_true(
            rendered.contains("PUK (shared recovery):    3 retries left\n"),
            "PUK shows retries without FINEID usage metadata",
        )?;

        report.pin2_changed = Some(true);
        check_true(
            !report.pin2_requires_change_before_signing(),
            "changed Estonian PIN 2 allows signing",
        )?;
        let rendered_changed = format!("{report}");
        check_true(
            !rendered_changed.contains("Change PIN 2 so you can sign documents."),
            "changed PIN2 omits signing blocker notice",
        )
    }

    #[test]
    fn discovered_iso7816_15_auth_cert_label_does_not_claim_fineid_fid() -> TestResult {
        const ESTONIAN_AUTH_FID: [u8; 2] = [0x34, 0x01];
        let anchors = listed(&[DVV_ROOT_RSA_DER])?;
        let ctx = ctx(None, None, &anchors)?;
        let der = CertDer::new(DVV_ROOT_RSA_DER.to_vec());

        let discovered = build_cert_report(
            CertSlot::Authentication,
            Some(ESTONIAN_AUTH_FID),
            &der,
            &ctx,
        )?;
        let discovered_label = discovered.slot_header_label();
        check(
            discovered_label.as_ref(),
            "authentication (ISO 7816-15 EF.3401)",
            "discovered auth cert header label",
        )?;

        let fineid = build_cert_report(CertSlot::Authentication, None, &der, &ctx)?;
        check(
            fineid.slot_header_label().as_ref(),
            CertSlot::Authentication.label(),
            "FINEID auth cert header label",
        )
    }
}
