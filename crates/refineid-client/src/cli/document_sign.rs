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

//! `document sign` typed arguments.
//!
//! The bare `card sign-{auth,qualified}` verbs hand back the signature
//! the card computed and nothing else, which is only useful to someone
//! who already knows what to wrap it in. This produces the wrapped
//! form: a signed PDF, a container, a `CMS` structure -- something a
//! counterparty can open.

use core::cell::Cell;
use std::path::PathBuf;

use refineid_doc_sign::cades::SigningTime;
use refineid_doc_sign::document::Format;
use refineid_doc_sign::pades::{SignatureMetadata, StampLanguage, VisibleSignature};
use refineid_doc_sign::pin::{PinEntryError, PinRole, PromptedPin};
use refineid_doc_sign::remote::PhoneSignOptions;
use refineid_doc_sign::service::reader::{ReaderSignError, SignOptions};
use refineid_doc_sign::service::{
    BaselineLevel, DEFAULT_TIMESTAMP_AUTHORITY, DocumentRequest,
    EU_QUALIFIED_TIMESTAMP_AUTHORITIES, SignOutput, SignReport, SignSlot, SigningBuild,
    SigningDevice,
};
use refineid_doc_sign::signed_name::PendingSignedName;
use refineid_doc_sign::x509::DateTime;
use refineid_lib_core::can::Can;
use refineid_rapp_core::ids::PairId;

use super::{ArgParseError, argv::RemainingArgv, verb::VerbTag};
use crate::exit_status::ExitStatus;
use crate::phone_sign::SigningSource;

/// What `refineid document sign help`
/// prints. The man page refineid(1) carries the same facts.
pub const HELP: &str = "\
usage: refineid document sign FILE [FILE ...] [--format F] [--out PATH]
                [--slot S] [--reason T] [--location T] [--reader SUBSTR]
                [--no-stamp] [--timestamp U ...]

Sign FILE into a format a counterparty can open. Several PDFs are
signed one by one, each with its own seal; any other set, or a
container --format, goes into one container under one signature.
PIN2 and the qualified-signature key by default, asked once for the
whole run. With no card in a reader, the paired phone signs: PIN2 is
typed on the phone. Prints nothing on success; -v shows each step.
  --format F    pades          signature inside the PDF
                cades          CMS, document attached
                cades-detached CMS, document left outside
                asice | bdoc   ASiC-E container with XAdES
                asice-cades    ASiC-E container with CAdES
                Default: pades when every FILE is a PDF, asice
                otherwise. A one-file format signs each FILE.
  --out P       the finished document; only when one is made.
                Default: '<stem>-signed-<UTC time>.<ext>' beside the
                FILE, or beside the first FILE with stem 'portfolio'
                for a container of several. The time is the
                signature timestamp's, else the clock's.
  --slot S      qualified (default) or auth
  --reason T    PAdES /Reason
  --location T  PAdES /Location
  --reader S    narrow to readers whose name contains S
  --no-stamp    no red seal asking the reader to check the
                document's electronic signature; the signature
                stays invisible
Signs at LTA (embedded evidence plus archive timestamp), for every
format, the only level a release build writes: when the evidence or
the archive timestamp cannot be had, nothing is written. A
development build writes the level it reached as
'<name>-dev-<level>.<ext>' and says
why on stderr.
  --timestamp U   RFC 3161 timestamp authority URL, or a named set.
                  Default: http://timestamp.sectigo.com/qualified.
                  Repeat for alternatives; a failed answer is
                  skipped, and signing fails when none remains.
                  --timestamp eu-qualified names public EU endpoints.
";

/// This verb's tag, for error messages.
const CMD: VerbTag = VerbTag::DocumentSign;

/// What marks an argument as an option rather than an input path.
const OPTION_PREFIX: &str = "--";
/// Why a long-term signing is refused before the card is touched when
/// no anchor is at hand; the trusted lists' state follows.
const NO_ANCHOR: &str = "no trust anchor for the signer's chain: no card CA certificate is \
cached or readable, and the trusted lists are not at hand";

/// Parsed `document sign FILE [FILE ...] [--format F] [--out PATH]
/// [--slot auth|qualified] [--reason TEXT] [--location TEXT]
/// [--reader SUBSTR]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DocumentSignArgs {
    /// Which format to produce (`--format`). Without it, PDFs are
    /// signed as `PAdES`, one by one, and anything else as one
    /// `ASiC-E` with `XAdES` container.
    pub format: Format,
    /// Files to sign, in the order given (positional, at least one).
    /// A one-file format signs each; a container holds them all.
    pub inputs: Vec<PathBuf>,
    /// Where the finished document goes (`--out`); only when the run
    /// makes one document.
    ///
    /// `None` names each with
    /// [`PendingSignedName`] once it is signed,
    /// since the name carries the signature timestamp's time.
    pub output: Option<PathBuf>,
    /// Which key signs.
    ///
    /// Defaults to the qualified-signature slot. That is the one whose
    /// certificate carries a non-repudiation key usage, which is what
    /// makes the result a signature rather than a proof of presence;
    /// the authentication key is available for the cases where a
    /// counterparty asks for it specifically.
    pub slot: SignSlot,
    /// `PAdES` `/Reason` (`--reason`).
    pub reason: Option<String>,
    /// `PAdES` `/Location` (`--location`).
    pub location: Option<String>,
    /// Optional substring match against reader names (`--reader`).
    pub reader_filter: Option<String>,
    /// Add an archive timestamp over the finished document: level
    /// LTA. Always set; a release build signs at no other level.
    ///
    /// `PAdES` archives with a document timestamp revision; `ASiC-E`
    /// with `CAdES` with a second manifest and a token over it; `ASiC-E`
    /// with `XAdES` with an `ArchiveTimeStamp`; `CAdES` with an
    /// `archive-time-stamp-v3` attribute.
    pub archive: bool,
    /// Draw the seal asking the reader to check the document's
    /// electronic signature, its middle lines in the language of the
    /// process locale (default; `--no-stamp` leaves the signature
    /// invisible). Only `PAdES` has a page.
    pub stamp: bool,
    /// Embed the chain and revocation answers, which LTA archives.
    /// Always set; every signature carries the evidence to check it
    /// after the certificate expires.
    pub long_term: bool,
    /// RFC 3161 Time Stamp Authority URLs (`--timestamp`, repeatable),
    /// never empty: the default authority stands in when none is
    /// named. A third party attests the signature existed by then,
    /// which is what keeps it checkable after the certificate expires.
    ///
    /// Repeating it adds independent attestations of the same
    /// signature. They are alternatives: the signature keeps a proven
    /// time while any one of the authorities is still trusted, which
    /// is worth having when the certificate outlives the news cycle of
    /// any particular trust service provider.
    pub timestamp_authorities: Vec<String>,
}

impl DocumentSignArgs {
    /// Execute the verb. Silent on success; `verbose` prints the step
    /// report.
    #[must_use]
    pub fn run(self, verbose: bool) -> std::process::ExitCode {
        let Self {
            format,
            inputs,
            output,
            slot,
            reason,
            location,
            reader_filter,
            timestamp_authorities,
            long_term,
            archive,
            stamp,
        } = self;
        let cmd = CMD.label();
        // Every input is checked before the card is touched or a PIN
        // is asked: a run that will fail on its third file fails before
        // the first signature.
        if let Err(message) = check_inputs(&inputs) {
            eprintln!("{cmd}: {message}");
            return ExitStatus::RuntimeFailure.into();
        }
        crate::doc_sign_http::install();
        let now = refineid_doc_sign::now_date_time();
        let jobs = jobs_for(format, inputs, output, now);
        let several = jobs.len() > 1;
        let metadata = SignatureMetadata {
            reason,
            location,
            visible_signature: (stamp && format == Format::Pades)
                .then(|| VisibleSignature::verification(StampLanguage::for_process_locale())),
            ..SignatureMetadata::default()
        };
        let signing_time = signing_time_at(now);
        let level = Level {
            format,
            long_term,
            archive,
        };
        // The phone signs only with its card's qualified key, and only
        // when no reader here holds a card; a reader on the command line
        // names a reader.
        let phone = (slot == SignSlot::Qualified && reader_filter.is_none())
            .then(crate::phone_sign::current_source);
        // The anchors the long-term material may end at: the card's CA
        // certificates and the trusted lists' certificate-issuing
        // anchors, gathered before the reader is opened for signing. A
        // run that collects material and has none is refused here with
        // the reason, where core would refuse it without one.
        // A level-B signature collects none and asks for none.
        let signer_anchors = if long_term || archive {
            let anchors = match phone {
                Some(SigningSource::Phone(_)) => crate::signer_anchors::for_phone(now),
                Some(SigningSource::Reader) | None => {
                    crate::signer_anchors::for_card(reader_filter.as_deref(), now)
                }
            };
            // A development build lets core lower the level instead.
            if anchors.is_empty() && SigningBuild::THIS == SigningBuild::Release {
                eprintln!("{cmd}: {NO_ANCHOR}: {}", anchors.lists);
                return ExitStatus::RuntimeFailure.into();
            }
            anchors.ders
        } else {
            Vec::new()
        };
        let request = |additional_inputs: Vec<PathBuf>| DocumentRequest {
            format,
            additional_inputs,
            signing_time,
            metadata: metadata.clone(),
            signer_anchors: signer_anchors.clone(),
            timestamp_authorities: timestamp_authorities.clone(),
            timestamp_credentials: None,
            long_term,
            archive,
            build: SigningBuild::THIS,
        };
        if let Some(SigningSource::Phone(pair_id)) = phone {
            return sign_on_phone(cmd, verbose, pair_id, jobs, &request, &level).into();
        }
        // One PIN for the run: the first document asks for it at its
        // point of use, once the card is in hand; the rest repeat it.
        // A prompt that ends without a PIN has already told the
        // operator why; the status it maps to is kept here.
        let entry_status = Cell::new(None);
        let mut pin = PromptedPin::new(|role| {
            let (env_var, prompt) = match role {
                PinRole::Pin1 => ("REFINEID_PIN1", super::util::PROMPT_PIN1),
                PinRole::Pin2 => ("REFINEID_PIN2", super::util::PROMPT_PIN2),
            };
            let entered =
                super::util::pin_env_or_prompt(cmd, env_var, prompt).map_err(|status| {
                    entry_status.set(Some(status));
                    PinEntryError::Cancelled
                })?;
            crate::doc_sign_bridge::pin(&entered).map_err(PinEntryError::NotAPin)
        });

        let backend = refineid_pcsc::PcscBackend;
        // The CAN is asked for at the terminal when a contactless card
        // first reports the PACE seal, then kept for the rest of the run.
        let mut can: Option<Can> = None;
        let mut worst = ExitStatus::Ok;
        for job in jobs {
            let mut inputs = job.inputs;
            let primary = inputs.remove(0);
            let options = |can: Option<Can>| SignOptions {
                input: primary.clone(),
                output: job.output.clone(),
                slot,
                save_cert: None,
                reader_filter: reader_filter.clone(),
                can: can.as_ref().and_then(crate::doc_sign_bridge::can),
                // The CLI signs whichever card is present; there is no
                // prior inspection view to bind to.
                expected_serial: None,
                document: Some(request(inputs.clone())),
            };

            let mut result =
                refineid_doc_sign::service::reader::sign(&backend, options(can), &mut pin);
            // Same contactless retry as the bare sign verbs: the PACE
            // seal is reported by the first SELECT, before any PIN
            // counter has been touched.
            if matches!(result, Err(ReaderSignError::NeedCan))
                && let Some(prompted) = super::util::prompt_can_if_tty()
            {
                can = Some(prompted);
                result = refineid_doc_sign::service::reader::sign(&backend, options(can), &mut pin);
            }
            let stop = stops_the_run(&result);
            let name = several.then(|| primary.display().to_string());
            let status = report_outcome(
                cmd,
                verbose,
                result,
                &level,
                entry_status.get(),
                name.as_deref(),
            );
            // The run's status is its first failure's, unless a later
            // one ended the run: that is the one to act on.
            if stop || (status != ExitStatus::Ok && worst == ExitStatus::Ok) {
                worst = status;
            }
            if stop {
                break;
            }
        }
        worst.into()
    }

    /// Parse the post-subcommand argv slice.
    ///
    /// `--timestamp` takes a URL or the name of a set; the private
    /// `expand_authority` helper applies that distinction.
    ///
    /// Arguments starting with `--` are options; every other argument
    /// is a file to sign.
    ///
    /// # Errors
    /// [`ArgParseError`] for any shape violation, including no file to
    /// sign or an unknown option.
    pub fn parse(argv: RemainingArgv) -> Result<Self, ArgParseError> {
        let mut format_raw: Option<String> = None;
        let mut inputs: Vec<PathBuf> = Vec::new();
        let mut output: Option<PathBuf> = None;
        let mut slot_raw: Option<String> = None;
        let mut reason: Option<String> = None;
        let mut location: Option<String> = None;
        let mut reader_filter: Option<String> = None;
        let mut timestamp_authorities: Vec<String> = Vec::new();
        let mut no_stamp = false;

        let tokens = argv.into_vec();
        let mut iter = tokens.iter();
        while let Some(arg) = iter.next() {
            let mut value_for = |flag: &'static str| {
                iter.next()
                    .ok_or(ArgParseError::MissingValue { cmd: CMD, flag })
            };
            match arg.as_str() {
                "--format" => format_raw = Some(value_for("--format")?.clone()),
                "--out" => output = Some(PathBuf::from(value_for("--out")?)),
                "--slot" => slot_raw = Some(value_for("--slot")?.clone()),
                "--reason" => reason = Some(value_for("--reason")?.clone()),
                "--location" => location = Some(value_for("--location")?.clone()),
                "--reader" => reader_filter = Some(value_for("--reader")?.clone()),
                "--timestamp" => {
                    let value = value_for("--timestamp")?.clone();
                    for url in expand_authority(&value)? {
                        // Asking one authority twice yields two tokens
                        // from the same unit under the same anchor,
                        // which is a round trip for no extra evidence.
                        if !timestamp_authorities.contains(&url) {
                            timestamp_authorities.push(url);
                        }
                    }
                }
                "--no-stamp" => no_stamp = true,
                other if other.starts_with(OPTION_PREFIX) => {
                    return Err(ArgParseError::Unexpected {
                        cmd: CMD,
                        got: other.to_owned(),
                    });
                }
                path => inputs.push(PathBuf::from(path)),
            }
        }

        Self::resolve(
            format_raw,
            inputs,
            output,
            slot_raw.as_deref(),
            reason,
            location,
            reader_filter,
            timestamp_authorities,
            no_stamp,
        )
    }

    /// Turn the collected flags into typed arguments.
    ///
    /// Split from the loop above because the two do different jobs: one
    /// reads tokens, the other decides whether what they add up to is a
    /// command that can run.
    #[expect(
        clippy::too_many_arguments,
        reason = "one parameter per flag; bundling them into a struct would name the same fields twice"
    )]
    fn resolve(
        format_raw: Option<String>,
        inputs: Vec<PathBuf>,
        output: Option<PathBuf>,
        slot_raw: Option<&str>,
        reason: Option<String>,
        location: Option<String>,
        reader_filter: Option<String>,
        mut timestamp_authorities: Vec<String>,
        no_stamp: bool,
    ) -> Result<Self, ArgParseError> {
        // The Sectigo qualified endpoint is the default across the
        // first-party RefineID clients.
        if timestamp_authorities.is_empty() {
            timestamp_authorities.push(DEFAULT_TIMESTAMP_AUTHORITY.to_owned());
        }
        if inputs.is_empty() {
            return Err(ArgParseError::Required {
                cmd: CMD,
                name: "FILE",
            });
        }
        let format = match format_raw.as_deref() {
            None => default_format(&inputs),
            Some(raw) => parse_format(raw)?,
        };
        // Caught here rather than at the card, so a mistyped command
        // costs nothing: a PIN prompt the operator answers before
        // being told the arguments were wrong is a PIN typed for
        // nothing.
        if output.is_some() && format.is_single_file() && inputs.len() > 1 {
            return Err(ArgParseError::BadValue {
                cmd: CMD,
                flag: "--out",
                value: format!("{} files", inputs.len()),
                reason: "one name for several documents; use asice to make one container"
                    .to_owned(),
            });
        }
        let slot = match slot_raw {
            None | Some("qualified") => SignSlot::Qualified,
            Some("auth") => SignSlot::Authentication,
            Some(other) => {
                return Err(ArgParseError::BadValue {
                    cmd: CMD,
                    flag: "--slot",
                    value: other.to_owned(),
                    reason: "expected auth or qualified".to_owned(),
                });
            }
        };
        let (long_term, archive) = levels_for(format);

        Ok(Self {
            format,
            inputs,
            output,
            slot,
            reason,
            location,
            reader_filter,
            archive,
            long_term,
            timestamp_authorities,
            stamp: !no_stamp,
        })
    }
}

/// The ETSI level the requested options add up to.
fn describe_level(timestamp_tokens: usize, long_term: bool, archive: bool) -> String {
    // A successful archive operation adds exactly one outer token. It
    // may come from the same authority as an inner signature token, so
    // do not report the total token count as distinct authorities.
    let signature_timestamps = timestamp_tokens.saturating_sub(usize::from(archive));
    let plural = if signature_timestamps == 1 {
        "authority"
    } else {
        "authorities"
    };
    match (signature_timestamps, long_term, archive) {
        (0, _, _) => "B (time claimed by the signer)".to_owned(),
        (n, false, _) => format!("B-T (time attested by {n} timestamp {plural})"),
        (n, true, false) => {
            format!("B-LT (time attested by {n} timestamp {plural}, evidence embedded)")
        }
        (n, true, true) => format!(
            "B-LTA (time attested by {n} timestamp {plural}, evidence embedded, plus one archive timestamp)"
        ),
    }
}

/// The format and level a run signs at.
#[derive(Debug, Clone, Copy)]
struct Level {
    /// The format produced.
    format: Format,
    /// Whether the evidence was embedded.
    long_term: bool,
    /// Whether an archive timestamp was added.
    archive: bool,
}

/// The step report of a signed document: the signing steps, the
/// format and the level reached.
struct DocumentReport<'a> {
    /// What the card and the timestamp authorities did.
    sign: &'a SignReport,
    /// The format and level asked for.
    level: &'a Level,
}

/// The slot as the step report names it.
const fn slot_label(slot: SignSlot) -> &'static str {
    match slot {
        SignSlot::Authentication => "auth",
        SignSlot::Qualified => "qualified-signature",
    }
}

const fn slot_key_ref_byte(slot: SignSlot) -> u8 {
    match slot {
        SignSlot::Authentication => refineid_lib_core::sign::KEY_REF_AUTH,
        SignSlot::Qualified => refineid_lib_core::sign::KEY_REF_SIGN,
    }
}

impl core::fmt::Display for DocumentReport<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let sign = self.sign;
        writeln!(f, "{}", sign.device)?;
        // The phone picks its card's key itself.
        match sign.device {
            SigningDevice::Reader(_) => writeln!(
                f,
                "slot: {} (key ref {:#04X})",
                slot_label(sign.slot),
                slot_key_ref_byte(sign.slot)
            )?,
            SigningDevice::PairedPhone => writeln!(f, "slot: {}", slot_label(sign.slot))?,
        }
        if let Some(cn) = &sign.cert_subject_cn {
            writeln!(f, "cert subject CN: {cn}")?;
        }
        writeln!(f, "input length: {} bytes", sign.input_len)?;
        writeln!(f, "input sha256: {}", sign.input_sha256)?;
        writeln!(
            f,
            "output: {} ({} bytes)",
            sign.signature_path.display(),
            sign.output_len
        )?;
        // Named separately from the file size, which for a document
        // format is the whole document rather than the signature.
        writeln!(f, "card signature: {} bytes", sign.signature_len)?;
        // How many tokens were obtained, including the outer archive
        // timestamp; not an authority count, since one authority may
        // issue both kinds of token.
        if sign.timestamps > 0 {
            writeln!(f, "timestamp tokens obtained: {}", sign.timestamps)?;
        }
        if let Some(retries) = sign.pin_retries_after {
            writeln!(
                f,
                "{} retries after verify: {retries}",
                sign.slot.pin_label()
            )?;
        }
        writeln!(
            f,
            "local verify (against on-card {} cert pubkey): {}",
            slot_label(sign.slot),
            sign.local_verify,
        )?;
        writeln!(f, "format:           {}", format_label(self.level.format))?;
        // A development build may have saved a lower level than asked.
        let (long_term, archive) = sign.below_requested_level.as_ref().map_or(
            (self.level.long_term, self.level.archive),
            |below| {
                (
                    below.reached >= BaselineLevel::Lt,
                    below.reached >= BaselineLevel::Lta,
                )
            },
        );
        writeln!(
            f,
            "signature level:  {}",
            describe_level(sign.timestamps, long_term, archive)
        )
    }
}

/// One document's outcome: nothing on success unless `verbose`, the
/// error on stderr otherwise, prefixed with `name` when the run has
/// several documents. `entry_status` is what a PIN prompt that ended
/// without a PIN maps to; it has already said why. Returns the status
/// the document earns. A phone's outcome arrives as
/// [`ReaderSignError::Document`], the document's own failure.
fn report_outcome(
    cmd: &str,
    verbose: bool,
    result: Result<SignReport, ReaderSignError>,
    level: &Level,
    entry_status: Option<ExitStatus>,
    name: Option<&str>,
) -> ExitStatus {
    let whose = name.map(|name| format!("{name}: ")).unwrap_or_default();
    match result {
        Ok(report) => {
            // Said even without -v: the file is not what a release
            // build would have made.
            if let Some(below) = &report.below_requested_level {
                eprintln!("{cmd}: {whose}{}: {below}", report.signature_path.display());
            }
            let verified = !report.local_verify.is_failed();
            super::util::show_outcome(
                verbose,
                verified,
                &DocumentReport {
                    sign: &report,
                    level,
                },
            );
            if verified {
                ExitStatus::Ok
            } else {
                eprintln!("{cmd}: {whose}local verify: {}", report.local_verify);
                ExitStatus::RuntimeFailure
            }
        }
        Err(ReaderSignError::ReaderPick(pe)) => {
            eprintln!("{cmd}: {whose}{pe}");
            super::util::core_reader_pick_status(&pe)
        }
        Err(ReaderSignError::PinEntry(entry)) => entry_status.unwrap_or_else(|| {
            eprintln!("{cmd}: {whose}{entry}");
            ExitStatus::BadInvocation
        }),
        Err(e)
            if matches!(
                &e,
                ReaderSignError::PinRejected { .. }
                    | ReaderSignError::RetryFloor(_)
                    | ReaderSignError::Pin2ChangeRequired
                    | ReaderSignError::PinPolicy { .. }
            ) =>
        {
            refineid_dev_errors::report!(Cli, "document not signed", e);
            eprintln!("{cmd}: {whose}{e}");
            ExitStatus::CardCredentialRejected
        }
        Err(e) => {
            refineid_dev_errors::report!(Cli, "document not signed", e);
            eprintln!("{cmd}: {whose}{e}");
            ExitStatus::RuntimeFailure
        }
    }
}

/// Sign every job on the paired phone in one request: one consent and
/// one PIN 2 entry, both on the phone. No PIN is asked here. Returns
/// the run's status: the first failure's.
fn sign_on_phone(
    cmd: &str,
    verbose: bool,
    pair_id: PairId,
    jobs: Vec<Job>,
    request: &dyn Fn(Vec<PathBuf>) -> DocumentRequest,
    level: &Level,
) -> ExitStatus {
    let several = jobs.len() > 1;
    let mut names = Vec::with_capacity(jobs.len());
    let documents = jobs
        .into_iter()
        .map(|job| {
            let mut inputs = job.inputs;
            let input = inputs.remove(0);
            names.push(several.then(|| input.display().to_string()));
            PhoneSignOptions {
                input,
                output: job.output,
                document: request(inputs),
            }
        })
        .collect();
    let outcomes = match crate::phone_sign::sign(pair_id, documents) {
        Ok(outcomes) => outcomes,
        Err(failure) => {
            refineid_dev_errors::report!(Cli, "document not signed", failure);
            eprintln!("{cmd}: {failure}");
            return failure.exit_status();
        }
    };
    let mut worst = ExitStatus::Ok;
    for (result, name) in outcomes.into_iter().zip(names) {
        let result = result.map_err(ReaderSignError::from);
        let status = report_outcome(cmd, verbose, result, level, None, name.as_deref());
        if worst == ExitStatus::Ok {
            worst = status;
        }
    }
    worst
}

/// `true` when a failure ends the run: no reader or card, a CAN still
/// missing after the one prompt, a PIN the card refused or that was
/// not given. The next document would fail the same way or ask again
/// for a code already refused. A document that fails on its own
/// account, a format or an authority, lets the rest be signed.
fn stops_the_run(result: &Result<SignReport, ReaderSignError>) -> bool {
    matches!(
        result,
        Err(ReaderSignError::ReaderPick(_)
            | ReaderSignError::NeedCan
            | ReaderSignError::PinEntry(_)
            | ReaderSignError::PinRejected { .. }
            | ReaderSignError::RetryFloor(_)
            | ReaderSignError::PinPolicy { .. })
    )
}

/// Every input is a readable file, and no file is given twice: two
/// jobs for one file would share one output name. Checked before the
/// card is touched. The message names the first offending path.
fn check_inputs(inputs: &[PathBuf]) -> Result<(), String> {
    if inputs.is_empty() {
        return Err("no input files".to_owned());
    }
    let mut seen: Vec<PathBuf> = Vec::with_capacity(inputs.len());
    for input in inputs {
        let shown = input.display();
        let metadata = std::fs::metadata(input).map_err(|e| format!("{shown}: {e}"))?;
        if !metadata.is_file() {
            return Err(format!("{shown}: not a file"));
        }
        std::fs::File::open(input).map_err(|e| format!("{shown}: {e}"))?;
        let identity = std::fs::canonicalize(input).unwrap_or_else(|_| input.clone());
        if seen.contains(&identity) {
            return Err(format!("{shown}: given twice"));
        }
        seen.push(identity);
    }
    Ok(())
}

/// One document to make: its inputs and where it goes.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Job {
    inputs: Vec<PathBuf>,
    output: SignOutput,
}

/// The documents a run makes: one per input for a one-file format,
/// one container for the rest. `output` names the single document a
/// run makes; `resolve` refuses it for several. Without it each is
/// named once signed, by its signature timestamp's time, else `now`.
fn jobs_for(
    format: Format,
    inputs: Vec<PathBuf>,
    output: Option<PathBuf>,
    now: DateTime,
) -> Vec<Job> {
    let named = |inputs: Vec<PathBuf>| {
        let output = output.clone().map_or_else(
            || SignOutput::SignedName(PendingSignedName::new(inputs.clone(), format, now)),
            SignOutput::At,
        );
        Job { inputs, output }
    };
    if format.is_single_file() {
        inputs.into_iter().map(|input| named(vec![input])).collect()
    } else {
        vec![named(inputs)]
    }
}

/// The level a format is signed at, as `(long_term, archive)`: LTA,
/// for every format. A release build writes nothing else.
const fn levels_for(_format: Format) -> (bool, bool) {
    (true, true)
}

/// The format signed without `--format`: `PAdES` when every input is
/// a PDF, each signed on its own; `ASiC-E` with `XAdES` for anything
/// else, as one container.
fn default_format(inputs: &[PathBuf]) -> Format {
    let all_pdf = !inputs.is_empty()
        && inputs.iter().all(|input| {
            input
                .extension()
                .is_some_and(|own| own.eq_ignore_ascii_case(Format::Pades.extension()))
        });
    if all_pdf {
        Format::Pades
    } else {
        Format::AsicEXades
    }
}

/// Map the `--format` word onto a [`Format`].
///
/// `bdoc` and `asice` produce identical bytes: `BDOC 2.1` is `ASiC-E`
/// with `XAdES`, and only the file extension differs. Both spellings
/// are accepted because a counterparty will ask for one or the other by
/// name.
fn parse_format(raw: &str) -> Result<Format, ArgParseError> {
    match raw {
        "pades" | "pdf" => Ok(Format::Pades),
        "cades" => Ok(Format::Cades),
        "cades-detached" => Ok(Format::CadesDetached),
        "asice" | "asice-xades" | "bdoc" => Ok(Format::AsicEXades),
        "asice-cades" => Ok(Format::AsicECades),
        other => Err(ArgParseError::BadValue {
            cmd: CMD,
            flag: "--format",
            value: other.to_owned(),
            reason: "expected pades, cades, cades-detached, asice, asice-cades or bdoc".to_owned(),
        }),
    }
}

/// What the report calls the format it produced.
const fn format_label(format: Format) -> &'static str {
    match format {
        Format::Pades => "PAdES (signature inside the PDF)",
        Format::Cades => "CAdES, content attached",
        Format::CadesDetached => "CAdES, detached",
        Format::AsicECades => "ASiC-E with CAdES",
        Format::AsicEXades => "ASiC-E with XAdES (also .bdoc)",
    }
}

/// A UTC instant as a [`SigningTime`].
///
/// A signature's claimed time is an assertion by whoever made it, not a
/// fact established by anything on the card. Raising it to a fact needs
/// a timestamp token from a `TSA`, which is a network round trip and a
/// different signature level.
fn signing_time_at(now: DateTime) -> SigningTime {
    SigningTime {
        year: now.year(),
        month: now.month(),
        day: now.day(),
        hour: now.hour(),
        minute: now.minutes(),
        second: now.seconds(),
    }
}

/// Named sets `--timestamp` accepts in place of a URL, in request
/// order. Naming a set confers nothing beyond the URLs it stands for:
/// whoever configures an authority answers for its standing.
const AUTHORITY_SETS: &[(&str, &[&str])] = &[("eu-qualified", EU_QUALIFIED_TIMESTAMP_AUTHORITIES)];

/// One `--timestamp` value as the URLs it stands for.
///
/// A value carrying a scheme is a URL and is taken as given -- the
/// tool has no opinion about whose authority you use. A value without
/// one is the name of a set, and an unrecognised name is an error
/// rather than a URL that happens not to resolve.
///
/// That distinction is the point of having names at all. A mistyped
/// URL is survivable now: the authority is unreachable, it is named on
/// stderr, and the signature is built from the rest. Three URLs typed by
/// hand is exactly where that happens, and the result is a weaker
/// signature than was asked for with nothing but a line of output to
/// say so. A mistyped name cannot do that -- it stops before the card
/// is touched.
///
/// # Errors
/// [`ArgParseError::BadValue`] for a name that is not a known set.
fn expand_authority(value: &str) -> Result<Vec<String>, ArgParseError> {
    if value.contains("://") {
        return Ok(vec![value.to_owned()]);
    }
    for (name, urls) in AUTHORITY_SETS {
        if value == *name {
            return Ok(urls.iter().map(|u| (*u).to_owned()).collect());
        }
    }
    let known = AUTHORITY_SETS
        .iter()
        .map(|(name, _)| *name)
        .collect::<Vec<_>>()
        .join(", ");
    Err(ArgParseError::BadValue {
        cmd: CMD,
        flag: "--timestamp",
        value: value.to_owned(),
        reason: format!("not a URL and not a known set of them (known: {known})"),
    })
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use refineid_doc_sign::digest::Sha256;
    use refineid_doc_sign::service::LocalVerifyOutcome;

    use super::{
        DEFAULT_TIMESTAMP_AUTHORITY, DateTime, DocumentReport, DocumentSignArgs, Format, Level,
        SignReport, SignSlot, SigningDevice, check_inputs, describe_level, jobs_for, parse_format,
        stops_the_run,
    };
    use crate::cli::ArgParseError;
    use crate::cli::argv::fixtures::remaining_argv as argv;
    use crate::cli::util::write_report;
    use crate::test_util::{TestResult, check, check_true};
    use refineid_doc_sign::service::{BaselineLevel, BelowRequestedLevel};

    /// A synthetic reader name.
    const READER: &str = "Synthetic Card Reader";
    /// A synthetic document's content.
    const DOCUMENT: &[u8] = b"synthetic document";
    /// A synthetic card signature length.
    const SIGNATURE_LEN: usize = DOCUMENT.len();
    /// A synthetic signed document length: the document and its
    /// signature.
    const SIGNED_LEN: usize = DOCUMENT.len().saturating_add(SIGNATURE_LEN);
    /// Timestamp tokens a level-T signature carries.
    const ONE_TOKEN: usize = 1;

    /// A level-T `PAdES` signature.
    const PADES_T: Level = Level {
        format: Format::Pades,
        long_term: false,
        archive: false,
    };

    /// The report of a synthetic level-T `PAdES` signature.
    fn signed_report() -> SignReport {
        SignReport {
            device: SigningDevice::Reader(READER.to_owned()),
            slot: SignSlot::Qualified,
            input_len: u64::try_from(DOCUMENT.len()).unwrap_or(u64::MAX),
            input_sha256: Sha256::of(DOCUMENT),
            signature_path: PathBuf::from(OUT),
            cert_path: None,
            signature_len: SIGNATURE_LEN,
            timestamps: ONE_TOKEN,
            best_signature_time: None,
            output_len: SIGNED_LEN,
            cert_subject_cn: None,
            pin_retries_after: None,
            local_verify: LocalVerifyOutcome::Ok,
            below_requested_level: None,
        }
    }

    #[test]
    fn a_development_document_reports_the_level_it_reached() -> TestResult {
        let mut sign = signed_report();
        sign.below_requested_level = Some(BelowRequestedLevel {
            format: Format::Pades,
            requested: BaselineLevel::Lta,
            reached: BaselineLevel::T,
            reasons: vec!["validation material: signer path: no anchor".to_owned()],
        });
        let lta = Level {
            format: Format::Pades,
            long_term: true,
            archive: true,
        };
        let report = DocumentReport {
            sign: &sign,
            level: &lta,
        };
        let mut out = Vec::new();
        write_report(&mut out, true, &report)?;
        let text = String::from_utf8(out)?;
        check_true(
            text.contains("signature level:  B-T"),
            "the level reached, not the level asked",
        )
    }

    /// The bytes [`write_report`] writes for the synthetic signature.
    fn written(verbose: bool) -> Result<Vec<u8>, std::io::Error> {
        let sign = signed_report();
        let report = DocumentReport {
            sign: &sign,
            level: &PADES_T,
        };
        let mut out = Vec::new();
        write_report(&mut out, verbose, &report)?;
        Ok(out)
    }

    #[test]
    fn a_signed_document_reports_nothing_without_verbose() -> TestResult {
        check_true(written(false)?.is_empty(), "silent on success")
    }

    #[test]
    fn a_signed_document_reports_its_steps_with_verbose() -> TestResult {
        let text = String::from_utf8(written(true)?)?;
        check_true(text.contains(READER), "reader line")?;
        check_true(text.contains(OUT), "output line")?;
        check_true(text.contains("local verify"), "local verify line")?;
        check_true(text.contains("format:"), "format line")?;
        check_true(text.contains("signature level:  B-T"), "level line")
    }

    #[test]
    fn a_document_signed_on_the_phone_reports_the_phone() -> TestResult {
        let mut sign = signed_report();
        sign.device = SigningDevice::PairedPhone;
        let report = DocumentReport {
            sign: &sign,
            level: &PADES_T,
        };
        let mut out = Vec::new();
        write_report(&mut out, true, &report)?;
        let text = String::from_utf8(out)?;
        check_true(text.contains("signed on: the paired phone"), "phone line")?;
        check_true(!text.contains(READER), "no reader line")?;
        check_true(!text.contains("key ref"), "the phone picks the key")
    }

    #[test]
    fn the_report_names_the_path_the_sign_flow_wrote() -> TestResult {
        /// A synthetic path the sign flow chose after signing.
        const WRITTEN: &str = "/documents/report-signed-2001-02-03T04-05-06Z.pdf";
        let mut sign = signed_report();
        sign.signature_path = PathBuf::from(WRITTEN);
        let report = DocumentReport {
            sign: &sign,
            level: &PADES_T,
        };
        let mut out = Vec::new();
        write_report(&mut out, true, &report)?;
        let text = String::from_utf8(out)?;
        check_true(text.contains(WRITTEN), "the written path")?;
        check_true(!text.contains(OUT), "no other path")
    }

    /// A synthetic PDF to sign.
    const PDF: &str = "/documents/report.pdf";
    /// A synthetic non-PDF file to sign.
    const TEXT: &str = "/documents/notes.txt";
    /// A synthetic explicit output path.
    const OUT: &str = "/documents/signed.pdf";

    #[test]
    fn parses_a_minimal_command() -> TestResult {
        let a = DocumentSignArgs::parse(argv(&[PDF]))?;
        check(&a.format, &Format::Pades, "one PDF is signed as PAdES")?;
        check(&a.inputs, &vec![PathBuf::from(PDF)], "inputs")?;
        check(&a.output, &None, "output named at signing time")?;
        // The qualified slot is the default: it is the key whose
        // certificate carries non-repudiation.
        check(&a.slot, &SignSlot::Qualified, "slot")?;
        // The Sectigo qualified endpoint is the first-party default.
        check(
            &a.timestamp_authorities,
            &vec![DEFAULT_TIMESTAMP_AUTHORITY.to_owned()],
            "default authority",
        )?;
        // The default is the highest level the format supports.
        check(&a.archive, &true, "pades defaults to LTA")?;
        check(&a.long_term, &true, "archive implies LT")
    }

    #[test]
    fn an_uppercase_pdf_extension_is_still_a_pdf() -> TestResult {
        let a = DocumentSignArgs::parse(argv(&["/documents/Report.PDF"]))?;
        check(&a.format, &Format::Pades, "format")
    }

    #[test]
    fn a_non_pdf_is_signed_into_a_container() -> TestResult {
        let a = DocumentSignArgs::parse(argv(&[TEXT]))?;
        check(&a.format, &Format::AsicEXades, "format")
    }

    #[test]
    fn a_mixed_set_is_signed_into_one_container() -> TestResult {
        let a = DocumentSignArgs::parse(argv(&[PDF, TEXT]))?;
        check(&a.inputs.len(), &2, "input count")?;
        check(&a.format, &Format::AsicEXades, "format")
    }

    #[test]
    fn several_pdfs_are_signed_one_by_one() -> TestResult {
        let a = DocumentSignArgs::parse(argv(&[PDF, "/documents/Another.pdf"]))?;
        check(&a.format, &Format::Pades, "all PDFs stay PAdES")?;
        let jobs = jobs_for(a.format, a.inputs, a.output, signed_at()?);
        check(&jobs.len(), &2, "one document per PDF")?;
        check(
            &jobs[1].output.path(None),
            &PathBuf::from("/documents/Another-signed-2001-02-03T04-05-06Z.pdf"),
            "each named beside its input",
        )?;
        let a =
            DocumentSignArgs::parse(argv(&[PDF, "/documents/Another.pdf", "--format", "asice"]))?;
        let jobs = jobs_for(a.format, a.inputs, a.output, signed_at()?);
        check(&jobs.len(), &1, "asked for, the PDFs share one container")?;
        check(&jobs[0].inputs.len(), &2, "both inside")
    }

    #[test]
    fn a_card_or_code_failure_ends_the_run_and_a_document_failure_does_not() -> TestResult {
        use refineid_doc_sign::service::SignErrorKind;
        use refineid_doc_sign::service::reader::ReaderSignError;
        check_true(
            stops_the_run(&Err(ReaderSignError::NeedCan)),
            "a CAN still missing stops",
        )?;
        check_true(
            !stops_the_run(&Err(SignErrorKind::VisibleSignatureFormat.into())),
            "a document's own failure lets the rest be signed",
        )
    }

    #[test]
    fn inputs_are_checked_before_the_card() -> TestResult {
        let dir =
            std::env::temp_dir().join(format!("refineid-check-inputs-{}", std::process::id()));
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let file = dir.join("report.pdf");
        std::fs::write(&file, b"%PDF").map_err(|e| e.to_string())?;
        let outcome = (|| -> TestResult {
            check_true(
                check_inputs(std::slice::from_ref(&file)).is_ok(),
                "a readable file passes",
            )?;
            check_true(
                check_inputs(&[file.clone(), dir.clone()]).is_err(),
                "a directory is not a file",
            )?;
            check_true(
                check_inputs(&[file.clone(), dir.join("missing.pdf")]).is_err(),
                "a missing file is named before any signature",
            )?;
            let twice = check_inputs(&[file.clone(), file.clone()])
                .err()
                .unwrap_or_default();
            check_true(
                twice.ends_with("given twice"),
                "the same file twice is refused",
            )?;
            check_true(check_inputs(&[]).is_err(), "nothing to sign is refused")
        })();
        let _removed = std::fs::remove_dir_all(&dir);
        outcome
    }

    #[test]
    fn out_names_one_document_only() -> TestResult {
        check_true(
            matches!(
                DocumentSignArgs::parse(argv(&[PDF, "/documents/Another.pdf", "--out", OUT])),
                Err(ArgParseError::BadValue { flag: "--out", .. })
            ),
            "two PDFs cannot share one output name",
        )?;
        let a = DocumentSignArgs::parse(argv(&[PDF, TEXT, "--out", OUT]))?;
        check(
            &a.output,
            &Some(PathBuf::from(OUT)),
            "a container may be named",
        )
    }

    /// A synthetic signing time, 2001-02-03T04:05:06Z.
    const SIGNED_YEAR: u16 = 2001;
    const SIGNED_MONTH: u8 = 2;
    const SIGNED_DAY: u8 = 3;
    const SIGNED_HOUR: u8 = 4;
    const SIGNED_MINUTE: u8 = 5;
    const SIGNED_SECOND: u8 = 6;

    fn signed_at() -> Result<DateTime, String> {
        DateTime::new(
            SIGNED_YEAR,
            SIGNED_MONTH,
            SIGNED_DAY,
            SIGNED_HOUR,
            SIGNED_MINUTE,
            SIGNED_SECOND,
        )
        .map_err(|e| format!("signing time: {e}"))
    }

    #[test]
    fn an_explicit_format_and_output_are_honoured() -> TestResult {
        let a = DocumentSignArgs::parse(argv(&[PDF, "--format", "cades", "--out", OUT]))?;
        check(&a.format, &Format::Cades, "format")?;
        check(&a.output, &Some(PathBuf::from(OUT)), "output")
    }

    #[test]
    fn options_and_inputs_mix_in_any_order() -> TestResult {
        let a = DocumentSignArgs::parse(argv(&["--format", "asice", PDF, "--out", OUT, TEXT]))?;
        check(
            &a.inputs,
            &vec![PathBuf::from(PDF), PathBuf::from(TEXT)],
            "inputs in order",
        )
    }

    #[test]
    fn every_format_asks_for_lta() -> TestResult {
        let a = DocumentSignArgs::parse(argv(&[TEXT]))?;
        check(&a.format, &Format::AsicEXades, "a container")?;
        check(&a.archive, &true, "LTA for an XAdES container")?;
        check(&a.long_term, &true, "evidence embedded")?;
        for format in ["cades", "cades-detached", "asice-cades", "bdoc"] {
            let a = DocumentSignArgs::parse(argv(&[TEXT, "--format", format]))?;
            check(&a.archive, &true, &format!("LTA asked for {format}"))?;
            check(
                &a.long_term,
                &true,
                &format!("evidence embedded for {format}"),
            )?;
        }
        Ok(())
    }

    #[test]
    fn every_signature_is_attested_and_archived_where_the_format_allows() -> TestResult {
        let a = DocumentSignArgs::parse(argv(&[PDF]))?;
        check(&a.archive, &true, "LTA for a PDF")?;
        check(&a.long_term, &true, "evidence embedded")?;
        check(&a.timestamp_authorities.len(), &1, "the default authority")?;
        for gone in [
            "--no-archive",
            "--no-long-term",
            "--no-timestamp",
            "--archive",
            "--long-term",
        ] {
            check_true(
                DocumentSignArgs::parse(argv(&[PDF, gone])).is_err(),
                &format!("{gone} is not an option"),
            )?;
        }
        Ok(())
    }

    #[test]
    fn the_stamp_is_drawn_unless_declined() -> TestResult {
        let stamped = DocumentSignArgs::parse(argv(&[PDF]))?;
        check(&stamped.stamp, &true, "stamp by default")?;
        let bare = DocumentSignArgs::parse(argv(&[PDF, "--no-stamp"]))?;
        check(&bare.stamp, &false, "--no-stamp declines it")
    }

    #[test]
    fn archive_level_does_not_count_outer_token_as_another_authority() -> TestResult {
        check(
            &describe_level(2, true, true),
            &"B-LTA (time attested by 1 timestamp authority, evidence embedded, plus one archive timestamp)".to_owned(),
            "one signature token plus one archive token",
        )
    }

    /// `.bdoc` and `.asice` are the same format under two names, so
    /// both spellings must land on the same variant.
    #[test]
    fn bdoc_and_asice_are_one_format() -> TestResult {
        check(
            &parse_format("bdoc").map_err(|_| "bdoc")?,
            &parse_format("asice").map_err(|_| "asice")?,
            "bdoc == asice",
        )
    }

    #[test]
    fn unknown_format_rejected() -> TestResult {
        let r = DocumentSignArgs::parse(argv(&[PDF, "--format", "xades-enveloped"]));
        check_true(
            matches!(
                r,
                Err(ArgParseError::BadValue {
                    flag: "--format",
                    ..
                })
            ),
            "unknown format rejected",
        )
    }

    #[test]
    fn an_input_is_required() -> TestResult {
        check_true(
            matches!(
                DocumentSignArgs::parse(argv(&["--format", "pades", "--out", OUT])),
                Err(ArgParseError::Required { name, .. }) if name == "FILE"
            ),
            "input required",
        )
    }

    #[test]
    fn in_is_an_unknown_option() -> TestResult {
        check_true(
            matches!(
                DocumentSignArgs::parse(argv(&["--in", PDF])),
                Err(ArgParseError::Unexpected { got, .. }) if got == "--in"
            ),
            "--in rejected",
        )
    }

    #[test]
    fn slot_can_be_chosen() -> TestResult {
        let a = DocumentSignArgs::parse(argv(&[PDF, "--slot", "auth"]))?;
        check(&a.slot, &SignSlot::Authentication, "slot")?;
        check_true(
            matches!(
                DocumentSignArgs::parse(argv(&[PDF, "--slot", "signature"])),
                Err(ArgParseError::BadValue { flag: "--slot", .. })
            ),
            "unknown slot rejected",
        )
    }

    #[test]
    fn eu_qualified_expands_in_order() -> TestResult {
        let a = DocumentSignArgs::parse(argv(&[PDF, "--timestamp", "eu-qualified"]))?;
        check(&a.timestamp_authorities.len(), &1, "one authority")?;
        check(
            &a.timestamp_authorities[0].as_str(),
            &DEFAULT_TIMESTAMP_AUTHORITY,
            "sectigo qualified",
        )
    }

    #[test]
    fn a_set_and_a_url_compose_without_repeating() -> TestResult {
        let a = DocumentSignArgs::parse(argv(&[
            PDF,
            "--timestamp",
            "eu-qualified",
            "--timestamp",
            "http://tsa.example/tsa",
            "--timestamp",
            DEFAULT_TIMESTAMP_AUTHORITY,
        ]))?;
        // One named, one custom, and one duplicate of the set.
        check(&a.timestamp_authorities.len(), &2, "no duplicate")?;
        check(
            &a.timestamp_authorities[1].as_str(),
            &"http://tsa.example/tsa",
            "own authority kept",
        )
    }

    #[test]
    fn a_direct_url_still_embeds_the_evidence() -> TestResult {
        let own = DocumentSignArgs::parse(argv(&[PDF, "--timestamp", "https://tsa.example/tsa"]))?;
        check_true(
            own.long_term,
            "an own authority changes the attester, not the level",
        )
    }

    #[test]
    fn a_mistyped_set_stops_before_the_card() -> TestResult {
        check_true(
            matches!(
                DocumentSignArgs::parse(argv(&[PDF, "--timestamp", "eu-qualifed"])),
                Err(ArgParseError::BadValue {
                    flag: "--timestamp",
                    ..
                })
            ),
            "unknown set rejected rather than treated as a URL",
        )
    }

    #[test]
    fn pades_metadata_is_optional() -> TestResult {
        let a = DocumentSignArgs::parse(argv(&[
            PDF,
            "--reason",
            "Declaration ANSSI",
            "--location",
            "Helsinki",
        ]))?;
        check(&a.reason, &Some("Declaration ANSSI".to_owned()), "reason")?;
        check(&a.location, &Some("Helsinki".to_owned()), "location")
    }
}
