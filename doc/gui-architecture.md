# GUI Architecture & Modernization: Modular Driver Framework

- **Document Version**: `26.9.28.1`
- **Protocol Wire Version**: `26.11.8`
- **Status**: Implemented (Tier 1: GTK 4; Tier 2: FLTK)
- **Date**: 2026-09-28
- **Implemented**: the GTK 4 driver (`refineid-gui-gtk4`, GTK 4.10 or later) is the Tier 1 backend and the FLTK driver (`refineid-gui-fltk`) the Tier 2 backend; both lay out the one window of section 4.4.
- **Applies To**: `RefineID-Unix` (Linux, NetBSD, FreeBSD, OpenBSD)

---

## 1. Executive Summary & Assessment of Current GUI (Slint)

The desktop graphical interface in `refineid-unix` (`crates/refineid-gui`) currently relies on Slint. While Slint provides a declarative domain-specific language (DSL) for small embedded screens, it has proven to be a poor architectural fit for a security-critical Unix smartcard middleware utility.

### 1.1 Excessive Dependency Footprint & Attack Surface

In `refineid-unix`, Slint introduces a massive dependency cone (expanding `Cargo.lock` to 696 crates). It vendors an entire bespoke stack into Rust user-space:
- **Windowing engine**: `winit`
- **Font stack**: `fontique`, `skrifa`, `swash`, `ttf-parser`
- **Software rasterizer**: `resvg`, `tiny-skia`

Ironically, despite vendoring this extensive rendering stack, runtime file dialogs still require linking GTK 3 through `rfd`.

### 1.2 Concrete Friction in Production & Packaging

1. **Supply-Chain Risk**: Introduces unmaintained or stale transitive dependencies into audit scans (such as `bincode` and `ttf-parser`).
2. **Lint & Code Integrity Pollution**: Forces `#![allow(clippy::all, clippy::unwrap_used)]` in `crates/refineid-gui/src/main.rs` because code emitted by the `slint-build` code generator violates RefineID's strict zero-warning policy.
3. **BSD & Platform Breakage**:
   - On NetBSD, Slint's custom font parser fails font discovery, requiring explicit runtime workarounds (`SLINT_DEFAULT_FONT`).
   - Slint's compiler memory footprint during release builds has wedged 4-vCPU build guests.
4. **Nix Packaging Gymnastics**: `nix/package.nix` is forced to invoke `patchelf --add-rpath` across six dynamic X11/Wayland libraries (`libxkbcommon`, `wayland`, `libx11`, `libxcursor`, `libxi`, `libxrandr`) to satisfy internal dlopen calls from `winit`.

---

## 2. Evaluation and Comparison of Toolkit Alternatives

The following matrix compares Slint against the primary toolkit alternatives for Unix:

| Feature / Metric | Slint (Current) | GTK 3 / 4 (`gtk-rs` / `gtk4-rs`) | FLTK (`fltk-rs`) | egui (`eframe`) |
| :--- | :--- | :--- | :--- | :--- |
| **Rust Crate Dependencies** | ~550+ GUI crates (696 total) | ~35 crates (~120 total) | < 10 crates (~80 total) | ~150 crates |
| **Windowing & Display** | `winit` + dlopen hacks | System GDK (native Wayland / X11) | Native X11 / Wayland (FLTK 1.4+) | `winit` |
| **Font & Text Engine** | Bundled `fontique` / `ttf-parser` | System Pango / Cairo / HarfBuzz | System Xft / FreeType | Bundled `cosmic-text` / `ab_glyph` |
| **System Theme & Dark Mode**| Non-native / custom CSS | 100% Native (Adwaita, Breeze, etc.) | Basic / Utilitarian | Custom OpenGL/CPU skin |
| **Accessibility (a11y)** | Incomplete accesskit | Native AT-SPI out of the box | None / Minimal | Incomplete |
| **File Dialogs & Clipboard** | Requires `rfd` + `arboard` | Built-in (`GtkFileChooserNative` / `GtkFileDialog`, `GdkClipboard`) | Built-in (`NativeFileChooser`, system clipboard) | Requires plugins |
| **Memory / CPU Usage** | Medium | Low (shares cached system dynamic libraries) | Extremely Low (< 10 MB RAM) | High (continuous redrawing / immediate mode) |
| **BSD Portability** | Broken font fallback, high build RAM | Flawless (available in `pkgsrc` / ports) | Flawless (builds cleanly everywhere) | Requires `winit` / Wayland workarounds |

### 2.1 The Modern Desktop Choice: GTK 4 (Tier 1)

GTK is the native foundation of Linux desktop environments. Because RefineID packaging is already configured to link `libgtk-3-dev` on Debian/Ubuntu and `gtk3+` in NetBSD pkgsrc (via `rfd` and `wrapGAppsHook3`), adopting `gtk-rs` or `gtk4-rs` adds zero new foreign dependencies.

- **Supply-Chain Reduction**: Drops over 500 crates from `Cargo.lock`. Completely removes `slint`, `slint-build`, `winit`, `sctk-adwaita`, `ab_glyph`, `ttf-parser`, `bincode`, `resvg`, and `fontique`.
- **Integrated OS Facilities**: Replaces `rfd` with native `gtk::FileDialog` and `arboard` with `gdk::Clipboard`.
- **Security & PIN Hygiene**: Native `gtk::PasswordEntry` provides standard masking, input event protection, and explicit buffer clearing without leaking character sequences.
- **Clean Toolchain**: Pure, strongly-typed Rust without custom DSLs, build-time code generators, or Clippy suppressions.
- **Packaging Simplicity**: Removes manual `patchelf` rpath gymnastics.

### 2.2 The Minimalist / Purist Choice: FLTK (Tier 2)

For minimal environments, system rescue media, NetBSD, OpenBSD, FreeBSD, headless servers via Xvnc, or users who reject large desktop toolkit stacks:

- **Radical Simplicity**: Adds fewer than 10 Rust crates; compiles from source in 5 to 10 seconds.
- **Tiny Runtime Footprint**: Operates in under 10 MB of RAM.
- **Bulletproof Portability**: Runs identically on X11, Wayland (FLTK 1.4+), BSDs, and minimal window managers without GSettings schemas or font configuration quirks.
- **Self-Contained**: Can be statically linked into a standalone Unix binary without runtime dlopen dependencies.

### 2.3 Frameworks Explicitly Rejected

- **egui / iced**: Rely on `winit`, preserving the exact font-rasterization and Wayland/X11 dependency baggage that causes supply-chain audit friction. Immediate-mode rendering continuously repaints or demands complex frame throttling, wasting CPU cycles on background card monitoring.
- **Tauri / WebKitGTK**: Pulls in an entire browser engine (> 100 MB RAM), introducing a massive multi-process web rendering attack surface for a cryptographic security tool.

---

## 3. Core Architectural Principles

### 3.1 "One Core to Rule Them All" (Root of All Good)

RefineID maintains a unified core repository (`refineid-core`) providing authoritative cryptographic and protocol implementations. Historically, `refineid-unix` duplicated protocol code in an in-tree `crates/refineid-lib-core`.

Under this modernization:
1. **Elimination of In-Tree Duplication**: Deprecate `crates/refineid-lib-core` in `refineid-unix` in favor of consuming canonical modular crates from `refineid-core`:
   - `refineid-auth`
   - `refineid-rapp` (CPace KC2 over Ristretto255, `Noise_XXpsk3` pairing and `Noise_KK` sessions with SHA-512, wire format v26.11.8), driven by the in-workspace `crates/refineid-rapp-core` requester
   - `refineid-sign` (PAdES, CAdES, ASiC-E)
   - `refineid-emrtd` (ICAO Doc 9303 LDS1 portrait and signature parsing)
   - `refineid-pcsc` and `refineid-pkcs11`
2. **Zero Internal Version Shims**: All platform trees track the latest authoritative core protocol without backwards compatibility layers or stale protocol versions.

### 3.2 Separation of Dialogue Meaning vs. Presentation Rendering

Drawing directly from HCI User Interface Management System (UIMS) literature (Hartson & Hix 1989; Dix et al., HCI ch. 16; W3C SCXML) and earlier research in `refineid-client/dialogue`:
- **Dialogue Layer**: Defines ceremonies, state transitions, security rules, and PIN validation constraints independently of any visual widget toolkit.
- **Presentation Layer (Drivers)**: Pure renderers that display state snapshots and dispatch raw user intentions back to the controller.
- **Strict Separation Rule**: UI drivers must contain **zero** cryptography, zero APDU encoding, zero Noise handshakes, and zero card-reader management.
- **Zero PIN Exposure**: In accordance with project security policy, PIN codes never travel over external networks, candidate PIN lengths are never logged, and all memory buffers holding secret credentials implement explicit zeroization on drop.

---

## 4. Component Architecture & Data Flow

```
┌─────────────────────────────────────────────────────────────┐
│                refineid-core (Root of All Good)             │
│  • refineid-auth   • refineid-rapp (CPace)  • refineid-sign │
│  • refineid-emrtd  • refineid-pcsc          • refineid-pkcs11│
└──────────────────────────────┬──────────────────────────────┘
                               │
                               ▼
┌─────────────────────────────────────────────────────────────┐
│                 crates/refineid-gui-core                    │
│                 (Headless Dialogue Engine)                  │
│                                                             │
│   RefineIdController:                                       │
│   • Background PC/SC SCardGetStatusChange listener thread   │
│   • Weak PIN validation & policy constraints (4-12 digits)  │
│   • Secret zeroization (ZeroizeOnDrop)                      │
│   • RAPP CPace pairing controller (wire v26.11.8)           │
│   • Async signing dispatch queue                            │
└───────────────┬─────────────────────────────▲───────────────┘
                │                             │
        UiState │                             │ UserIntent
    (Immutable) │                             │ (Typed Actions)
                ▼                             │
┌─────────────────────────────────────────────┴───────────────┐
│                     Presentation Drivers                    │
│                                                             │
│  ┌───────────────────────────┐ ┌──────────────────────────┐ │
│  │ crates/refineid-gui-fltk  │ │ crates/refineid-gui-gtk4 │ │
│  │ (Tier 2: Purist / Minimal)│ │ (Tier 1: Modern Desktop) │ │
│  │ • fltk-rs v1.5            │ │ • gtk4-rs                │ │
│  │ • <10 crates, <10 MB RAM  │ │ • Adwaita, AT-SPI a11y   │ │
│  └─────────────┬─────────────┘ └────────────┬─────────────┘ │
└────────────────┼────────────────────────────┼───────────────┘
                 │                            │
                 ▼                            ▼
┌─────────────────────────────────────────────────────────────┐
│                   crates/refineid-gui                       │
│                   (Dispatcher Binary)                       │
│                                                             │
│   Cargo features: default = ["gtk4"] on Linux desktop       │
│                   default = ["fltk"] on BSD / minimalist    │
└─────────────────────────────────────────────────────────────┘
```

### 4.1 The Driver Interface (`UiDriver`)

The bridge between `refineid-gui-core` and visual presentation frontends is defined by a clean, unidirectional state-push and action-pull contract:

```rust
pub trait UiDriver: Send + 'static {
    /// Initialize the visual toolkit, main window, and styling.
    fn init(&mut self) -> Result<(), GuiError>;

    /// Render an immutable snapshot of the application state.
    fn render(&mut self, state: &UiState);

    /// Enter the event loop, forwarding user actions to the controller.
    fn run(self, tx: std::sync::mpsc::Sender<UserIntent>) -> Result<(), GuiError>;
}
```

### 4.2 State & Intent Data Contracts

#### State Pushed to Driver (`UiState`)
- `cards: Vec<ManagedCard>` and `selected_card: Option<usize>`: the card in use, a card in a reader here before the phone's card
- `reader: ReaderPresence` (no reader, empty readers, a card in a reader) and `has_local_card`
- `can_request: Option<CanRequest>`: a contactless card waits for its card access number, or refused the one typed
- `pin1_status`, `pin2_status`, `puk_status`, `pin2_requires_change_before_signing` and what they allow (`pin1_change_available`, `pin2_change_available`, `activation_available`, ...)
- `pdf_documents: Vec<PathBuf>`, `sign_format`, `batch_revision`, `sign_result`: the pile, the signing method, the monotonic batch/format revision, the outcome
- `remote_use`, `phone: Option<PairedPhone>`, `pairing: Option<RappPairingState>`, `phone_reader_empty`, `phone_that_forgot`
- `busy`, `signing`, `status_message`: an operation runs; signing is in flight; the last failure

`refineid_gui_core::window` derives what the window shows from a state, so both drivers show the same states with the same words: `IdentityLine`, `WindowContent`, `PinCodesButtonTone`, `Recovery`, `PinTask` and `attempts_below_full`. Its texts are the Apple app's English source strings for the same states.

#### Intent Emitted by Driver (`UserIntent`)
- `ActivateCard { activation_code, new_pin1, new_pin2, expected_serial }`
- `ChangePin { slot, current_pin, new_pin, expected_serial }` and `ReactivatePin { slot, puk, new_pin, expected_serial }`
- `EnterCan(Can)`
- `AddDocuments(Vec<PathBuf>)`, `RemoveDocument(PathBuf)`, `ClearDocuments`, `SetSignFormat(SignFormat)`
- `SignDocuments { pin2, expected_serial, expected_batch_revision }`, `AcknowledgeStatus`
- `StartPairing { code }` and `SetRemoteUse(bool)`

### 4.3 Workstation UX Hygiene Contract

In accordance with [RAPP Transport and Discovery Hierarchy Specification](https://github.com/refineid/refineid-core/blob/main/doc/protocols/rapp-transport-and-discovery-hierarchy.md):
1. **Local Card Reader Default**: Out of the box, the controller interfaces exclusively with local smart cards via `pcscd`. No background radio polling, mDNS queries, or local network sockets are active. The one connection made unasked is the HTTPS fetch of the EU trusted lists at start, when the cache is missing or a fetch is due (`crates/refineid-client/src/trusted_lists.rs`), so the first signing does not wait for it.
2. **The Switch Is the Pairing**: Only the user's click moves the header bar's remote-use switch, and its position is stored beside the pairing records and restored at every launch. Turning it off forgets the phone at once, with no question, and makes one attempt of at most 10 seconds to tell the phone (RAPP v26.11.8 section 4.6 item 6); turning it on offers the pairing prompt. A pairing that ends without the user's word, because the phone forgot this computer or 30 days passed without a session, leaves the switch on and offers the pairing prompt. `--pair` opens the window with the switch on.
3. **Outbound Discovery**: With the switch off nothing is browsed or dialed, the revocation attempt aside. With it on, the workstation browses for phones in pairing mode only while a code is tried, and looks for the paired phone while the pairing is usable; it dials the phone only when the phone appears, when a program asks for its card, or within 120 seconds of a lost session (RAPP v26.11.8 section 8.3), and never while the phone is withdrawn. Dialing is never shown.
4. **Values and Controls Only**: The window shows the identity line, controls, and the text a failed action needs. There is no card selector, no refresh button and no card presence badge: the identity line is the card.
5. **One Phone per Computer**: The requester keeps one usable pairing. Pairing a phone forgets every earlier pairing: a forgotten pairing serves nothing, tells its phone on the session that holds it or in one attempt of at most 10 seconds, and loses its key when the phone echoes the close or the attempt ends (RAPP v26.11.8 section 4.6 item 6). Forgotten pairings are not shown.
6. **The Local Card Wins**: With a card in a local reader and a phone paired, the local card is the card in use; the phone's card is used while no local card is present.
7. **No Explaining Text**: No caption, subtitle or placeholder explains or restates what the window shows.
8. **Concise Format Labels**: Format controls match the macOS app ("PDF" and "ASiC-E"), shown only when every queued document is a PDF; mixed or non-PDF piles sign into an ASiC-E container without a format picker.
9. **Result and Errors Only**: The happy path shows the result and nothing else. A counter at its try limit is not listed.
10. **Color Semantics**: Red marks errors and a credential below the retry floor; orange marks warnings such as an EstEID 2025 card whose initial Signature PIN 2 must be changed before signing; every other state is neutral.
11. **No Confirmation Dialogs**: A chosen action happens.
12. **This Computer's Name**: The workstation names itself to the phone `<operating system> - <host name>`, as "Linux - example-host", "FreeBSD - example-host" or "OpenBSD - example-host", shortened to 256 bytes at a character boundary, and sends it again at the start of every session; the phone's name is refreshed in the pairing record at every session (RAPP v26.11.8 section 4.3 items 3 and 4).
13. **No Recovery Buttons**: No paused state waits for a resume; back-offs stay silent and clear themselves.

### 4.4 The One Window

The window follows the Mac app's (`refineid-apple`, `Documentation/design/macos.md`), 560 px wide with 20 px outer margins, 10 px vertical spacing, and 10 px rounded bordered panels. From the top:

1. **The status/identity row** (45 px min-height): a rounded bordered status box on the left with a matching rounded control box 4 px to its right (the remote-use switch "Remote Access" when no local card is present, or the "PIN Codes" button while a local card is in a reader here). The status box displays active signing progress, a failure in red with an "OK" button, a signing outcome with an "OK" button, or the identity line — the first that holds:
   - a card in a reader here: its holder's name, "Reading information…" until it is read, or "Remove the card from the reader for a moment." in orange when the reads repeated while the card settled did not read it;
   - remote use off: "Connect a card reader." with no reader, "Insert the card into the reader." with empty readers;
   - remote use on, a paired phone: "Insert the card into the phone's card reader." when it reports no card there, "*HOLDER NAME* (via phone)" while it serves a card;
   - remote use on otherwise: "*phone* forgot this computer" when the phone said so, then the pairing prompt. A paired phone whose card is not shown is not shown either, and nothing says why (RAPP v26.11.8 section 4.7).

   The holder's name is the authentication certificate's common name without its identifier; on an organisation card the organisation the subject names follows verbatim after a comma ("Juutilainen Denis, Testiorganisaatio Oy").

   Only the holder's name is in the primary text colour.
2. **EstEID 2025 unchanged initial PIN 2 notice**: when an inserted EstEID 2025 card reports an unchanged initial Signature PIN 2 (`DF 2F == 00`), a rounded bordered orange notice box ("Change PIN 2 so you can sign documents.") replaces the document drop area, the PIN Codes button tints orange, and the PIN Codes window auto-opens once per insertion pre-selecting "Change PIN 2".
3. **The document drop area**, while signing is available or documents wait: files are dragged in or picked with "Choose…" inside a rounded bordered box; the pile lists every document with a file icon, middle truncation, an always-visible removal button ("Remove *name*"), a divider, and link-style "Add…" and "Clear" actions.
4. **The signing controls**, while documents wait: the "PDF" / "ASiC-E" toggle (hidden unless every queued document is a PDF) and a centered prominent "Sign…" button. For a local card, clicking "Sign…" opens a modal "Enter Signature PIN 2" prompt ("Cancel" / "Sign") instead of showing an inline PIN 2 field. For a paired phone that grants document signing, "Sign…" dispatches directly and Signature PIN 2 is typed on the phone.

Three states replace the document content: a contactless card asking for its access number shows the six-box entry ("CAN"); a card waiting to be taken into use shows the activation form ("Identity card activation", or "Organisation card activation" for an organization card: "Activation PIN", "New Basic PIN 1", "New Basic PIN 1 again", "New Signature PIN 2", "New Signature PIN 2 again", "Activate Card"); remote use on with no phone paired and nothing waiting shows "Open RefineID remote access on your phone and enter the pairing code:" above the six-box pairing code entry. While the CAN or activation form is active, the top status row also hides unless an error message is present. A pairing code and an access number are always typed into six boxes, never a plain field.

The "PIN Codes" window holds the segmented tasks "Change PIN 1", "Change PIN 2", "Reset PIN 1" and "Reset PIN 2", and along its foot "Attempts left:" with only the counters below full; the row is hidden while all are full. It opens by itself once per insertion when a counter is on its last try or a PIN is at no tries left or blocked (tinting the PIN Codes button red, with the Mac's two sentences for that case, offering only the resets, or no task while only other software can help, which is the PUK's last try; a PUK at no tries left or blocked still offers the reset, which goes to the card), or when an EstEID 2025 card requires changing its initial Signature PIN 2 (tinting the button orange and selecting "Change PIN 2"). It closes when the card leaves. It is constructed as an independent peer top-level window (without `transient_for`) so window managers can place and stack it independently of the main window. On X11 XFCE (`xfwm4`), the upstream default `/general/placement_ratio` of `20` skips smart placement for compact windows like RefineID and centers each on the monitor so they overlap; setting `/general/placement_ratio` to `0` enables non-overlapping placement in free screen space (see [install-freebsd.md](install-freebsd.md#xfce-xfwm4-window-placement)).

### Phase 1: Unify with Core & Bring in RAPP with CPace PAKE
- Update `Cargo.toml` to depend on modular `refineid-core` components (`refineid-rapp`, `refineid-sign`, `refineid-emrtd`, `refineid-pcsc`).
- Replace in-tree `crates/refineid-lib-core/src/rapp` with `refineid-rapp` through `crates/refineid-rapp-core` (done).
- Standardize on CPace KC2, `Noise_XXpsk3_25519_ChaChaPoly_SHA512`, `Noise_KK_25519_ChaChaPoly_SHA512`, and wire protocol v26.11.8: the phone shows the pairing code, serves its random offer after the pairing preamble, and the workstation types the code.
- Verify interoperability tests pass against canonical vectors.

### Phase 2: Design `refineid-gui-core` (Headless Dialogue Layer)
- Create `crates/refineid-gui-core`.
- Implement `RefineIdController` with background PC/SC thread (`SCardGetStatusChange`).
- Enforce strict PIN length and weak PIN denylists.
- Enforce zeroization of all sensitive memory buffers on drop.
- Establish the `UiDriver` trait, `UiState`, and `UserIntent` structures.
- Ensure 100% headless unit-testability in CI without display servers.

### Phase 3: Implement `refineid-gui-fltk` (Tier 2 / Purist)
- Create `crates/refineid-gui-fltk` using `fltk` 1.5.
- Implement masked PIN input via `fltk::input::SecretInput` with numeric filtering callbacks.
- Replace `rfd` with `fltk::dialog::NativeFileChooser`.
- Run `cargo audit` to confirm complete elimination of `bincode`, `ttf-parser`, and Slint transitives.

### Phase 4: Implement `refineid-gui-gtk4` (Tier 1 / Modern Desktop)
- Create `crates/refineid-gui-gtk4` using `gtk4` 0.9.
- Implement native window shell using `AdwApplicationWindow` / `gtk::ApplicationWindow`.
- Leverage native `gtk::PasswordEntry` for masked credential entry.
- Implement modern async file dialogs via `gtk::FileDialog`.
- Provide native AT-SPI screen reader accessibility and automatic light/dark mode adaptation.

### Phase 5: Umbrella Dispatcher Binary & Packaging Cleanup
- Configure `crates/refineid-gui` as an umbrella executable selecting the backend via Cargo features:
  - `--features fltk` (default for BSD, minimal X11, recovery environments).
  - `--features gtk4` (default for standard Linux desktop distributions).
- Support explicit runtime driver selection via CLI flag (`refineid-gui --driver fltk|gtk4`).
- Remove `patchelf --add-rpath` across X11/Wayland libraries in `nix/package.nix`.
- Remove NetBSD `SLINT_DEFAULT_FONT` workarounds from `doc/install-netbsd.md`.
- Remove redundant X11 development dependencies from `script/package-deb.sh`.
