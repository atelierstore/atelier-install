//! Pairs this iPhone, signs an app with an Apple ID and installs it, all
//! from rootshell (App Store), in one WebAssembly program: no computer and
//! no second app. It
//!
//! 1. pairs with the iPhone, unless an earlier run or Atelier's pairing
//!    program did (`pairing.rs`),
//! 2. opens a tunnel to it through LocalDevVPN (`phone.rs`), on a TCP
//!    stack it drives step by step (`tunnel.rs`),
//! 3. gets the IPA (`ipa.rs`),
//! 4. signs in to Apple with the Apple ID (`apple.rs`), through the
//!    anisette servers by Atelier's rules (`route.rs`), or with Apple's
//!    token from the last sign-in, without the password (`token.rs`),
//! 5. signs the app for this iPhone, once the user said yes to what it
//!    takes from the Apple ID,
//! 6. installs it as a developer's app, the way Xcode does, and
//! 7. hands the app what it takes (`handoff.rs`): what its Info.plist
//!    declares, once the user said yes, or, for Atelier, the pairing, and,
//!    when Atelier takes them, the certificate it's signed with and the
//!    sign-in, with the password or Apple's token, as it takes it, so that
//!    it opens signed in (`certificate.rs`).
//!    It deletes its own copy of the pairing once the app has it.
//!
//! What a step makes is kept until the install's done (`kept.rs`), so a run
//! stopped on the way, by a connection that broke or Control-C, goes on
//! from where it stopped: the same IPA isn't downloaded or signed again.
//!
//! rootshell's programs have one thread, blocking sockets and no async
//! runtime, so each of idevice's and isideload's async steps runs to its end
//! at once, on sockets that are always ready (`blocking.rs`). They run in a
//! web view in no window, whose work WebKit can suspend while the program
//! asks rootshell nothing, so this one checks in as it works (`awake.rs`).
//! isideload's HTTPS goes through rootshell's own TLS, Apple's, on
//! connections this program hands it (`net.rs`, vendor/isideload), and
//! its files through the system's (`vfs.rs`).

mod address;
mod apple;
mod awake;
mod blocking;
mod certificate;
mod door;
mod handoff;
mod ipa;
mod kept;
mod machine;
mod mdns;
mod net;
mod page;
mod pairing;
mod phone;
// File reads and writes in pieces rootshell can carry, and folders,
// renames and deletes with the errors std expects, for std and every
// crate.
mod chunks;
// Folder listings that go to the end, which rootshell's don't.
#[cfg(any(target_os = "wasi", test))]
mod listing;
mod paths;
mod route;
mod running;
mod source;
mod state;
mod terminal;
#[cfg(test)]
mod testing;
mod token;
mod tunnel;
mod upload;
mod vfs;

use std::fs;
use std::future::Future;
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use isideload::dev::developer_session::DeveloperSession;

use crate::certificate::{Format, Secret};
use crate::handoff::HandOffs;
use crate::page::{Bar, View};
use crate::pairing::Pairing;
use crate::state::{AppleIdHash, State};
use crate::terminal::Stop;
use crate::token::Token;

/// The system's, checking in with rootshell every so often (`awake.rs`).
#[global_allocator]
static ALLOCATOR: awake::Allocator = awake::Allocator;

const USAGE: &str = "\
atelier-install: pairs this iPhone, signs an app with your Apple ID and
installs it, all from rootshell.

Before it: turn Developer Mode on, be on Wi-Fi, and have LocalDevVPN.

  ./atelier-install.wasm                  install the IPA in rootshell's folder
  ./atelier-install.wasm --ipa <where>    install the IPA at a path or an https link
  ./atelier-install.wasm --check          only pair, and check LocalDevVPN
  ./atelier-install.wasm --sign-in        only check that Apple takes your Apple ID
  ./atelier-install.wasm --page <link>    install Atelier's newest release, asking on
                                          the page at <link>, http://127.0.0.1:PORT/#KEY,
                                          as the Install Atelier Shortcut runs it
  ./atelier-install.wasm --step-aside     only ask a run with the page, still going in
                                          another tab, to stop, as the Shortcut does
                                          first: the new run goes on from where it was

  --sha256 <hex>      the IPA's SHA-256, to check it against
  --address <ip>      this iPhone's Wi-Fi address, for pairing, in place of
                      ifconfig.txt (ifconfig en0 > ifconfig.txt makes it)
  --port <number>     the iPhone's pairing service's port, when it isn't 49152
  --anisette <link>   your own anisette server, in place of Atelier's list
  --pairing-to <path> where the app takes this iPhone's pairing, in its
                      container, when its Info.plist doesn't say (it's asked)
  --redo              sign the IPA anew, where a run that stopped would go on
  --shortcut <n>      with --page: the Install Atelier Shortcut's version, from 2;
                      without it, the page says to delete that Shortcut and add
                      the new one, which shows the page over rootshell
  --other-apple-id    ask for the Apple ID, where the program would sign in
                      with the one it kept from the last sign-in
  --forget            delete what this program keeps in .atelier
";

/// The steps of a whole install.
const STEPS: u32 = 7;

#[derive(Default, Debug, Clone, PartialEq)]
struct Options {
    ipa: Option<String>,
    sha256: Option<String>,
    address: Option<String>,
    port: Option<u16>,
    anisette: Option<String>,
    pairing_to: Option<String>,
    /// The page to ask on, in place of the terminal (page.rs).
    page: Option<page::Address>,
    /// The Install Atelier Shortcut's version, with the page (page.rs).
    shortcut: Option<u32>,
    redo: bool,
    check: bool,
    sign_in: bool,
    other_apple_id: bool,
    forget: bool,
    /// Only ask the run going with the page to stop (running.rs).
    step_aside: bool,
    help: bool,
}

fn parse(arguments: impl Iterator<Item = String>) -> Result<Options, String> {
    let mut options = Options::default();
    let mut arguments = arguments;
    while let Some(argument) = arguments.next() {
        let mut value = |name: &str| arguments.next().ok_or(format!("{name} needs a value"));
        match argument.as_str() {
            "-h" | "--help" | "help" => options.help = true,
            "--check" => options.check = true,
            "--sign-in" => options.sign_in = true,
            "--other-apple-id" => options.other_apple_id = true,
            "--forget" => options.forget = true,
            "--redo" => options.redo = true,
            "--step-aside" => options.step_aside = true,
            "--shortcut" => {
                options.shortcut = Some(
                    value("--shortcut")?
                        .parse()
                        .ok()
                        .filter(|version| *version >= 1)
                        .ok_or("--shortcut takes the Shortcut's version, a number from 1 up")?,
                );
            }
            "--ipa" => options.ipa = Some(value("--ipa")?),
            "--sha256" => {
                let digest = value("--sha256")?;
                if digest.len() != 64 || !digest.chars().all(|c| c.is_ascii_hexdigit()) {
                    return Err("--sha256 takes 64 hexadecimal characters".into());
                }
                options.sha256 = Some(digest);
            }
            "--address" => options.address = Some(value("--address")?),
            "--port" => {
                options.port = Some(
                    value("--port")?
                        .parse()
                        .ok()
                        .filter(|port| *port != 0)
                        .ok_or("--port takes a number from 1 to 65535")?,
                );
            }
            "--anisette" => {
                let link = value("--anisette")?;
                if !link.starts_with("https://") {
                    return Err("--anisette takes an https link".into());
                }
                options.anisette = Some(link);
            }
            "--pairing-to" => {
                let path = value("--pairing-to")?;
                options.pairing_to = Some(handoff::container_path(&path).map_err(|_| {
                    "--pairing-to takes a path in the app's container, such as Documents/pairingFile.plist"
                })?);
            }
            "--page" => options.page = Some(page::Address::parse(&value("--page")?)?),
            other => return Err(format!("`{other}` isn't an option")),
        }
    }
    if options.step_aside
        && options
            != (Options {
                step_aside: true,
                ..Options::default()
            })
    {
        return Err("--step-aside goes alone".into());
    }
    if options.shortcut.is_some() && options.page.is_none() {
        return Err("--shortcut goes with --page".into());
    }
    if options.page.is_some()
        && (options.ipa.is_some()
            || options.sha256.is_some()
            || options.pairing_to.is_some()
            || options.check
            || options.sign_in
            || options.forget)
    {
        return Err(
            "--page installs Atelier's newest release: it goes without --ipa, --sha256, --pairing-to, --check, --sign-in and --forget".into(),
        );
    }
    Ok(options)
}

fn main() -> ExitCode {
    let options = match parse(std::env::args().skip(1)) {
        Ok(options) => options,
        Err(problem) => {
            eprintln!("{problem}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    if options.help {
        print!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    if options.step_aside {
        running::step_aside(&State::find());
        return ExitCode::SUCCESS;
    }
    // For a line that didn't ask first, and before this run touches what
    // it keeps.
    let took_over = options.page.is_some() && running::step_aside(&State::find());

    let result = State::open().map_err(Stop::from).and_then(|state| {
        if options.forget {
            if !forget_confirmed()? {
                println!("Nothing was deleted.");
                return Ok(());
            }
            state.forget()?;
            println!(
                "Deleted what this program kept: the pairing, the signing key and the sign-in servers' states."
            );
            return Ok(());
        }
        terminal::start_log(&state::files_folder().join(LOG));
        terminal::log(format!("atelier-install {}", env!("CARGO_PKG_VERSION")));
        if took_over {
            terminal::log("a run with the page was still going in another tab: it stopped");
        }
        if net::has_177_calls() {
            terminal::log("rootshell: 1.0.16-177 or later");
        } else {
            // Right under its runtime's "unhandled env." line, which this
            // explains.
            terminal::log("rootshell: older than 1.0.16-177");
            terminal::say("This rootshell is older than 1.0.16-177, so the installer can't ask");
            terminal::say("Bonjour where the iPhone's pairing service is.");
        }
        prepare(&state);
        if let Some(address) = &options.page {
            let shortcut = options.shortcut.unwrap_or(1);
            page::start(address, shortcut)?;
            if let Some(word) = running::note(&state, address.port) {
                page::stops_for(word);
            }
            terminal::no_notifications();
            if shortcut < page::OLDEST {
                return Err(earlier_shortcut());
            }
            page::wait_for_visit()?;
        }
        let result = run(&options, &state);
        // The IPA as it was unpacked and signed, unless it waits for the
        // next run to install it.
        kept::tidy(&state);
        if let Err(stop) = &result {
            println!("\nThe steps and errors of this run are in {LOG}, in rootshell's folder.");
            page::stopped(stop);
        }
        page::end();
        result
    });
    running::clear();
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(stop) => {
            terminal::log(format!("stopped: {}", stop.what));
            eprintln!("\n{}.", stop.what.trim_end_matches('.'));
            for line in &stop.next {
                eprintln!("  {line}");
            }
            if stop.apple_down {
                eprintln!("  Apple's System Status: {}", apple::SYSTEM_STATUS);
            }
            ExitCode::FAILURE
        }
    }
}

/// The log, in the folder Files shows, to send along when a run fails.
const LOG: &str = "atelier-install.log";

/// An Install Atelier Shortcut older than the installer goes with: the page
/// says to delete it and add the new one, before anything else, as iOS
/// would keep both and the website runs the Shortcut by its name. The
/// terminal says the same.
fn earlier_shortcut() -> Stop {
    terminal::log("the page: an earlier Shortcut, so it says to delete it and add the new one");
    page::show(View::EarlierShortcut);
    if page::wait_for_visit().is_ok() {
        page::end();
    }
    Stop::new("This Install Atelier Shortcut is an earlier one: it opens the page in Safari, which needs Location Diary Mode. The new one shows it over rootshell")
        .next("Delete this one first: in Shortcuts, touch and hold Install Atelier, then tap Delete. If you also have Install Atelier 2, delete it too.")
        .next("Then add the new one at atelierstore.app/apple-id: tap Install Atelier to add it, then again to run it.")
}

/// Hands isideload what rootshell has in place of what it'd take from the
/// system: connections, with rootshell's TLS, and files, with its
/// temporary folder in `.atelier`. Its signing checks in as it hashes, and
/// answers the page.
fn prepare(state: &State) {
    isideload::http::set_connector(Arc::new(|host: &str, port: u16, tls: bool| {
        let stream = net::Stream::connect_host(host, port, tls)?;
        // Apple's servers and the anisette servers have a time limit (#12).
        // rootshell documents its receive limit for TCP and UDP: should it
        // refuse one on TLS, the connection goes on without, as before.
        if let Some(limit) = apple::read_limit(host)
            && let Err(error) = stream.set_read_limit(Some(limit))
        {
            terminal::log(format!("no read limit for {host}: {error}"));
        }
        Ok(Box::new(stream) as Box<dyn isideload::http::Stream>)
    }));
    isideload_vfs::set_vfs(Box::new(vfs::StdVfs::new(state.work())));
    apple_codesign_quick::set_check_in(signing_check_in);
    let _ = isideload::init();
}

/// What the signing does as it hashes: checks in with rootshell, and
/// answers the page now and then.
fn signing_check_in() {
    awake::check_in();
    page::tick();
}

/// Runs one of isideload's async steps to its end. All it waits for is
/// rootshell's sockets, which are always ready.
fn wait<T>(step: impl Future<Output = Result<T, Stop>>) -> Result<T, Stop> {
    blocking::run(step).unwrap_or_else(|blocking::NotReady| {
        Err(Stop::new(
            "A step waited for something rootshell's programs can't wait for. That's a bug in this program",
        ))
    })
}

fn run(options: &Options, state: &State) -> Result<(), Stop> {
    println!("atelier-install, a test build. It pairs this iPhone, signs an app with");
    println!("your Apple ID and installs it.");
    if options.sign_in {
        terminal::step(1, 1, "Your Apple ID");
        sign_in(options, state, None)?;
        println!("\nApple takes this Apple ID from here. Nothing was signed or installed.");
        return Ok(());
    }
    let steps = if options.check { 2 } else { STEPS };

    terminal::step(1, steps, "The pairing with this iPhone");
    let (mut pairing, mut paired_now) = match pairing::find(state)? {
        Some(pairing) => (pairing, false),
        None => {
            terminal::say("This iPhone isn't paired with this program yet, so it pairs now.");
            (pairing::pair(state, options.address.as_deref())?, true)
        }
    };

    terminal::step(2, steps, "This iPhone, through LocalDevVPN");
    page::paired();
    // The page checks whether LocalDevVPN is connected, so it asks for it
    // whenever it isn't, and only then.
    if paired_now || page::on() {
        vpn_on()?;
    }
    let connecting = || {
        page::show(View::Busy {
            title: "Connecting to this iPhone".into(),
            bar: None,
        })
    };
    connecting();
    let ports = match options.port {
        Some(port) => vec![port],
        None => pairing_ports(state),
    };
    let (phone, port) = match reach_any(&mut pairing, &ports) {
        // A pairing the iPhone has forgotten, as when it's been reset, or
        // the pairing program's from before that.
        Err((phone::Problem::NotPaired, _)) if !paired_now => {
            let _ = fs::remove_file(state.pairing());
            terminal::say("This iPhone doesn't know the pairing any more, so it pairs anew.");
            pairing = pairing::pair(state, options.address.as_deref())?;
            paired_now = true;
            page::paired();
            vpn_on()?;
            connecting();
            reach_any(&mut pairing, &ports)
        }
        reached => reached,
    }
    .map_err(|(problem, port)| explain(problem, state, port, paired_now))?;
    state.set_port(port);
    let ios = phone
        .ios
        .as_deref()
        .map(|ios| format!(", iOS {ios}"))
        .unwrap_or_default();
    terminal::say_personal(
        format!("Connected to {}{ios}.", phone.name),
        format!("Connected to the iPhone{ios}."),
    );
    let (phone_name, udid) = (phone.name.clone(), phone.udid.clone());
    // Apple's steps take minutes of typing: a new tunnel installs.
    drop(phone);
    if options.check {
        println!("\nThe pairing and LocalDevVPN work: this iPhone is ready for the install.");
        return Ok(());
    }

    terminal::step(3, steps, "The IPA");
    // The page installs Atelier's newest release, as Atelier's source lists
    // it, with its SHA-256.
    let release = options
        .page
        .as_ref()
        .map(|_| source::newest())
        .transpose()?;
    let from_source;
    let options = match &release {
        Some(release) => {
            from_source = Options {
                ipa: Some(release.link.clone()),
                sha256: Some(release.sha256.clone()),
                ..options.clone()
            };
            &from_source
        }
        None => options,
    };
    let kept = kept::Install::load(state);
    if options.redo {
        kept::remove(state, kept.as_ref());
        state.forget_download();
    } else if let Some(kept) = &kept
        && let Some(link) = options
            .ipa
            .as_deref()
            .filter(|link| link.starts_with("https://"))
        && kept.is_from(link, options.sha256.as_deref())
    {
        // Its link: no need to download it again.
        return go_on(state, &mut pairing, port, kept);
    }
    if let Some(release) = &release {
        page::show(View::Busy {
            title: format!("Downloading Atelier {}", release.version),
            bar: Some(Bar::new(0.0, "")),
        });
    }
    let mut ipa = ipa::get(state, options.ipa.as_deref(), options.sha256.as_deref())?;
    if let Some(release) = &release {
        // The page says Atelier throughout.
        if ipa.bundle_id != ipa::ATELIER {
            return Err(Stop::new(format!(
                "The IPA Atelier's source links to is {}, not Atelier",
                ipa.bundle_id
            )));
        }
        ipa.version = release.version.clone();
    }
    terminal::say(format!("{} {} ({}).", ipa.name, ipa.version, ipa.bundle_id));
    if let Some(kept) = kept.filter(|_| !options.redo) {
        if kept.sha256 == ipa.sha256 {
            return go_on(state, &mut pairing, port, &kept);
        }
        // Another IPA's.
        kept.remove(state);
    }
    if let Some(path) = &options.pairing_to {
        ipa.hand_offs.pairing = Some(path.clone());
    }
    agree(&mut ipa)?;
    install(options, state, &mut pairing, &ipa, &phone_name, &udid, port)
}

/// Goes on with the install the last run signed and didn't finish.
fn go_on(
    state: &State,
    pairing: &mut Pairing,
    port: u16,
    kept: &kept::Install,
) -> Result<(), Stop> {
    terminal::say(format!(
        "The last run signed {} {} and stopped before it was installed,",
        kept.name, kept.version
    ));
    terminal::say("so this one goes on from there. ./atelier-install.wasm --redo starts over.");
    finish(state, pairing, port, kept, kept.signing(state))
}

/// Says what the app takes from this program once it's installed, and,
/// for any app but Atelier, asks: it gets nothing without a yes.
fn agree(ipa: &mut ipa::Ipa) -> Result<(), Stop> {
    if let Some(why) = &ipa.refused {
        terminal::log(format!("hand-off refused: {why}"));
        terminal::say(format!(
            "Its Info.plist asks for something this program doesn't hand over: {why}."
        ));
    }
    if ipa.hand_offs.is_empty() || ipa.bundle_id == ipa::ATELIER {
        return Ok(());
    }
    let lines = ipa.hand_offs.lines();
    terminal::say(format!("Once it's installed, {} asks for", ipa.name));
    for line in &lines {
        terminal::say(format!("- {line}."));
    }
    let question = if lines.len() == 1 {
        "Hand it over? Only to an app you trust with it."
    } else {
        "Hand them over? Only to an app you trust with them."
    };
    if !terminal::confirm(question)? {
        ipa.hand_offs = HandOffs::default();
        terminal::say(format!("{} gets none of it.", ipa.name));
    }
    Ok(())
}

/// Steps 4 to 7, with the IPA in hand.
fn install(
    options: &Options,
    state: &State,
    pairing: &mut Pairing,
    ipa: &ipa::Ipa,
    phone_name: &str,
    udid: &str,
    port: u16,
) -> Result<(), Stop> {
    terminal::step(4, STEPS, "Your Apple ID");
    let takes_sign_in = ipa.hand_offs.signing.as_ref().map(|_| ipa);
    let (developer, account) = sign_in(options, state, takes_sign_in)?;

    terminal::step(5, STEPS, &format!("Signing {}", ipa.name));
    let signed = wait(apple::sign(
        state,
        developer,
        &account.hash,
        ipa,
        phone_name,
        udid,
    ))?;

    // Kept with what the app takes, so that a run stopped from here on goes
    // on from here.
    let (signing, signing_problem) = match &ipa.hand_offs.signing {
        Some(_) => match signing_file(&signed, account, ipa.hand_offs.format, state, udid) {
            Ok(file) => (Some(file), None),
            Err(why) => (None, Some(why)),
        },
        None => (None, None),
    };
    let kept = kept::Install {
        source: options.ipa.clone().unwrap_or_default(),
        sha256: ipa.sha256.clone(),
        ipa_bundle_id: ipa.bundle_id.clone(),
        bundle_id: signed.bundle_id.clone(),
        name: ipa.name.clone(),
        version: ipa.version.clone(),
        app: signed.app.clone(),
        hand_offs: ipa.hand_offs.clone(),
        signing_problem,
        signed_at: kept::now(),
    };
    if let Err(error) = kept.save(state, signing.as_deref()) {
        terminal::log(format!("keeping the install: {error}"));
    }
    finish(state, pairing, port, &kept, signing)
}

/// Steps 6 and 7, for a signed app: until they're done, a run that stops
/// leaves it for the next.
fn finish(
    state: &State,
    pairing: &mut Pairing,
    port: u16,
    kept: &kept::Install,
    signing: Option<Vec<u8>>,
) -> Result<(), Stop> {
    terminal::step(6, STEPS, "Installing it");
    let mut phone = install_app(pairing, port, &kept.app, state)?;

    terminal::step(
        7,
        STEPS,
        &format!("What {} takes from this program", kept.name),
    );
    let handed = hand_over(&mut phone, kept, signing.as_deref(), pairing, state);
    kept.remove(state);
    state.forget_download();
    page::show(View::Done {
        release: format!("{} {}", kept.name, kept.version),
        handed,
    });

    terminal::notify(&format!(
        "{} is installed. Before it opens, trust your Apple ID in Settings › General › VPN & Device Management.",
        kept.name
    ));
    println!();
    println!("{} is installed.", kept.name);
    println!();
    println!("Before {} opens the first time:", kept.name);
    println!("  1. Settings › General › VPN & Device Management › your Apple ID › Trust.");
    println!("  2. Open {} from your Home Screen.", kept.name);
    println!("It opens for 7 days. This test build doesn't renew it: run it again");
    println!("before then.");
    println!();
    println!("You can leave rootshell now.");
    Ok(())
}

/// Installs the signed app through a new tunnel. When the connection
/// breaks, as it does once rootshell has been off screen a while, it
/// reaches the iPhone again by itself, once rootshell is back, and goes on
/// from where the upload broke: the app is signed already.
fn install_app(
    pairing: &mut Pairing,
    port: u16,
    app: &Path,
    state: &State,
) -> Result<phone::Phone, Stop> {
    let mut phone = reach(pairing, port).map_err(|problem| explain(problem, state, port, false))?;
    let mut upload = upload::Upload::default();
    // Where the bar is: where a try broke, for the next.
    let mut at = 0;
    loop {
        page::show(View::Installing {
            signed: true,
            bar: Bar::new(at as f64 / 100.0, INSTALLING),
        });
        let shown = AtomicU64::new(u64::MAX);
        let checked_in = awake::checked_in();
        let installed = phone.install(app, &mut upload, |percent| {
            awake::check_in();
            if shown.swap(percent, Ordering::Relaxed) != percent {
                terminal::bar(percent as f64 / 100.0, format!("{percent}%"));
                page::bar(percent as f64 / 100.0, INSTALLING);
            } else {
                // As the signing does: the page, and the Shortcut when its
                // web view closes, don't wait for the next percent.
                page::tick();
            }
        });
        terminal::log(format!(
            "install: checked in {} times",
            awake::checked_in() - checked_in
        ));
        match installed {
            Ok(()) => {
                terminal::done("Installed.");
                return Ok(phone);
            }
            Err(report) => {
                println!();
                let report = format!("{report:?}");
                terminal::log(format!("install: {report}"));
                if !connection_broke(&report) {
                    return Err(install_problem(&report));
                }
                at = upload.percent();
                terminal::notify("The install's connection broke: open rootshell, and it goes on.");
                terminal::say("The connection to this iPhone broke, as it can while rootshell");
                terminal::say(format!(
                    "isn't on screen. It goes on from {at}% once rootshell is back."
                ));
                phone = reach_again(pairing, port, state, at)?;
                terminal::say(format!("Connected again: going on from {at}%."));
            }
        }
    }
}

/// How long the program waits between two tries at reaching the iPhone
/// again. While rootshell isn't on screen, iOS holds the program where it
/// is, so it tries again only once rootshell is back.
const AGAIN: Duration = Duration::from_secs(2);
/// How many tries fail before it says what to check.
const SAY_AFTER: u32 = 3;

/// Reaches the iPhone again, once the install's connection broke at `at`%:
/// tries until it can, answering the page meanwhile. It stops only when
/// the iPhone refuses the pairing, as trying again wouldn't change that.
fn reach_again(
    pairing: &mut Pairing,
    port: u16,
    state: &State,
    at: u64,
) -> Result<phone::Phone, Stop> {
    let mut tries = 0u32;
    loop {
        let waited = std::time::Instant::now();
        while waited.elapsed() < AGAIN {
            page::tick();
            std::thread::sleep(Duration::from_millis(200));
        }
        tries += 1;
        match phone::connect(&mut pairing.file, port) {
            Ok(phone) => {
                terminal::log(format!("install: reached the iPhone again, try {tries}"));
                return Ok(phone);
            }
            Err(phone::Problem::NotPaired) => {
                return Err(explain(phone::Problem::NotPaired, state, port, false));
            }
            Err(problem) => {
                if tries <= SAY_AFTER || tries.is_multiple_of(30) {
                    terminal::log(format!(
                        "install: try {tries} at reaching the iPhone: {problem:?}"
                    ));
                }
                if tries == SAY_AFTER {
                    terminal::say(
                        "Can't reach this iPhone yet. Check that LocalDevVPN is connected:",
                    );
                    terminal::say("this keeps trying, and Control-C stops.");
                    page::show(View::Installing {
                        signed: true,
                        bar: Bar::new(at as f64 / 100.0, CANT_REACH),
                    });
                }
            }
        }
    }
}

/// What the page's bar says when the program can't reach the iPhone again.
const CANT_REACH: &str = "Can't reach this iPhone: check that LocalDevVPN is connected";

/// What the page's bar says as it installs.
const INSTALLING: &str = "Installing on this iPhone";

/// Whether what stopped the install was its connection breaking, rather
/// than the iPhone refusing it.
fn connection_broke(report: &str) -> bool {
    [
        "BrokenPipe",
        "ConnectionReset",
        "ConnectionAborted",
        "UnexpectedEof",
        "the connection broke",
    ]
    .iter()
    .any(|sign| report.contains(sign))
}

/// Step 7: hands the app, as it was just installed, what it takes:
/// `signing`, the certificate and the sign-in, when it takes them. Whether
/// it has all of it, and Atelier takes both, the pairing and the sign-in.
fn hand_over(
    phone: &mut phone::Phone,
    kept: &kept::Install,
    signing: Option<&[u8]>,
    pairing: &Pairing,
    state: &State,
) -> bool {
    let (name, atelier) = (&kept.name, kept.ipa_bundle_id == ipa::ATELIER);
    let mut handed = !atelier;
    if kept.hand_offs.is_empty() {
        terminal::say(format!("{name} takes nothing from this program."));
    }
    let mut paired = kept.hand_offs.pairing.is_none();
    if let Some(path) = &kept.hand_offs.pairing {
        match phone.give(&kept.bundle_id, path, &pairing.bytes) {
            Ok(()) => {
                paired = true;
                let _ = fs::remove_file(state.pairing());
                terminal::say(format!(
                    "{name} has this iPhone's pairing now, and this program's copy is deleted."
                ));
            }
            Err(error) => {
                terminal::log(format!("giving the pairing: {error:?}"));
                terminal::say(format!("Couldn't hand {name} this iPhone's pairing."));
                if atelier {
                    terminal::say("Atelier will ask to pair in its own setup.");
                }
                terminal::say(
                    "This program keeps its copy; ./atelier-install.wasm --forget deletes it.",
                );
            }
        }
    }
    // Atelier opens signed in, and signs with the same certificate rather
    // than asking Apple for another. This program keeps the key too, for its
    // next run.
    let Some(path) = &kept.hand_offs.signing else {
        if atelier {
            terminal::say(format!(
                "This build of Atelier doesn't take a sign-in from this program. {YOURSELF}"
            ));
        }
        return handed;
    };
    let given = match signing {
        Some(file) => phone.give(&kept.bundle_id, path, file).map_err(|error| {
            terminal::log(format!("giving the sign-in: {error:?}"));
            format!("Couldn't hand {name} your sign-in and this program's certificate.")
        }),
        None => Err(kept
            .signing_problem
            .clone()
            .unwrap_or_else(|| "The sign-in wasn't kept from the last run.".into())),
    };
    handed |= paired && given.is_ok();
    match given {
        Ok(()) if atelier => terminal::say(
            "Atelier has your sign-in and this program's certificate: it opens signed in, and signs with this certificate rather than asking Apple for another.",
        ),
        Ok(()) => terminal::say(format!(
            "{name} has your sign-in and this program's certificate."
        )),
        Err(why) if atelier => terminal::say(format!("{why} {YOURSELF}")),
        Err(why) => terminal::say(why),
    }
    handed
}

/// Whom the run signed in as, and what the app that takes the sign-in
/// signs in with.
struct Account {
    /// What the sign-in and the signing key are kept under.
    hash: AppleIdHash,
    /// The Apple ID, when it was asked for: not when the run signed in with
    /// the one token kept, which only goes for an app that takes no sign-in.
    email: Option<String>,
    /// The password, when it was asked for: not when the run signed in with
    /// the token the last one kept.
    password: Option<String>,
    /// Apple's token for the sign-in, with the anisette server it went
    /// through.
    token: Token,
}

/// Whether a run may sign in with a kept token, and whether with the one
/// kept for a single Apple ID, without asking for it. `takes`: the format
/// of the hand-off, when the app takes the sign-in.
fn token_use(options: &Options, takes: Option<Format>) -> (bool, bool) {
    // --sign-in checks the password, and an app that takes it in version 1
    // of the hand-off takes it.
    let with_token = !options.sign_in && takes != Some(Format::Password);
    // An app that takes the sign-in takes the Apple ID with it.
    let without_asking = with_token && takes.is_none() && !options.other_apple_id;
    (with_token, without_asking)
}

/// Signs in to Apple: with the token the last sign-in kept, when there's
/// one and Apple takes it, otherwise with the Apple ID and password. When
/// one Apple ID has a token kept, and no app takes the sign-in, which would
/// name the Apple ID, it goes without asking for it.
/// `takes_it`, the app that takes the sign-in once it's installed, which
/// takes the password with it in version 1 of the hand-off, and the token
/// in its place in version 2.
fn sign_in(
    options: &Options,
    state: &State,
    takes_it: Option<&ipa::Ipa>,
) -> Result<(DeveloperSession, Account), Stop> {
    if page::on() {
        return sign_in_on_page(options, state, takes_it);
    }
    let (with_token, without_asking) = token_use(options, takes_it.map(|ipa| ipa.hand_offs.format));
    let anisette = options.anisette.as_deref();
    let kept_one = match Token::kept(state, kept::now()).as_slice() {
        [one] if without_asking => Some(one.clone()),
        _ => None,
    };
    if let Some(hash) = &kept_one
        && let Some((developer, token)) = wait(apple::kept_sign_in(state, hash, anisette))?
    {
        terminal::say("Signed in.");
        terminal::say("./atelier-install.wasm --other-apple-id signs in with another Apple ID.");
        return Ok((
            developer,
            Account {
                hash: hash.clone(),
                email: None,
                password: None,
                token,
            },
        ));
    }
    let email = terminal::ask("Apple ID: ")?.to_lowercase();
    if email.is_empty() {
        return Err(Stop::new("Stopped: no Apple ID was given"));
    }
    let hash = AppleIdHash::of(&email);
    // Not again, when it was just tried.
    if with_token
        && kept_one.as_ref() != Some(&hash)
        && let Some((developer, token)) = wait(apple::kept_sign_in(state, &hash, anisette))?
    {
        terminal::say("Signed in.");
        return Ok((
            developer,
            Account {
                hash,
                email: Some(email),
                password: None,
                token,
            },
        ));
    }
    match takes_it {
        Some(ipa) if ipa.hand_offs.format == Format::Token => {
            terminal::say(format!(
                "The password only goes to Apple. {} gets Apple's token for this sign-in,",
                ipa.name
            ));
            terminal::say("not the password. Apple may ask for a code.");
        }
        Some(ipa) if ipa.bundle_id == ipa::ATELIER => {
            terminal::say(
                "The password goes to Apple, and to Atelier on this iPhone, which keeps it",
            );
            terminal::say("in its Keychain to sign in. Apple may ask for a code.");
        }
        Some(ipa) => terminal::say(format!(
            "The password goes to Apple, and to {} on this iPhone. Apple may ask for a code.",
            ipa.name
        )),
        None => terminal::say(
            "The password only goes to Apple, and isn't kept. Apple may ask for a code.",
        ),
    }
    let password = terminal::ask_hidden("Password: ")?;
    if password.is_empty() {
        return Err(Stop::new("Stopped: no password was given"));
    }
    terminal::say("Signing in…");
    // rootshell's connections wait for a server for as long as it takes.
    terminal::say("If nothing more shows within a minute, a server isn't answering: press");
    terminal::say("Control-C, and run this again, which tries that server last.");
    let servers = wait(async { Ok(apple::servers(state, options.anisette.as_deref()).await) })?;
    let (developer, token, kept) = wait(apple::sign_in(state, &servers, &email, &password))?;
    terminal::say("Signed in.");
    if kept {
        terminal::say(
            "This program keeps Apple's token for this sign-in, not the password, so that",
        );
        terminal::say("its next run can sign in without the password or a code.");
        terminal::say("./atelier-install.wasm --forget deletes it.");
    }
    Ok((
        developer,
        Account {
            hash,
            email: Some(email),
            password: Some(password),
            token,
        },
    ))
}

/// Signs in on the page: with the Apple ID alone first when a token is
/// kept, which may do without the password, and asks again, saying why,
/// when Apple says the password is wrong.
fn sign_in_on_page(
    options: &Options,
    state: &State,
    takes_it: Option<&ipa::Ipa>,
) -> Result<(DeveloperSession, Account), Stop> {
    let (with_token, _) = token_use(options, takes_it.map(|ipa| ipa.hand_offs.format));
    let anisette = options.anisette.as_deref();
    let mut password = !with_token || Token::kept(state, kept::now()).is_empty();
    let mut problem = None;
    let mut tried = None;
    loop {
        let answer = page::ask(View::SignIn {
            password,
            problem: problem.take(),
        })?;
        let email = answer.text("apple_id").trim().to_lowercase();
        if email.is_empty() {
            continue;
        }
        let hash = AppleIdHash::of(&email);
        if with_token && tried.as_ref() != Some(&hash) {
            tried = Some(hash.clone());
            if let Some((developer, token)) = wait(apple::kept_sign_in(state, &hash, anisette))? {
                terminal::say("Signed in.");
                return Ok((
                    developer,
                    Account {
                        hash,
                        email: Some(email),
                        password: None,
                        token,
                    },
                ));
            }
        }
        let typed = answer.text("password");
        if typed.is_empty() {
            // Apple's token didn't do: the password, then.
            password = true;
            continue;
        }
        terminal::say("Signing in…");
        let servers = wait(async { Ok(apple::servers(state, anisette).await) })?;
        match wait(apple::sign_in(state, &servers, &email, typed)) {
            Ok((developer, token, kept)) => {
                terminal::say("Signed in.");
                if kept {
                    terminal::say(
                        "This program keeps Apple's token for this sign-in, not the password.",
                    );
                }
                return Ok((
                    developer,
                    Account {
                        hash,
                        email: Some(email),
                        password: Some(typed.to_string()),
                        token,
                    },
                ));
            }
            Err(stop) if stop.what == apple::WRONG_PASSWORD => {
                terminal::say(format!("{}.", apple::WRONG_PASSWORD));
                password = true;
                problem = Some(format!("{}.", apple::WRONG_PASSWORD));
            }
            Err(stop) => return Err(stop),
        }
    }
}

/// What --forget says before it deletes anything, as approved on 13 Nov
/// 2026: without the signing key, the next run needs a new certificate,
/// which at Apple's limit means revoking one, maybe Atelier's.
const FORGET_WARNING: &[&str] = &[
    "This deletes what this program kept: the pairing, Apple's token,",
    "the signing key and the sign-in servers' states.",
    "Without the signing key, the next run needs a new certificate.",
    "At Apple's limit that means revoking one, and apps signed with it,",
    "such as Atelier, stop opening until they're signed again.",
];

/// Says what --forget deletes, and whether the user typed yes.
fn forget_confirmed() -> Result<bool, Stop> {
    for line in FORGET_WARNING {
        println!("{line}");
    }
    Ok(is_yes(&terminal::answer("Type yes to delete it all: ")?))
}

/// Only a yes, in any case: --forget can't be undone.
fn is_yes(answer: &str) -> bool {
    answer.trim().eq_ignore_ascii_case("yes")
}

/// What to do when Atelier doesn't get the sign-in.
const YOURSELF: &str = "Sign in to Atelier yourself: it then makes a certificate of its own.";

/// The certificate and the sign-in, in `format`, for an app that takes
/// them (certificate.rs), or why there's none to hand over.
fn signing_file(
    signed: &apple::Signed,
    account: Account,
    format: Format,
    state: &State,
    udid: &str,
) -> Result<Vec<u8>, String> {
    let Some(certificate) = &signed.certificate else {
        return Err("Apple doesn't list the certificate this program signed with.".into());
    };
    // Asked for whenever an app takes the sign-in.
    let apple_id = account
        .email
        .ok_or("This run signed in without asking for the Apple ID.")?;
    let server = account.token.server.clone();
    let secret = match format {
        Format::Password => Secret::Password(
            account
                .password
                .ok_or("This run signed in without the password.")?,
        ),
        Format::Token => Secret::Token(account.token),
    };
    let anisette_state =
        certificate::anisette_state(&state.anisette(&server)).map_err(|error| {
            terminal::log(format!("reading the anisette state: {error}"));
            "Couldn't read the sign-in's anisette state.".to_string()
        })?;
    let sign_in = certificate::SignIn {
        apple_id,
        secret,
        udid: udid.to_string(),
        anisette_server: server,
        anisette_state,
    };
    Ok(certificate.hand_off(&sign_in))
}

/// Has the user connect LocalDevVPN, which the pairing went without. On
/// the page, only when the Shortcut's `ifconfig` didn't list it.
fn vpn_on() -> Result<(), Stop> {
    if page::on() {
        let saved = fs::read_to_string(state::files_folder().join(pairing::IFCONFIG_FILE))
            .unwrap_or_default();
        if address::local_dev_vpn(&saved) {
            terminal::say("LocalDevVPN was connected when the Shortcut started.");
            return Ok(());
        }
        terminal::say("Now open LocalDevVPN and tap Connect, if it isn't connected.");
        page::ask(View::Question {
            title: "Connect LocalDevVPN".into(),
            text: vec!["Open LocalDevVPN and tap Connect, then come back here.".into()],
            options: Vec::new(),
            yes: "It's connected".into(),
            no: None,
        })?;
        return Ok(());
    }
    // The pairing ends in Settings, where the terminal doesn't show.
    terminal::notify(
        "Paired. Open LocalDevVPN and tap Connect if it isn't connected, then come back to rootshell.",
    );
    println!();
    terminal::say("Now open LocalDevVPN and tap Connect, if it isn't connected.");
    terminal::ask("Then come back here and press Return. ")?;
    Ok(())
}

/// Opens the tunnel through the pairing service at `port`. rootshell's
/// connections wait for as long as LocalDevVPN does, so this says how to
/// stop it.
fn reach(pairing: &mut Pairing, port: u16) -> Result<phone::Phone, phone::Problem> {
    terminal::say(format!(
        "Connecting to its pairing service, at port {port}."
    ));
    terminal::say("If nothing more shows within a minute, press Control-C: LocalDevVPN");
    terminal::say("isn't connected, or the pairing service is at another port.");
    phone::connect(&mut pairing.file, port)
}

/// Opens the tunnel through the first of `ports` where the pairing service
/// answers, going on to the next while nothing listens. The port it opened
/// at, or what stopped it and the port it names: the first, when nothing
/// listens at any.
fn reach_any(
    pairing: &mut Pairing,
    ports: &[u16],
) -> Result<(phone::Phone, u16), (phone::Problem, u16)> {
    let first = ports.first().copied().unwrap_or(phone::DEFAULT_PORT);
    for (at, &port) in ports.iter().enumerate() {
        match reach(pairing, port) {
            Ok(phone) => return Ok((phone, port)),
            Err(phone::Problem::NoService(why)) if at + 1 < ports.len() => {
                terminal::log(format!("port {port}: {why}"));
            }
            Err(phone::Problem::NoService(why)) if at > 0 => {
                terminal::log(format!("port {port}: {why}"));
                return Err((phone::Problem::NoService(why), first));
            }
            Err(problem) => return Err((problem, port)),
        }
    }
    Err((phone::Problem::NoService("no port to try".into()), first))
}

/// Where the iPhone's pairing service may be, in the order to try: the
/// ports Bonjour finds at this iPhone's addresses, the port that last
/// worked, iOS's usual one, then the other ports Bonjour finds, in case
/// it lists this iPhone at addresses `ifconfig.txt` doesn't.
fn pairing_ports(state: &State) -> Vec<u16> {
    let ours = fs::read_to_string(state::files_folder().join(pairing::IFCONFIG_FILE))
        .map(|text| address::all(&text))
        .unwrap_or_default();
    let (mine, others) = match phone::find_ports(&ours) {
        Ok((mine, others, found)) => {
            terminal::log(format!("Bonjour: {found}"));
            (mine, others)
        }
        Err(why) => {
            terminal::log(format!("Bonjour: {why}"));
            (Vec::new(), Vec::new())
        }
    };
    let mut ports = Vec::new();
    for port in mine
        .into_iter()
        .chain(state.port())
        .chain([phone::DEFAULT_PORT])
        .chain(others)
    {
        if !ports.contains(&port) {
            ports.push(port);
        }
    }
    terminal::log(format!(
        "ports to try: {}",
        ports
            .iter()
            .map(u16::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    ));
    ports
}

/// What to do when the tunnel didn't open. `paired_now` when the pairing
/// it went on was made in this run.
fn explain(problem: phone::Problem, state: &State, port: u16, paired_now: bool) -> Stop {
    match problem {
        phone::Problem::NoVpn(why) => {
            terminal::log(format!("{}: {why}", phone::DEVICE));
            Stop::new("LocalDevVPN isn't connected")
                .next("Open LocalDevVPN and tap Connect, on Wi-Fi, then run this again.")
        }
        phone::Problem::NoService(why) => {
            terminal::log(format!("port {port}: {why}"));
            Stop::new(format!("The iPhone's pairing service didn't answer at port {port}"))
                .next("Check that Developer Mode is on, in Settings › Privacy & Security › Developer Mode.")
                .next("Then turn LocalDevVPN off and on, and run this again.")
        }
        phone::Problem::NotPaired => {
            // Kept, it would only be refused again.
            let _ = fs::remove_file(state.pairing());
            let stop = Stop::new("This iPhone refused the pairing");
            if paired_now {
                stop.next("Run this again to pair anew, and type the code as it shows.")
            } else {
                stop.next("Run this again to pair anew.")
            }
        }
        phone::Problem::Other(why) => Stop::new(format!("Couldn't connect to this iPhone ({why})"))
            .next("Turn LocalDevVPN off and on, then run this again."),
    }
}

/// What the iPhone's refusal of the install means, when it's one of those
/// a free Apple ID runs into.
fn install_problem(report: &str) -> Stop {
    // rootcause's reports start with an empty line, then a bullet.
    let reason = report
        .lines()
        .map(|line| line.trim().trim_start_matches('●').trim())
        .find(|line| !line.is_empty())
        .unwrap_or("no reason given");
    let stop = Stop::new(format!("The iPhone didn't install it: {reason}"));
    if report.contains("maximum number of installed apps") || report.contains("MaximumAppsLimit") {
        stop.next("This iPhone holds 3 apps signed with a free Apple ID at a time: delete one, then run this again.")
    } else if report.contains("DeveloperMode") || report.contains("Developer Mode") {
        stop.next("Turn Developer Mode on, in Settings › Privacy & Security › Developer Mode, then run this again.")
    } else {
        stop.next("Run this again to try the install again, or with --redo to sign it anew first.")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn options(arguments: &[&str]) -> Result<Options, String> {
        parse(arguments.iter().map(|argument| argument.to_string()))
    }

    #[test]
    fn no_argument_is_a_whole_install() {
        assert_eq!(options(&[]).unwrap(), Options::default());
    }

    #[test]
    fn reads_its_options() {
        let read = options(&[
            "--ipa",
            "https://example.com/Atelier.ipa",
            "--sha256",
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            "--port",
            "49153",
            "--address",
            "192.168.1.20",
        ])
        .unwrap();
        assert_eq!(read.ipa.as_deref(), Some("https://example.com/Atelier.ipa"));
        assert_eq!(read.port, Some(49153));
        assert_eq!(read.address.as_deref(), Some("192.168.1.20"));
        assert!(read.sha256.is_some());
        assert!(options(&["--check"]).unwrap().check);
        assert!(options(&["--sign-in"]).unwrap().sign_in);
        assert!(options(&["--forget"]).unwrap().forget);
        assert!(options(&["--redo"]).unwrap().redo);
        assert!(options(&["--other-apple-id"]).unwrap().other_apple_id);
        assert!(options(&["-h"]).unwrap().help);
    }

    #[test]
    fn steps_aside_alone() {
        assert!(options(&["--step-aside"]).unwrap().step_aside);
        for with in [
            &["--step-aside", "--check"][..],
            &[
                "--page",
                "http://127.0.0.1:24680/#123456789987654321111111111",
                "--step-aside",
            ],
            &["--step-aside", "--shortcut", "2"],
        ] {
            assert_eq!(
                options(with),
                Err("--step-aside goes alone".into()),
                "{with:?}"
            );
        }
    }

    #[test]
    fn takes_the_pages_address_and_nothing_that_goes_against_it() {
        const PAGE: &str = "http://127.0.0.1:24680/#123456789987654321111111111";
        let read = options(&["--page", PAGE]).unwrap();
        assert_eq!(read.page.map(|page| page.port), Some(24680));
        assert!(options(&["--page", "http://127.0.0.1:24680/"]).is_err());
        let sha256 = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        for against in [
            &["--ipa", "Atelier.ipa"][..],
            &["--sha256", sha256],
            &["--pairing-to", "Documents/pairingFile.plist"],
            &["--check"],
            &["--sign-in"],
            &["--forget"],
        ] {
            let mut arguments = vec!["--page", PAGE];
            arguments.extend_from_slice(against);
            assert!(options(&arguments).is_err(), "{against:?}");
        }
        assert_eq!(
            options(&["--page", PAGE, "--shortcut", "2"])
                .unwrap()
                .shortcut,
            Some(2)
        );
        assert_eq!(options(&["--page", PAGE]).unwrap().shortcut, None);
        assert!(options(&["--page", PAGE, "--shortcut", "0"]).is_err());
        assert!(options(&["--page", PAGE, "--shortcut", "two"]).is_err());
        assert!(options(&["--shortcut", "2"]).is_err());
        assert!(
            options(&[
                "--page",
                PAGE,
                "--redo",
                "--port",
                "49153",
                "--anisette",
                "https://anisette.example"
            ])
            .is_ok()
        );
    }

    #[test]
    fn asks_for_the_apple_id_when_the_app_takes_the_sign_in() {
        let none = options(&[]).unwrap();
        assert_eq!(token_use(&none, None), (true, true));
        assert_eq!(token_use(&none, Some(Format::Token)), (true, false));
        assert_eq!(token_use(&none, Some(Format::Password)), (false, false));
        let other = options(&["--other-apple-id"]).unwrap();
        assert_eq!(token_use(&other, None), (true, false));
        let check = options(&["--sign-in"]).unwrap();
        assert_eq!(token_use(&check, None), (false, false));
        assert_eq!(token_use(&check, Some(Format::Token)), (false, false));
    }

    #[test]
    fn forget_deletes_only_after_a_yes() {
        assert!(is_yes("yes"));
        assert!(is_yes(" YES\n"));
        assert!(!is_yes("y"));
        assert!(!is_yes(""));
        assert!(!is_yes("no"));
    }

    #[test]
    fn refuses_what_it_cant_read() {
        assert!(options(&["--ipa"]).is_err());
        assert!(options(&["--address"]).is_err());
        assert!(options(&["--sha256", "abc"]).is_err());
        assert!(options(&["--port", "0"]).is_err());
        assert!(options(&["--port", "70000"]).is_err());
        assert!(options(&["--anisette", "http://example.com"]).is_err());
        assert!(options(&["--pairing-to", "../Documents/pairingFile.plist"]).is_err());
        assert!(options(&["--verbose"]).is_err());
    }

    #[test]
    fn takes_where_an_app_reads_its_pairing() {
        let read = options(&["--pairing-to", "Documents/pairingFile.plist"]).unwrap();
        assert_eq!(
            read.pairing_to.as_deref(),
            Some("Documents/pairingFile.plist")
        );
    }

    /// From an iPhone, 12 Nov 2026, the install's upload after rootshell
    /// went to the background.
    const BROKEN: &str = "\n ● IdeviceError(Socket(Custom { kind: BrokenPipe, error: \"send: the connection broke (29)\" }))\n ╰ vendor/isideload/src/sideload/install.rs:184\n";

    #[test]
    fn tries_again_when_the_connection_broke_not_when_refused() {
        assert!(connection_broke(BROKEN));
        assert!(!connection_broke(
            "ApplicationVerificationFailed: This device has reached the maximum number of installed apps using a free developer profile"
        ));
        assert_eq!(
            install_problem(BROKEN).what,
            "The iPhone didn't install it: IdeviceError(Socket(Custom { kind: BrokenPipe, error: \"send: the connection broke (29)\" }))"
        );
    }

    #[test]
    fn names_a_free_apple_ids_limits() {
        let full = install_problem(
            "ApplicationVerificationFailed: This device has reached the maximum number of installed apps using a free developer profile",
        );
        assert!(full.next[0].contains("3 apps"));
        assert!(install_problem("something else").next[0].contains("--redo"));
    }
}
