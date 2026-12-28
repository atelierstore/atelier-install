//! Apple's side: the sign-in, through anisette servers as the app goes
//! through them (`route.rs`), and the signing, through isideload, the
//! library the app's own Apple ID signing is built on: the certificate,
//! the device, the App ID, its profile and the signature. On this
//! program's copy of isideload, whose HTTP goes through rootshell's TLS,
//! and without a runtime: what it asks, it asks right away.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use isideload::SideloadError;
use isideload::anisette::AnisetteClientInfo;
use isideload::anisette::remote_v3::RemoteV3AnisetteProvider;
use isideload::auth::apple_account::{
    AppleAccount, TrustedNumber, TwoFactorCallbackParams, TwoFactorCallbackResponse,
};
use isideload::dev::app_ids::AppIdsApi;
use isideload::dev::certificates::DevelopmentCertificate;
use isideload::dev::developer_session::DeveloperSession;
use isideload::dev::device_type::DeveloperDeviceType;
use isideload::dev::devices::DevicesApi;
use isideload::dev::teams::{DeveloperTeam, TeamsApi};
use isideload::sideload::builder::{
    ExtensionsBehavior, ExtensionsBehaviorSelection, MaxCertsBehavior, SideloaderBuilder,
    TeamSelection,
};
use isideload::util::callbacks::{ExtensionsBehaviorCallbackBox, MaxCertsCallbackBox};
use isideload::util::fs_storage::FsStorage;
use rootcause::{Report, report};

use crate::awake;
use crate::certificate::{self, Certificate};
use crate::ipa::Ipa;
use crate::kept;
use crate::machine::{self, Readiness};
use crate::page::{self, Bar, View};
use crate::route::{self, Failure, List, Route, Server};
use crate::state::{AppleIdHash, State};
use crate::terminal::{self, Stop};
use crate::token::Token;

/// Atelier's worker, which keeps the list of anisette servers current: the
/// address Atelier asks (`AnisetteListSource.defaultURL`).
const LIST_URL: &str = "https://api.atelierstore.app/anisette";
/// The name Apple lists the certificate's machine under. Not the app's
/// "Atelier": at Apple's limit, the app offers to revoke its own
/// certificates whose key it doesn't hold, and this one signed the app.
const MACHINE_NAME: &str = "Atelier Installer";
/// Apple's "too many certificates".
const TOO_MANY_CERTIFICATES: i64 = 7460;
/// What a wrong password stops with, which the page asks again after.
pub const WRONG_PASSWORD: &str = "Apple says the Apple ID or password is wrong";
/// What a sign-in with the password says when Apple's own servers failed,
/// and the words for a step, or a sign-in with Apple's token, as Atelier
/// says them (atelierstore/Atelier#42, approved on 20 Nov 2026).
const SIGN_IN_DOWN: &str =
    "Apple's sign-in isn't working right now, so it isn't your password or your connection";
const SERVERS_DOWN: &str = "Apple's servers aren't working right now";
/// What a sign-in or a step says when Apple sent nothing in time.
const NO_ANSWER: &str = "Apple didn't answer in time";
const TRY_LATER: &str = "Try again later.";
/// Apple's System Status page, which a stop for Apple's servers failing
/// points to, as the page's template does.
pub const SYSTEM_STATUS: &str = "https://www.apple.com/support/systemstatus/";
/// How long a read from Apple's servers waits for something to come
/// (#12), as Atelier gives each step with Apple a minute: a sign-in takes 2
/// to 6 seconds. The time the code is asked for isn't in it, as no request
/// is open meanwhile.
const APPLE_TIME_LIMIT: Duration = Duration::from_secs(60);
/// How long a read from an anisette server waits: one that doesn't answer
/// then fails as that server, and the sign-in tries the next one, rather
/// than taking Apple's minute and failing as Apple.
const ANISETTE_TIME_LIMIT: Duration = Duration::from_secs(30);
/// The host of Apple's developer services, which Apple's token goes to.
const DEVELOPER_SERVICES: &str = "developerservices2.apple.com";
/// What isideload 0.5.2 says when Apple's answer isn't the plist it should
/// be, as when a server of Apple's that's down answers with a web page:
/// GrandSlam's (the URL bag, the sign-in, the code, the anisette machine's
/// provisioning) and the developer services'.
const UNREADABLE_FROM_APPLE: [&str; 6] = [
    "Failed to parse URL Bag plist",
    "URL Bag plist missing 'urls' dictionary",
    "Failed to parse grandslam response plist",
    "grandslam response missing 'Response'",
    "Failed to parse trusted device response plist",
    "Failed to parse developer request plist",
];
/// What Apple says along with a code when it says nothing, as with -27589
/// at the code on 17 Nov 2026.
const NOTHING_SAID: &str = "Error Description not available";
/// The hosts of the anisette servers this run signs in through, whose
/// reads get [`ANISETTE_TIME_LIMIT`].
static ANISETTE_HOSTS: Mutex<Vec<String>> = Mutex::new(Vec::new());
/// The most times to ask which certificate to revoke. isideload asks Apple
/// for the certificate 4 times in all, coming here after each "too many
/// certificates", and not again after the fourth, when a revoke would be
/// for nothing.
const MOST_REVOKES: usize = 3;

/// The servers to sign in through: the user's own, the worker's list, or
/// the one built in. What earlier runs were stopped waiting for comes last,
/// as rootshell's connections never give up on a server that doesn't
/// answer, and Control-C is the way out.
pub async fn servers(state: &State, own: Option<&str>) -> List {
    if let Some(own) = own {
        return List::own(own);
    }
    let (stalled, last) = state.take_stalled();
    let list = if stalled.iter().any(|url| url == LIST_URL) {
        terminal::log("anisette list: built in, as the worker's didn't answer before");
        List::built_in()
    } else {
        state.set_trying(LIST_URL);
        let fetched = async {
            let response = isideload::http::Client::new()
                .get(LIST_URL)
                .send()
                .await
                .ok()?;
            List::parse(&response.error_for_status().ok()?.text().await.ok()?)
        }
        .await;
        state.done_trying();
        match fetched {
            Some(list) => {
                terminal::log(format!(
                    "anisette list: the worker's, {} servers",
                    list.servers.len()
                ));
                list
            }
            None => {
                terminal::log("anisette list: built in");
                List::built_in()
            }
        }
    };
    if let Some(url) = last {
        say_stopped_at(&url, Some(&list));
    }
    terminal::log(format!("stopped at before: {}", stalled.len()));
    last_of(list, &stalled)
}

/// Says what the last run was stopped waiting for: `url`, by its name in
/// `list` when it's there.
fn say_stopped_at(url: &str, list: Option<&List>) {
    let name = if url == LIST_URL {
        "Atelier's list of servers".to_string()
    } else {
        list.and_then(|list| list.servers.iter().find(|server| server.url == url))
            .map_or(url.to_string(), |server| server.name.clone())
    };
    terminal::say(format!(
        "The last run was stopped waiting for {name}, so this one tries it last."
    ));
}

/// `list` with the servers in `stalled` last, in the order they stalled.
fn last_of(mut list: List, stalled: &[String]) -> List {
    let (mut stale, fresh): (Vec<Server>, Vec<Server>) = list
        .servers
        .into_iter()
        .partition(|server| stalled.contains(&server.url));
    stale.sort_by_key(|server| stalled.iter().position(|url| *url == server.url));
    list.servers = fresh.into_iter().chain(stale).collect();
    list
}

/// How long a read from `host` waits for something to come before it fails
/// (#12): Apple's servers and the anisette servers signed in through have a
/// limit, and the others, such as the IPA's, wait however long, as before.
/// rootshell only has limits from 1.0.16-177 on.
pub fn read_limit(host: &str) -> Option<Duration> {
    if is_apple(host) {
        Some(APPLE_TIME_LIMIT)
    } else if ANISETTE_HOSTS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .iter()
        .any(|anisette| anisette == host)
    {
        Some(ANISETTE_TIME_LIMIT)
    } else {
        None
    }
}

/// Gives the reads from the anisette server at `url` their limit.
fn limit_reads_from(url: &str) {
    let Some(host) = isideload::http::host(url) else {
        return;
    };
    let mut hosts = ANISETTE_HOSTS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if !hosts.contains(&host) {
        hosts.push(host);
    }
}

/// Whether `host` is Apple's.
fn is_apple(host: &str) -> bool {
    host == "apple.com" || host.ends_with(".apple.com")
}

/// Signs in to Apple's developer services: the session, Apple's token for
/// it, with the anisette server it went through, and whether that token is
/// kept for the next run (token.rs).
pub async fn sign_in(
    state: &State,
    list: &List,
    email: &str,
    password: &str,
) -> Result<(DeveloperSession, Token, bool), Stop> {
    let cancelled = Arc::new(AtomicBool::new(false));
    let mut route = Route::new(list, state.last_server().as_deref());
    let mut server = route.start();
    let mut tried = 0;
    let mut last = None;
    while let Some(current) = server {
        tried += 1;
        terminal::log(format!("sign-in through {}", current.name));
        state.set_trying(&current.url);
        let result = attempt(state, list, &current, email, password, cancelled.clone()).await;
        state.done_trying();
        match result {
            Ok((developer, token)) => {
                state.set_last_server(&current.url);
                state.clear_stalled();
                let kept = keep(state, &AppleIdHash::of(email), &token);
                return Ok((developer, token, kept));
            }
            Err(report) => {
                let problem = Problem::of(&report, cancelled.load(Ordering::SeqCst));
                terminal::log(format!("sign-in failed: {problem:?}"));
                if problem.apples() {
                    terminal::log(format!("  {}", chain(&report)));
                }
                if problem.failure() == Failure::MachineRefused {
                    forget_machine(state, &current);
                }
                server = route.next(problem.failure());
                last = Some(problem.over(last));
            }
        }
    }
    Err(match last {
        Some(problem) => problem.explain(tried),
        None => Stop::new("There's no server to sign in through"),
    })
}

/// Keeps Apple's token for the next run, and says in the log when Apple
/// says it ends, which tells how long a kept sign-in lasts.
fn keep(state: &State, account: &AppleIdHash, token: &Token) -> bool {
    match token.save(state, account) {
        Ok(()) => {
            terminal::log(format!(
                "kept the sign-in's token, which ends in {}",
                hours_left(token)
            ));
            true
        }
        Err(error) => {
            terminal::log(format!("keeping the sign-in's token: {error}"));
            false
        }
    }
}

/// How long until Apple says `token` ends, for the log.
fn hours_left(token: &Token) -> String {
    match token.ends_at() {
        Some(end) => format!("{} hours", end.saturating_sub(kept::now()) / 3600),
        None => "a time Apple didn't say".to_string(),
    }
}

/// isideload's provider for the anisette server `url`, with its state in
/// `.atelier`: the machine Apple knows the sign-ins through it by.
fn provider(
    state: &State,
    url: &str,
    client_info: Option<(String, String)>,
) -> Result<RemoteV3AnisetteProvider, Report> {
    let client_info = client_info.map(|(client_info, user_agent)| AnisetteClientInfo {
        client_info,
        user_agent,
    });
    Ok(RemoteV3AnisetteProvider::new(
        url,
        Box::new(FsStorage::new(state.anisette(url))),
        "0".to_string(),
    )?
    .set_client_info_override(client_info))
}

/// What a sign-in through `server` sends Apple: the list's client info,
/// unless the server picks its own or the list has none, when it's the one
/// the server hands out, asked for here so that the sign-in and the note
/// beside the server's state (machine.rs) are of the same.
async fn client_info(list: &List, server: &Server) -> Result<(String, String), Report> {
    if let Some(client_info) = list.client_info.clone().filter(|_| !server.own_client_info) {
        return Ok(client_info);
    }
    #[derive(serde::Deserialize)]
    struct HandedOut {
        client_info: String,
        user_agent: String,
    }
    let text = isideload::http::Client::new()
        .get(format!("{}/v3/client_info", server.url))
        .send()
        .await?
        .error_for_status()?
        .text()
        .await?;
    let handed: HandedOut = serde_json::from_str(&text)
        .map_err(|_| report!("The anisette server's client info can't be read"))?;
    let (client_info, user_agent) = (handed.client_info.trim(), handed.user_agent.trim());
    if !header_value(client_info) || !header_value(user_agent) {
        return Err(report!(
            "The anisette server's client info can't go in a header"
        ));
    }
    Ok((client_info.to_string(), user_agent.to_string()))
}

/// Printable ASCII, as an HTTP header's value has to be.
fn header_value(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|byte| (0x20..=0x7e).contains(&byte))
}

/// Gets `server`'s machine ready for a sign-in that sends `client_info`, a
/// new one unless the last was made as that, and says so in the log.
fn ready_machine(state: &State, server: &Server, client_info: &str) -> Result<(), Report> {
    let what = match machine::ready(&state.anisette(&server.url), client_info)? {
        Readiness::Kept => "its machine".to_string(),
        Readiness::New => "a new machine".to_string(),
        Readiness::Replaced(Some(made)) => format!("a new machine, as the last was made as {made}"),
        Readiness::Replaced(None) => {
            "a new machine, as the last was made before its client info was noted".to_string()
        }
    };
    let own = if server.own_client_info {
        ", the server's own"
    } else {
        ""
    };
    terminal::log(format!("sign-in: {what}, sending {client_info}{own}"));
    Ok(())
}

/// Deletes `server`'s machine, which Apple refused, for the next sign-in
/// through it to make a new one, and says so in the log.
fn forget_machine(state: &State, server: &Server) {
    match machine::forget(&state.anisette(&server.url)) {
        Ok(_) => terminal::log(format!(
            "sign-in: Apple refused {}'s machine, so it's deleted",
            server.name
        )),
        Err(error) => terminal::log(format!(
            "sign-in: deleting {}'s machine: {error}",
            server.name
        )),
    }
}

async fn attempt(
    state: &State,
    list: &List,
    server: &Server,
    email: &str,
    password: &str,
    cancelled: Arc<AtomicBool>,
) -> Result<(DeveloperSession, Token), Report> {
    limit_reads_from(&server.url);
    let client_info = client_info(list, server).await?;
    ready_machine(state, server, &client_info.0)?;
    let provider = provider(state, &server.url, Some(client_info.clone()))?;
    // Apple's answered by the time it asks for a code: a run stopped at
    // the code wasn't stopped waiting for the server.
    let answered = state.clone();
    let ask = move |params: TwoFactorCallbackParams| {
        answered.done_trying();
        let cancelled = cancelled.clone();
        async move { Ok(ask_code(&params, &cancelled)) }
    };
    let mut account = AppleAccount::builder(email)
        .anisette_provider(provider)
        .login(password, ask)
        .await?;
    // As isideload's `DeveloperSession::from_account`, keeping the token.
    let token = account.get_app_token("xcode.auth").await?;
    let adsid = account
        .spd
        .as_ref()
        .and_then(|spd| spd.get("adsid"))
        .and_then(plist::Value::as_string)
        .ok_or_else(|| report!("Apple's sign-in didn't say the account's adsid"))?
        .to_string();
    let kept = Token::new(&server.url, Some(client_info), &adsid, &token, kept::now());
    let developer = DeveloperSession::new(
        token,
        adsid,
        account.grandslam_client.clone(),
        account.anisette_generator.clone(),
    );
    Ok((developer, kept))
}

/// Signs in with the token an earlier sign-in kept for `account`, without
/// the password, through the anisette server that one went through: the
/// session, and that token. None when there's no token worth trying, or
/// Apple doesn't take it, which it then deletes, or it didn't go through:
/// the password then signs in. Err when Apple's servers failed (#12): the
/// token is kept, and the password isn't tried in its place, as Apple
/// would fail it too. `own`: the server the user asked for, if any.
pub async fn kept_sign_in(
    state: &State,
    account: &AppleIdHash,
    own: Option<&str>,
) -> Result<Option<(DeveloperSession, Token)>, Stop> {
    let Some(token) = Token::load(state, account, kept::now()) else {
        return Ok(None);
    };
    if own.is_some_and(|own| own != token.server) {
        terminal::log("kept sign-in: not tried, another server was asked for");
        return Ok(None);
    }
    // What a run stopped waiting for goes last, this run's attempt with the
    // token included; servers() says it otherwise.
    let (_, last) = state.take_stalled();
    if let Some(url) = &last {
        say_stopped_at(url, None);
    }
    if let Some(why) = not_worth_trying(&token, state) {
        terminal::log(format!("kept sign-in: not tried, {why}"));
        return Ok(None);
    }
    terminal::say("Signing in with Apple's token from the last sign-in, without the password…");
    terminal::say("If nothing more shows within a minute, its server isn't answering: press");
    terminal::say("Control-C, and run this again, which signs in with the password.");
    terminal::log(format!(
        "sign-in: the kept one, through {}, which ends in {}",
        token.server,
        hours_left(&token)
    ));
    state.set_trying(&token.server);
    let result = resume(state, account, &token).await;
    state.done_trying();
    match result {
        Ok(developer) => {
            state.set_last_server(&token.server);
            state.clear_stalled();
            Ok(Some((developer, token)))
        }
        Err(report) => {
            let refused = refused(&report);
            let problem = Problem::of(&report, false);
            terminal::log(format!(
                "kept sign-in failed{}: {}",
                if refused { ", refused" } else { "" },
                chain(&report)
            ));
            if refused {
                Token::forget(state, account);
                terminal::say(
                    "Apple doesn't take that token any more, so this run asks for the password.",
                );
            } else if problem.down() {
                terminal::log(format!(
                    "kept sign-in: {problem:?}, so the token is kept and the password isn't tried"
                ));
                return Err(problem.explain_step(None));
            } else {
                terminal::say("That didn't go through, so this run asks for the password.");
            }
            Ok(None)
        }
    }
}

/// Why `token` isn't worth trying, if it isn't: a run was stopped waiting
/// for its server, which rootshell's connections would wait for again for
/// good, or its server's state, the machine Apple knows the token by, is
/// gone.
fn not_worth_trying(token: &Token, state: &State) -> Option<&'static str> {
    if state.stalled_at(&token.server) {
        Some("a run was stopped waiting for its server")
    } else if certificate::anisette_state(&state.anisette(&token.server)).is_err() {
        Some("its server's state is gone")
    } else {
        None
    }
}

/// The developer session for the kept `token`, once Apple has listed the
/// account's teams with it.
async fn resume(
    state: &State,
    account: &AppleIdHash,
    token: &Token,
) -> Result<DeveloperSession, Report> {
    limit_reads_from(&token.server);
    let provider = provider(state, &token.server, token.client_info.clone())?;
    // Only its GrandSlam client and anisette are used, which don't take the
    // Apple ID: the account isn't signed in to here.
    let account = AppleAccount::builder(account.as_str())
        .anisette_provider(provider)
        .build()
        .await?;
    let mut developer = DeveloperSession::new(
        token.app_token(),
        token.adsid.clone(),
        account.grandslam_client.clone(),
        account.anisette_generator.clone(),
    );
    developer.list_teams().await?;
    Ok(developer)
}

/// Whether Apple refused a kept token, rather than not answering: its
/// developer services said no, with a code, or with HTTP's 401 or 403. Not
/// GrandSlam's 401, which refuses the anisette machine rather than the
/// token (#12).
fn refused(report: &Report) -> bool {
    matches!(Problem::of(report, false), Problem::Developer(..))
        || report.iter_reports().any(|node| {
            node.downcast_current_context::<isideload::http::Error>()
                .filter(|error| error.host().as_deref() == Some(DEVELOPER_SERVICES))
                .and_then(isideload::http::Error::status)
                .is_some_and(|status| status.as_u16() == 401 || status.as_u16() == 403)
        })
}

/// Asks for the code Apple sent, or another way to get one.
fn ask_code(params: &TwoFactorCallbackParams, cancelled: &AtomicBool) -> TwoFactorCallbackResponse {
    let abort = || {
        cancelled.store(true, Ordering::SeqCst);
        TwoFactorCallbackResponse::Abort
    };
    if let Some(error) = &params.last_error {
        terminal::say(error);
    }
    // Whether Apple texts a code as it gives the trusted numbers, and says
    // so, which spares a second text with another code; the fields alone,
    // without the numbers.
    if let Some(first) = &params.first_answer {
        let said = match first.text_sent_to {
            Some(_) => "says a code was texted",
            None => "doesn't say a code was texted",
        };
        terminal::log(format!(
            "Apple's first answer {said}: {}",
            first.fields.join(", ")
        ));
    }
    let selected = params
        .selected_number_id
        .and_then(|id| params.numbers.iter().find(|number| number.id == id))
        .or(params.numbers.first());
    match (params.unknown, params.sms, selected) {
        (true, _, _) => terminal::say("Apple wants a verification code."),
        (false, true, Some(number)) => terminal::say_personal(
            format!(
                "Apple sent a code by text message to {}.",
                number.number_with_dial_code
            ),
            "Apple sent a code by text message to a trusted number.",
        ),
        (false, true, None) => terminal::say("Apple sent a code by text message."),
        (false, false, _) => terminal::say("Apple sent a code to your other Apple devices."),
    }
    if page::on() {
        return ask_code_on_page(params, selected).unwrap_or_else(|_| abort());
    }
    let mut ways = vec!["r to send it again"];
    if !params.numbers.is_empty() {
        ways.insert(0, "s for a text message");
    }
    if params.sms || params.unknown {
        ways.insert(0, "d to send it to your Apple devices");
    }
    loop {
        let Ok(answer) =
            terminal::ask(&format!("Code ({}, or nothing to stop): ", ways.join(", ")))
        else {
            return abort();
        };
        let digits: String = answer.chars().filter(char::is_ascii_digit).collect();
        match answer.to_lowercase().as_str() {
            "" => return abort(),
            "r" => return TwoFactorCallbackResponse::ResendCode,
            "d" => return TwoFactorCallbackResponse::SendToDevices,
            "s" => match params.numbers.as_slice() {
                [] => terminal::say("This Apple ID has no phone number for codes."),
                [number] => return TwoFactorCallbackResponse::SendSms(number.id),
                numbers => {
                    for (index, number) in numbers.iter().enumerate() {
                        terminal::say_personal(
                            format!("{}. {}", index + 1, number.number_with_dial_code),
                            format!("{}. a trusted number", index + 1),
                        );
                    }
                    let picked = terminal::ask("Which number? ")
                        .ok()
                        .and_then(|typed| typed.parse::<usize>().ok())
                        .and_then(|index| numbers.get(index.checked_sub(1)?));
                    match picked {
                        Some(number) => return TwoFactorCallbackResponse::SendSms(number.id),
                        None => terminal::say("That isn't one of them."),
                    }
                }
            },
            _ if digits.len() == 6
                && answer
                    .chars()
                    .all(|c| c.is_ascii_digit() || c == ' ' || c == '-') =>
            {
                return TwoFactorCallbackResponse::SubmitCode(digits);
            }
            _ => terminal::say("Apple's code is 6 digits."),
        }
    }
}

/// Asks for Apple's code on the page, or for another way to get one. Err
/// when the page can't ask.
fn ask_code_on_page(
    params: &TwoFactorCallbackParams,
    selected: Option<&TrustedNumber>,
) -> Result<TwoFactorCallbackResponse, Stop> {
    let texted = match (params.unknown, params.sms, selected) {
        (false, true, Some(number)) => Some(number.number_with_dial_code.clone()),
        (false, true, None) => Some(String::new()),
        _ => None,
    };
    let mut problem = params.last_error.clone();
    loop {
        let answer = page::ask(View::Code {
            texted: texted.clone(),
            problem: problem.take(),
            by_text: !params.numbers.is_empty(),
            to_devices: params.sms || params.unknown,
        })?;
        match answer.text("action") {
            "again" => return Ok(TwoFactorCallbackResponse::ResendCode),
            "devices" => return Ok(TwoFactorCallbackResponse::SendToDevices),
            "text" => match params.numbers.as_slice() {
                [] => problem = Some("This Apple ID has no phone number for codes.".into()),
                [number] => return Ok(TwoFactorCallbackResponse::SendSms(number.id)),
                numbers => {
                    let picked = page::ask(View::Question {
                        title: "Which number?".into(),
                        text: vec!["Apple texts the code to the number you pick.".into()],
                        options: numbers
                            .iter()
                            .map(|number| number.number_with_dial_code.clone())
                            .collect(),
                        yes: "Text it".into(),
                        no: Some("Back".into()),
                    })?;
                    if let Some(number) = picked.pick().and_then(|index| numbers.get(index))
                        && picked.yes()
                    {
                        return Ok(TwoFactorCallbackResponse::SendSms(number.id));
                    }
                }
            },
            _ => {
                let digits: String = answer
                    .text("code")
                    .chars()
                    .filter(char::is_ascii_digit)
                    .collect();
                if digits.len() == 6 {
                    return Ok(TwoFactorCallbackResponse::SubmitCode(digits));
                }
                problem = Some("Apple's code is 6 digits.".into());
            }
        }
    }
}

/// What went wrong with Apple, from isideload's report.
#[derive(Debug, PartialEq)]
enum Problem {
    Cancelled,
    /// Apple's sign-in refused it, with Apple's code.
    SignIn(i64, String),
    /// Apple's developer services refused it, with Apple's code.
    Developer(i64, String),
    /// Apple's own servers failed (#12): an `apple.com` host answered with
    /// an HTTP error, its status, or with an answer that can't be read, 0.
    Apple(u16),
    /// Apple sent nothing within [`APPLE_TIME_LIMIT`] (#12).
    NoAnswer,
    /// Anything else, such as an anisette server that didn't answer, or no
    /// network.
    Other(String),
}

impl Problem {
    fn of(report: &Report, cancelled: bool) -> Problem {
        if cancelled {
            return Problem::Cancelled;
        }
        for node in report.iter_reports() {
            match node.downcast_current_context::<SideloadError>() {
                Some(SideloadError::AuthWithMessage(code, message)) => {
                    return Problem::SignIn(*code, message.clone());
                }
                Some(SideloadError::DeveloperError(code, message)) => {
                    return Problem::Developer(*code, message.clone());
                }
                _ => {}
            }
        }
        apples(report).unwrap_or_else(|| Problem::Other(chain(report)))
    }

    /// Whether Apple's own servers failed or didn't answer.
    fn apples(&self) -> bool {
        matches!(self, Problem::Apple(_) | Problem::NoAnswer)
    }

    /// Whether Apple's servers are failing whatever the anisette server, so
    /// that another one, or the password in place of Apple's token, won't
    /// change it (#12): no answer in time, a server error, too many
    /// requests, or an answer that can't be read. Apple's 401 and other 4xx
    /// can be one anisette server's machine being refused, as on 17 Nov
    /// 2026, when Apple refused every new machine with a 401.
    fn down(&self) -> bool {
        match self {
            Problem::NoAnswer => true,
            Problem::Apple(status) => !(400..500).contains(status) || *status == 429,
            _ => false,
        }
    }

    fn failure(&self) -> Failure {
        match self {
            Problem::Cancelled | Problem::Developer(..) => Failure::Final,
            Problem::SignIn(code, _) => route::failure_of(*code),
            Problem::Apple(_) | Problem::NoAnswer if self.down() => Failure::Final,
            Problem::Apple(_) | Problem::NoAnswer | Problem::Other(_) => Failure::Server,
        }
    }

    /// The problem a sign-in that went on past `last` should end on, should
    /// it end here: once Apple's servers failed through one anisette
    /// server, the connection works, so a later server that failed by
    /// itself doesn't make it the connection's fault.
    fn over(self, last: Option<Problem>) -> Problem {
        match (self, last) {
            (Problem::Other(_), Some(apple @ Problem::Apple(_))) => apple,
            (problem, _) => problem,
        }
    }

    /// What a step with Apple, `what`, says when Apple's servers failed:
    /// "`what`, as Apple's servers aren't working right now". Without a
    /// step, as for a sign-in with Apple's token, the reason alone.
    fn explain_step(&self, what: Option<&str>) -> Stop {
        let why = match self {
            Problem::NoAnswer => NO_ANSWER,
            _ => SERVERS_DOWN,
        };
        let what = match what {
            Some(what) => format!("{what}, as {why}"),
            None => why.to_string(),
        };
        Stop::new(what).next(TRY_LATER).apple_down()
    }

    /// What to tell the user, in the app's words.
    fn explain(self, tried: usize) -> Stop {
        match self {
            Problem::Cancelled => Stop::new("Stopped: no code was given"),
            Problem::SignIn(-20101, _) => Stop::new(WRONG_PASSWORD),
            Problem::SignIn(-20209, _) => Stop::new("Apple says this Apple ID is locked")
                .next("Unlock it at iforgot.apple.com, then run this again."),
            Problem::SignIn(-80045, _) => {
                Stop::new("Apple isn't letting apps like Atelier sign in right now")
                    .next("It has happened on and off since October. Try again later.")
            }
            Problem::SignIn(code, message) if message.trim_end_matches('.') == NOTHING_SAID => {
                Stop::new(format!(
                    "Apple refused the sign-in ({code}) without saying why"
                ))
            }
            Problem::SignIn(code, message) => {
                Stop::new(format!("Apple refused the sign-in ({code}): {message}"))
            }
            Problem::Developer(code, message) => developer_refused(code, &message),
            // Through the user's own anisette server too: it's Apple.
            Problem::Apple(_) => Stop::new(SIGN_IN_DOWN).next(TRY_LATER).apple_down(),
            Problem::NoAnswer => Stop::new(NO_ANSWER).next(TRY_LATER).apple_down(),
            Problem::Other(message) => {
                terminal::log(format!("last error: {message}"));
                let servers = if tried > 1 {
                    "the servers"
                } else {
                    "the server"
                };
                Stop::new(format!("Couldn't reach {servers} Atelier signs in through"))
                    .next("Check the connection, then run this again.")
            }
        }
    }
}

/// What Apple's developer services refusing it with `code` says, without
/// Apple's sentence when it's only a placeholder.
fn developer_refused(code: i64, message: &str) -> Stop {
    if message.trim_end_matches('.') == NOTHING_SAID {
        Stop::new(format!(
            "Apple's developer services refused it ({code}) without saying why"
        ))
    } else {
        Stop::new(format!(
            "Apple's developer services refused it ({code}): {message}"
        ))
    }
}

/// Whether Apple's own servers failed (#12), rather than the anisette
/// server or the connection: an `apple.com` host sent nothing in time,
/// answered with an HTTP error, its status, or with an answer that can't be
/// read, 0. When isideload has used up its retries of a 429, it only says
/// so in words.
fn apples(report: &Report) -> Option<Problem> {
    let mut unreadable = false;
    for node in report.iter_reports() {
        if let Some(error) = node.downcast_current_context::<isideload::http::Error>()
            && error.host().is_some_and(|host| is_apple(&host))
        {
            if error.is_timeout() {
                return Some(Problem::NoAnswer);
            }
            if let Some(status) = error.status() {
                return Some(Problem::Apple(status.as_u16()));
            }
        }
        let context = node.format_current_context().to_string();
        if context.contains("Received 429 Too Many Requests") {
            return Some(Problem::Apple(429));
        }
        unreadable |= UNREADABLE_FROM_APPLE
            .iter()
            .any(|said| context.contains(said));
    }
    unreadable.then_some(Problem::Apple(0))
}

/// A report's chain of contexts, without its attachments, which can hold
/// Apple's whole answer.
fn chain(report: &Report) -> String {
    report
        .iter_reports()
        .map(|node| node.format_current_context().to_string())
        .map(|line| line.trim().to_string())
        .filter(|line| !line.is_empty())
        .collect::<Vec<_>>()
        .join(": ")
}

pub struct Signed {
    /// The signed app's folder, in the work folder, which kept.rs deletes.
    pub app: PathBuf,
    /// The bundle ID it installs as: the IPA's and the team ID.
    pub bundle_id: String,
    /// The certificate it's signed with and its key, for Atelier, when
    /// Apple lists it.
    pub certificate: Option<Certificate>,
}

/// Signs the IPA for the iPhone `udid`, after saying what it takes and
/// asking.
pub async fn sign(
    state: &State,
    developer: DeveloperSession,
    account: &AppleIdHash,
    ipa: &Ipa,
    phone_name: &str,
    udid: &str,
) -> Result<Signed, Stop> {
    // isideload asks Apple again right after a revoke, and comes back here
    // while Apple still counts the revoked one. Then this asks again which
    // to revoke, of those still listed: on an iPhone on 12 Nov 2026, Apple
    // still counted AltStore's revoked certificate after 34 seconds and
    // after more than 25 minutes, and revoking another let it make one,
    // both times. Which, if any, stays the user's to say: it may be the one
    // Atelier or their other apps are signed with.
    let revoked = Arc::new(AtomicBool::new(false));
    let max_certs: MaxCertsCallbackBox = {
        let asked = Arc::new(AtomicUsize::new(0));
        let revoked = revoked.clone();
        Box::new(move |certificates| {
            let (asked, revoked) = (asked.clone(), revoked.clone());
            Box::pin(async move {
                let asked = asked.fetch_add(1, Ordering::SeqCst);
                if asked >= MOST_REVOKES {
                    return Ok(None);
                }
                if asked > 0 {
                    terminal::log("still at Apple's limit after the revoke");
                }
                let picked = pick_certificates(&certificates, asked > 0);
                if picked.is_some() {
                    revoked.store(true, Ordering::SeqCst);
                }
                Ok(picked)
            })
        })
    };
    let mut sideloader =
        // The hash, as the Apple ID, which isideload keeps the key by
        // (certificate::ByAppleIdHash).
        SideloaderBuilder::<MaxCertsCallbackBox, ExtensionsBehaviorCallbackBox>::new(
            developer,
            account.as_str().to_string(),
        )
        .machine_name(MACHINE_NAME.to_string())
        .storage(Box::new(certificate::ByAppleIdHash::new(
            FsStorage::new(state.apple()),
            account,
        )))
        .team_selection(TeamSelection::PromptOnce(pick_team))
        .max_certs_behavior(MaxCertsBehavior::Prompt(max_certs))
        // The app's extensions on the app's own profile, as the app signs.
        .extensions_behavior(ExtensionsBehaviorSelection::Fixed(
            ExtensionsBehavior::ReuseMain,
        ))
        .build();

    let failed = |what: &str, report: Report| {
        terminal::log(format!("{what}: {}", chain(&report)));
        match Problem::of(&report, false) {
            Problem::Developer(TOO_MANY_CERTIFICATES, _) if revoked.load(Ordering::SeqCst) => {
                Stop::new("Apple still counts the certificate you revoked")
                    .next("It has gone on counting one for more than 25 minutes.")
                    .next("Run this again later, or now to revoke another.")
            }
            Problem::Developer(TOO_MANY_CERTIFICATES, _) => Stop::new(
                "This Apple ID has as many certificates as Apple allows, and none was revoked",
            )
            .next("Run this again to pick one to revoke."),
            Problem::Developer(code, message) => developer_refused(code, &message),
            Problem::SignIn(code, message) => {
                Stop::new(format!("Apple refused it ({code}): {message}"))
            }
            problem if problem.down() => problem.explain_step(Some(what)),
            Problem::Cancelled | Problem::Apple(_) | Problem::NoAnswer | Problem::Other(_) => {
                Stop::new(format!("{what}: {}", chain(&report)))
            }
        }
    };

    let team = sideloader
        .get_team()
        .await
        .map_err(|report| failed("Couldn't get the Apple ID's team", report))?;

    let bundle_id = format!("{}.{}", ipa.bundle_id, team.team_id);
    let app_ids = sideloader
        .get_dev_session()
        .list_app_ids(&team, None::<DeveloperDeviceType>)
        .await
        .map_err(|report| failed("Couldn't list the team's App IDs", report))?;
    terminal::say_personal(
        format!("{} {} installs as {bundle_id}.", ipa.name, ipa.version),
        format!(
            "{} {} installs as {}.<team ID>.",
            ipa.name, ipa.version, ipa.bundle_id
        ),
    );
    // The page's line on it.
    let app_id = if app_ids
        .app_ids
        .iter()
        .any(|app_id| app_id.identifier == bundle_id)
    {
        terminal::say("Apple has its App ID already, so it takes none of this week's.");
        "Apple has it already, so it takes none of this week's.".to_string()
    } else {
        match app_ids.available_quantity {
            Some(left) if left <= 0 => {
                return Err(Stop::new("This Apple ID has no App ID left this week")
                    .next("A free Apple ID gets 10 a week, each back 7 days after it was added.")
                    .next("Run this again then, or sign in with another Apple ID."));
            }
            Some(left) => {
                terminal::say(format!(
                    "Apple adds an App ID for it: 1 of the {left} this Apple ID has left this week."
                ));
                format!("Apple adds one: 1 of the {left} your Apple ID has left this week.")
            }
            None => {
                terminal::say("Apple adds an App ID for it.");
                "Apple adds one.".to_string()
            }
        }
    };
    terminal::say(
        "With a free Apple ID, it opens for 7 days, and an iPhone holds 3 such apps at a time.",
    );
    let yes = if page::on() {
        page::ask(View::Review {
            release: format!("{} {}", ipa.name, ipa.version),
            size: megabytes(std::fs::metadata(&ipa.path).map_or(0, |file| file.len())),
            app_id,
        })?
        .yes()
    } else {
        terminal::confirm("Sign and install it?")?
    };
    if !yes {
        return Err(Stop::new("Stopped: nothing was signed or installed"));
    }
    page::show(View::Installing {
        signed: false,
        bar: Bar::new(0.0, SIGNING),
    });

    sideloader
        .get_dev_session()
        .ensure_device_registered(&team, phone_name, udid, None::<DeveloperDeviceType>)
        .await
        .map_err(|report| failed("Couldn't add this iPhone to the Apple ID's devices", report))?;

    // On an iPhone, the signing took moments with rootshell on screen,
    // and minutes when it went to another app meanwhile, which also lost
    // its connection to the iPhone. On screen too, it stopped at 50% until
    // a key was pressed, before it checked in as it hashes (awake.rs).
    terminal::say("Stay in rootshell until it's installed: in another app, it slows down,");
    terminal::say("and can lose its connection to this iPhone.");
    let progress = |fraction: f32| async move {
        terminal::bar(
            f64::from(fraction),
            format!("{}%", (fraction * 100.0) as u32),
        );
        page::bar(f64::from(fraction), SIGNING);
    };
    let checked_in = awake::checked_in();
    let (app, _) = sideloader
        .sign_app(
            ipa.path.clone(),
            Some(team.clone()),
            false,
            Some(progress),
            None,
            Some(udid),
        )
        .await
        .map_err(|report| {
            println!();
            failed("Couldn't sign it", report)
        })?;
    terminal::done("Signed.");
    terminal::log(format!(
        "signing: checked in {} times",
        awake::checked_in() - checked_in
    ));

    // The certificate it signed with, which Atelier then signs with too.
    let storage = FsStorage::new(state.apple());
    let certificate = certificate::kept(
        &storage,
        sideloader.get_dev_session(),
        &team,
        account,
        MACHINE_NAME,
    )
    .await
    .unwrap_or_else(|report| {
        terminal::log(format!("finding the certificate: {}", chain(&report)));
        None
    });
    if certificate.is_none() {
        terminal::log("the certificate it signed with isn't listed");
    }
    Ok(Signed {
        app,
        bundle_id,
        certificate,
    })
}

/// What the page's bar says as it signs.
const SIGNING: &str = "Signing Atelier";

/// A size as the website gives it: 12,792,528 bytes as 12.8 MB.
fn megabytes(bytes: u64) -> String {
    format!("{:.1} MB", bytes as f64 / 1e6)
}

/// Which of the Apple ID's teams to sign with, when it's in several.
// isideload's `TeamSelection` takes this very type.
#[allow(clippy::ptr_arg)]
fn pick_team(teams: &Vec<DeveloperTeam>) -> Option<String> {
    if page::on() {
        let names = teams
            .iter()
            .map(|team| {
                format!(
                    "{} ({})",
                    team.name.as_deref().unwrap_or("No name"),
                    team.team_id
                )
            })
            .collect();
        let answer = page::ask(View::Question {
            title: "Which team signs Atelier?".into(),
            text: vec!["This Apple ID is in more than one team.".into()],
            options: names,
            yes: "Continue".into(),
            no: Some("Stop".into()),
        })
        .ok()?;
        let team = teams.get(answer.pick().filter(|_| answer.yes())?)?;
        terminal::say_personal(
            format!("Signs with {}.", team.team_id),
            "Signs with the team picked.",
        );
        return Some(team.team_id.clone());
    }
    terminal::say("This Apple ID is in more than one team:");
    for (index, team) in teams.iter().enumerate() {
        terminal::say_personal(
            format!(
                "{}. {} ({})",
                index + 1,
                team.name.as_deref().unwrap_or("No name"),
                team.team_id
            ),
            format!("{}. a team", index + 1),
        );
    }
    let typed = terminal::ask("Which one signs Atelier? ").ok()?;
    let index = typed.parse::<usize>().ok()?.checked_sub(1)?;
    teams.get(index).map(|team| team.team_id.clone())
}

/// A certificate's machine as the log has it: a Mac's name can have its
/// owner's in it, as Xcode names them, so only Atelier's and this
/// program's are kept.
fn logged_machine(made_on: &str) -> &str {
    match made_on {
        MACHINE_NAME | "Atelier" => made_on,
        _ => "another machine",
    }
}

/// At Apple's limit: which certificate to revoke, by its serial number,
/// or None to stop. Never without asking. `again` when Apple still counts
/// one revoked just before.
fn pick_certificates(certificates: &[DevelopmentCertificate], again: bool) -> Option<Vec<String>> {
    println!();
    let why: &[&str] = if again {
        &[
            "Apple still counts the certificate you revoked, though it no longer",
            "lists it. Waiting hasn't helped with that before, even for 25 minutes,",
            "but revoking another has, though apps signed with that one stop",
            "opening too, until they're signed again.",
        ]
    } else {
        &[
            "This Apple ID has as many certificates as Apple allows.",
            "Apple only makes another once one is revoked, and apps signed with",
            "a revoked certificate stop opening until they're signed again.",
        ]
    };
    for line in why {
        terminal::say(line);
    }
    let listed: Vec<&DevelopmentCertificate> = certificates
        .iter()
        .filter(|certificate| certificate.serial_number.is_some())
        .collect();
    if listed.is_empty() {
        terminal::say("Apple lists none to revoke: it's still counting one revoked before.");
        return None;
    }
    for (index, certificate) in listed.iter().enumerate() {
        // Its name has the Apple ID's owner's name in it, which stays out
        // of the log, as the log is what people share.
        println!("  {}. {}", index + 1, described(certificate));
        terminal::log(format!(
            "  {}. made on {}{}",
            index + 1,
            logged_machine(made_on(certificate)),
            ends(certificate)
        ));
    }
    let certificate = if page::on() {
        let answer = page::ask(View::Question {
            title: "Revoke a certificate?".into(),
            // The terminal's lines, as one paragraph.
            text: vec![why.join(" ")],
            options: listed
                .iter()
                .map(|certificate| described(certificate))
                .collect(),
            yes: "Revoke it".into(),
            no: Some("Stop".into()),
        })
        .ok()?;
        listed.get(answer.pick().filter(|_| answer.yes())?)?
    } else {
        let typed = terminal::ask("Number to revoke, or nothing to stop: ").ok()?;
        let certificate = listed.get(typed.parse::<usize>().ok()?.checked_sub(1)?)?;
        let question = format!("Revoke the certificate made on {}?", made_on(certificate));
        if !terminal::confirm(&question).ok()? {
            return None;
        }
        certificate
    };
    terminal::log(format!(
        "revoking the certificate made on {}",
        logged_machine(made_on(certificate))
    ));
    certificate.serial_number.clone().map(|serial| vec![serial])
}

fn made_on(certificate: &DevelopmentCertificate) -> &str {
    certificate
        .machine_name
        .as_deref()
        .unwrap_or("an unnamed machine")
}

/// When it ends, as `, ends 2026-11-20`, if Apple says.
fn ends(certificate: &DevelopmentCertificate) -> String {
    certificate
        .expiration_date
        .map(|date| {
            format!(
                ", ends {}",
                date.to_xml_format().chars().take(10).collect::<String>()
            )
        })
        .unwrap_or_default()
}

/// A certificate as the list to revoke from shows it, with its name.
fn described(certificate: &DevelopmentCertificate) -> String {
    format!(
        "{} (made on {}{})",
        certificate.name.as_deref().unwrap_or("Certificate"),
        made_on(certificate),
        ends(certificate)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(urls: &[&str]) -> List {
        List {
            tries: 4,
            client_info: None,
            servers: urls
                .iter()
                .map(|url| Server {
                    url: url.to_string(),
                    name: url.to_string(),
                    kind: None,
                    own_client_info: false,
                })
                .collect(),
        }
    }

    fn urls(list: List) -> Vec<String> {
        list.servers.into_iter().map(|server| server.url).collect()
    }

    #[test]
    fn the_log_names_only_our_own_machines() {
        assert_eq!(logged_machine(MACHINE_NAME), MACHINE_NAME);
        assert_eq!(logged_machine("Atelier"), "Atelier");
        assert_eq!(logged_machine("Someone's MacBook Pro"), "another machine");
    }

    #[test]
    fn servers_runs_were_stopped_at_go_last_in_the_order_they_stalled() {
        assert_eq!(
            urls(last_of(list(&["a", "b", "c", "d"]), &[])),
            ["a", "b", "c", "d"]
        );
        let stalled = ["c".to_string(), "a".to_string(), LIST_URL.to_string()];
        assert_eq!(
            urls(last_of(list(&["a", "b", "c", "d"]), &stalled)),
            ["b", "d", "c", "a"]
        );
    }

    /// Each of these stops before anything goes out, and leaves the token
    /// for a run that can try it.
    #[test]
    fn a_kept_sign_in_isnt_tried_where_it_cant_go_through() {
        use isideload::anisette::remote_v3::ANISETTE_STATE_KEY;

        let folder = crate::testing::scratch("kept-sign-in");
        let state = State::at(folder.clone());
        let (account, server) = (AppleIdHash::of("a@example.com"), "https://ani.example");
        let tried = |own: Option<&str>| {
            !matches!(
                crate::blocking::run(kept_sign_in(&state, &account, own)),
                Ok(Ok(None))
            )
        };
        // None kept.
        assert!(!tried(None));

        Token {
            server: server.into(),
            client_info: None,
            adsid: "000123-45-6789".into(),
            token: "a token".into(),
            duration: 3600,
            expiry: 0,
            saved_at: kept::now(),
        }
        .save(&state, &account)
        .unwrap();
        // Its server's state, the machine Apple knows it by, is gone.
        assert!(!tried(None));

        let anisette = state.anisette(server);
        std::fs::create_dir_all(&anisette).unwrap();
        std::fs::write(anisette.join(ANISETTE_STATE_KEY), b"state").unwrap();
        // Another server was asked for.
        assert!(!tried(Some("https://other.example")));
        // The last run was stopped waiting for it: it stays among those
        // the sign-in with the password tries last.
        state.set_trying(server);
        assert!(!tried(None));
        assert!(state.stalled_at(server));
        assert_eq!(state.take_stalled(), (vec![server.to_string()], None));

        assert!(Token::load(&state, &account, kept::now()).is_some());
        std::fs::remove_dir_all(folder).unwrap();
    }

    /// Apple's servers as the tests have them, with neither a thread nor a
    /// socket, so that they run as WASI too: a connection to an `apple.com`
    /// host answers by the request's path. `/status/N` answers HTTP status
    /// N, `/silent` sends nothing in time, as rootshell's receive limit
    /// ends it, and anything else, such as GrandSlam's URL bag, a web page,
    /// as Apple's servers did on 17 Nov 2026. Other hosts connect as they
    /// would without it.
    #[derive(Default)]
    struct Apple {
        request: Vec<u8>,
        answer: Option<std::io::Cursor<Vec<u8>>>,
    }

    /// The URL bag's requests, by the client info they sent.
    static BAG_ASKED: Mutex<Vec<String>> = Mutex::new(Vec::new());

    impl std::io::Write for Apple {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.request.extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl std::io::Read for Apple {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.answer.is_none() {
                let request = String::from_utf8_lossy(&self.request).into_owned();
                let path = request.split(' ').nth(1).unwrap_or("/").to_string();
                let answer = if path == "/silent" {
                    return Err(std::io::ErrorKind::WouldBlock.into());
                } else if let Some(status) = path.strip_prefix("/status/") {
                    format!("HTTP/1.1 {status} Whatever\r\nContent-Length: 0\r\n\r\n")
                } else {
                    if path == "/grandslam/GsService2/lookup" {
                        let client_info = request
                            .lines()
                            .find_map(|line| line.strip_prefix("X-Mme-Client-Info: "))
                            .unwrap_or("")
                            .to_string();
                        BAG_ASKED.lock().unwrap().push(client_info);
                    }
                    let page = "<html><body>Service Unavailable</body></html>";
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{page}",
                        page.len()
                    )
                };
                self.answer = Some(std::io::Cursor::new(answer.into_bytes()));
            }
            self.answer
                .as_mut()
                .map_or(Ok(0), |answer| answer.read(buf))
        }
    }

    fn apple_stand_in() {
        static SET: std::sync::Once = std::sync::Once::new();
        SET.call_once(|| {
            isideload::http::set_connector(Arc::new(|host: &str, port: u16, tls: bool| {
                if is_apple(host) {
                    return Ok(Box::new(Apple::default()) as Box<dyn isideload::http::Stream>);
                }
                if tls {
                    return Err(std::io::ErrorKind::Unsupported.into());
                }
                Ok(Box::new(std::net::TcpStream::connect((host, port))?)
                    as Box<dyn isideload::http::Stream>)
            }));
        });
    }

    /// What a request to `url` fails with.
    fn failed(url: &str) -> isideload::http::Error {
        apple_stand_in();
        crate::blocking::run(async {
            isideload::http::Client::new()
                .post(url)
                .send()
                .await?
                .error_for_status()
        })
        .unwrap()
        .unwrap_err()
    }

    #[test]
    fn apples_http_errors_are_apple_failing() {
        // Apple refusing a new anisette machine on 17 Nov 2026, under
        // isideload's contexts: another server may get through.
        let provisioning = Report::new(failed("https://gsa.apple.com/status/401"))
            .context("Received error response from grandslam")
            .context("Failed to send end provisioning request")
            .context("Failed to provision")
            .context("Failed to get anisette data for login")
            .into_dynamic();
        let problem = Problem::of(&provisioning, false);
        assert_eq!(problem, Problem::Apple(401));
        assert!(!problem.down());
        assert_eq!(problem.failure(), Failure::Server);

        let developer = Report::new(failed("https://developerservices2.apple.com/status/503"))
            .context("Developer request failed")
            .into_dynamic();
        let problem = Problem::of(&developer, false);
        assert_eq!(problem, Problem::Apple(503));
        assert!(problem.down());
        assert_eq!(problem.failure(), Failure::Final);

        // isideload retries a 429 itself, then says so in words.
        let busy = report!("Received 429 Too Many Requests, no retries left")
            .context("Failed to get anisette data for login")
            .into_dynamic();
        assert_eq!(Problem::of(&busy, false), Problem::Apple(429));
        assert!(Problem::Apple(429).down());
    }

    #[test]
    fn an_answer_from_apple_that_isnt_a_plist_is_apple_failing() {
        let page = report!("Expected plist, found HTML")
            .context("Failed to parse grandslam response plist")
            .context("Failed to send start provisioning request")
            .into_dynamic();
        assert_eq!(Problem::of(&page, false), Problem::Apple(0));
        assert!(Problem::Apple(0).down());
        let bag = report!("URL Bag plist missing 'urls' dictionary").into_dynamic();
        assert_eq!(Problem::of(&bag, false), Problem::Apple(0));
    }

    #[test]
    fn apple_sending_nothing_in_time_stops_the_sign_in() {
        let silent = Report::new(failed("https://gsa.apple.com/silent"))
            .context("Failed to send grandslam request")
            .into_dynamic();
        let problem = Problem::of(&silent, false);
        assert_eq!(problem, Problem::NoAnswer);
        assert_eq!(problem.failure(), Failure::Final);
    }

    #[test]
    fn the_anisette_servers_own_failures_are_not_apples() {
        let server = report!("the server answered 500 Internal Server Error")
            .context("Failed to get anisette data for login")
            .into_dynamic();
        assert!(matches!(Problem::of(&server, false), Problem::Other(_)));
        let socket = report!("Provisioning socket closed unexpectedly")
            .context("Failed to provision")
            .into_dynamic();
        assert_eq!(Problem::of(&socket, false).failure(), Failure::Server);
        assert!(is_apple("gsa.apple.com"));
        assert!(is_apple("apple.com"));
        assert!(!is_apple("notapple.com"));
        assert!(!is_apple("apple.com.example"));
    }

    #[test]
    fn apples_own_code_still_wins() {
        let refused = Report::new(SideloadError::AuthWithMessage(-27589, NOTHING_SAID.into()))
            .context("Trusted device 2FA rejected")
            .into_dynamic();
        let problem = Problem::of(&refused, false);
        assert_eq!(problem, Problem::SignIn(-27589, NOTHING_SAID.into()));
        // Apple's placeholder isn't quoted.
        assert_eq!(
            problem.explain(1).what,
            "Apple refused the sign-in (-27589) without saying why"
        );
        assert_eq!(
            Problem::SignIn(-20209, "Locked".into()).explain(1).what,
            "Apple says this Apple ID is locked"
        );
        assert_eq!(
            developer_refused(1100, "Your session has expired.").what,
            "Apple's developer services refused it (1100): Your session has expired."
        );
    }

    #[test]
    fn once_apple_failed_a_later_server_that_failed_by_itself_still_says_apple() {
        let other = || Problem::Other("couldn't connect".into());
        assert_eq!(other().over(Some(Problem::Apple(401))), Problem::Apple(401));
        assert_eq!(other().over(None), other());
        assert_eq!(other().over(Some(other())), other());
        assert_eq!(
            Problem::SignIn(-20101, "".into()).over(Some(Problem::Apple(401))),
            Problem::SignIn(-20101, "".into())
        );
    }

    #[test]
    fn says_its_apple_in_atelier_s_words() {
        for problem in [Problem::Apple(503), Problem::Apple(401), Problem::Apple(0)] {
            let stop = problem.explain(4);
            assert_eq!(stop.what, SIGN_IN_DOWN);
            assert_eq!(stop.next, [TRY_LATER]);
            assert!(stop.apple_down);
        }
        let stop = Problem::NoAnswer.explain(1);
        assert_eq!(stop.what, "Apple didn't answer in time");
        assert!(stop.apple_down);
        let stop = Problem::Apple(503).explain_step(Some("Couldn't get the Apple ID's team"));
        assert_eq!(
            stop.what,
            "Couldn't get the Apple ID's team, as Apple's servers aren't working right now"
        );
        assert_eq!(stop.next, [TRY_LATER]);
        assert_eq!(
            Problem::NoAnswer
                .explain_step(Some("Couldn't sign it"))
                .what,
            "Couldn't sign it, as Apple didn't answer in time"
        );
        assert_eq!(
            Problem::Apple(503).explain_step(None).what,
            "Apple's servers aren't working right now"
        );
        // No connection stays the connection.
        let stop = Problem::Other("couldn't connect".into()).explain(2);
        assert_eq!(
            stop.what,
            "Couldn't reach the servers Atelier signs in through"
        );
        assert!(!stop.apple_down);
    }

    #[test]
    fn grandslams_401_is_not_the_token_refused() {
        let provisioning = Report::new(failed("https://gsa.apple.com/status/401"))
            .context("Received error response from grandslam")
            .into_dynamic();
        assert!(!refused(&provisioning));
        let developer = Report::new(failed("https://developerservices2.apple.com/status/401"))
            .context("Developer request failed")
            .into_dynamic();
        assert!(refused(&developer));
    }

    #[test]
    fn reads_from_apple_and_the_anisette_servers_have_a_limit() {
        assert_eq!(read_limit("gsa.apple.com"), Some(APPLE_TIME_LIMIT));
        assert_eq!(
            read_limit("developerservices2.apple.com"),
            Some(APPLE_TIME_LIMIT)
        );
        assert_eq!(read_limit("limited.ani.example"), None);
        limit_reads_from("https://limited.ani.example");
        assert_eq!(read_limit("limited.ani.example"), Some(ANISETTE_TIME_LIMIT));
        assert_eq!(read_limit("github.com"), None);
    }

    #[test]
    fn a_sign_in_stops_at_the_first_server_when_apple_fails() {
        let folder = crate::testing::scratch("apple-fails");
        let state = State::at(folder.clone());
        apple_stand_in();
        let client_info =
            "<MacBookPro18,3> <Mac OS X;13.4.1;22F82> <com.apple.AuthKit/1 (sign-in-stops)>";
        let mut servers = list(&[
            "https://one.ani.example",
            "https://two.ani.example",
            "https://three.ani.example",
        ]);
        servers.client_info = Some((client_info.into(), "akd/1.0".into()));
        let stop = crate::blocking::run(sign_in(&state, &servers, "a@example.com", "password"))
            .unwrap()
            .err()
            .unwrap();
        assert_eq!(stop.what, SIGN_IN_DOWN);
        assert!(stop.apple_down);
        let asked = BAG_ASKED.lock().unwrap();
        assert_eq!(asked.iter().filter(|sent| *sent == client_info).count(), 1);
        drop(asked);
        std::fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    fn apples_token_is_kept_and_the_password_not_asked_when_apple_fails() {
        use isideload::anisette::remote_v3::ANISETTE_STATE_KEY;

        let folder = crate::testing::scratch("kept-apple-fails");
        let state = State::at(folder.clone());
        apple_stand_in();
        let (account, server) = (AppleIdHash::of("b@example.com"), "https://kept.ani.example");
        Token {
            server: server.into(),
            client_info: Some((
                "<Mac> <Mac OS X;13.4.1;22F82> <kept>".into(),
                "akd/1.0".into(),
            )),
            adsid: "000123-45-6789".into(),
            token: "a token".into(),
            duration: 3600,
            expiry: 0,
            saved_at: kept::now(),
        }
        .save(&state, &account)
        .unwrap();
        let anisette = state.anisette(server);
        std::fs::create_dir_all(&anisette).unwrap();
        std::fs::write(anisette.join(ANISETTE_STATE_KEY), b"state").unwrap();

        let stop = match crate::blocking::run(kept_sign_in(&state, &account, None)).unwrap() {
            Err(stop) => stop,
            Ok(signed_in) => panic!("went on: {}", signed_in.is_some()),
        };
        assert_eq!(stop.what, SERVERS_DOWN);
        assert_eq!(stop.next, [TRY_LATER]);
        assert!(stop.apple_down);
        assert!(Token::load(&state, &account, kept::now()).is_some());
        std::fs::remove_dir_all(folder).unwrap();
    }
}
