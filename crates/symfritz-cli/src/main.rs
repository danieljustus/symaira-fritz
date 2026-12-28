#![deny(unsafe_code)]
#![allow(clippy::result_large_err)]

use std::{
    collections::BTreeMap,
    fmt::Display,
    io::IsTerminal,
    net::{IpAddr, SocketAddr, ToSocketAddrs},
    process::{Command as ProcessCommand, ExitCode},
    sync::{
        OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

#[cfg(unix)]
use std::process::Stdio;

use clap::CommandFactory;
use clap_complete::{Shell, generate};
use serde::{Deserialize, Serialize};
use symfritz_aha::{
    Client as AhaClient, ClientError as AhaClientError, Device as AhaDevice, Group as AhaGroup,
    SystemClock,
};
use symfritz_cli::{
    OutputFormat, TOOL,
    cli::{
        AuthCommand, AuthStoreArgs, AuthSubcommand, CallArgs, CallsArgs, Cli, Command,
        CompletionCommand, ConfigCommand, DiagnoseArgs, DiagnoseSubcommand, HomeCommand,
        HomeListArgs, HomeSwitchArgs, HomeTempArgs, HostGetArgs, LogArgs, RebootArgs, ScrapeArgs,
        ServicesArgs, StatusArgs, TrafficArgs, TrustArgs, VersionArgs, WlanGuestCommand,
        WlanSubcommand, WolArgs,
    },
    output, render_version, resolve_output_format,
};
use symfritz_core::{
    PinStore,
    config::{BoxConfig, Config, ConfigError, InitOutcome},
    secret::{CredentialSource, SecretError, SecretOptions, resolve},
};
use symfritz_mcp::{CancellationToken, Capabilities as McpCapabilities, Server as McpServer};
use symfritz_tr064::{
    BlockingHttpTransport, Call as TrCall, Client as Tr064Client, CnonceSource, Diagnosis,
    ErrorKind, Host, HttpTransportConfig, HttpTransportError, LogEvent, Service, Status,
    StatusFailure, TrafficData,
};
use url::Url;

#[macro_use]
mod terminal;

mod dns_cli;
mod dns_evidence;
mod firmware_cli;
mod ports_cli;

const VERSION: &str = match option_env!("SYMFRITZ_VERSION") {
    Some(version) => version,
    None => "dev",
};
const EXIT_CONFIG: u8 = 9;
const EXIT_OPERATION: u8 = 1;
const EXIT_NO_AUTH: u8 = 3;
/// Documented exit code for a canceled command (CLI-010 / MCP-004).
const EXIT_CANCEL: u8 = 130;
const LOGIN_HINT: &str = "Run: symfritz auth login";
const TR064_HINT: &str = "Allow TR-064 on the box: Home Network → Network → Network Settings → \"Allow access for applications\"";
static CANCEL_REQUESTED: AtomicBool = AtomicBool::new(false);
static MCP_CANCELLATION: OnceLock<CancellationToken> = OnceLock::new();

#[derive(Debug, Default)]
struct HandlerError {
    message: String,
    exit_code: u8,
    kind: &'static str,
    hint: Option<String>,
    status: bool,
    service: String,
    action: String,
    raw: String,
}

impl HandlerError {
    fn new(exit_code: u8, kind: &'static str, message: impl Into<String>) -> Self {
        let message = message.into();
        Self {
            hint: connection_hint(&message),
            message,
            exit_code,
            kind,
            ..Self::default()
        }
    }

    fn operation(message: impl Into<String>) -> Self {
        Self::new(EXIT_OPERATION, "unavailable", message)
    }

    fn auth(message: impl Into<String>) -> Self {
        Self {
            hint: Some(LOGIN_HINT.to_owned()),
            ..Self::new(EXIT_NO_AUTH, "auth", message)
        }
    }

    fn config(message: impl Into<String>) -> Self {
        Self::new(EXIT_CONFIG, "validation", message)
    }

    /// Cancellation was requested at a command boundary; `main` reports the
    /// documented cancel exit 130 and prints no output for it.
    fn cancelled() -> Self {
        Self::new(EXIT_CANCEL, "cancelled", "operation cancelled")
    }

    fn from_operation(context: &str, error: impl Display) -> Self {
        Self::operation(format!("{context}: {error}"))
    }

    /// The hint, unless the message already names the hinted command.
    fn extra_hint(&self) -> Option<&str> {
        self.hint.as_deref().filter(|hint| {
            !self
                .message
                .contains(hint.strip_prefix("Run: ").unwrap_or(hint))
        })
    }

    fn from_aha(context: &str, error: &AhaClientError) -> Self {
        match error {
            // The box allows no login attempt until the block has ended.
            AhaClientError::RateLimited(seconds) => Self {
                hint: Some(format!(
                    "Wait {seconds} seconds, then run: symfritz auth test"
                )),
                ..Self::auth(format!("{context}: {error}"))
            },
            AhaClientError::NoCredential
            | AhaClientError::InvalidCredentials
            | AhaClientError::AhaForbiddenAfterRelogin
            | AhaClientError::AhaHttpStatus { status: 401, .. } => {
                Self::auth(format!("{context}: {error}"))
            }
            _ => Self::from_operation(context, error),
        }
    }

    fn from_client(context: &str, error: &symfritz_tr064::ClientError) -> Self {
        let kind = match symfritz_tr064::error_kind(error) {
            ErrorKind::Unauthorized => "unauthorized",
            ErrorKind::ServiceUnavailable => "unavailable",
            ErrorKind::UnsupportedAction => "not_found",
            ErrorKind::Timeout => "timeout",
            ErrorKind::Transport => "unavailable",
            ErrorKind::Internal => "internal",
            ErrorKind::Unknown => "unavailable",
        };
        let unauthorized = kind == "unauthorized";
        let (service, action, raw) = error.structured_fields();
        let failure = Self::new(
            if unauthorized {
                EXIT_NO_AUTH
            } else {
                EXIT_OPERATION
            },
            kind,
            format!("{context}: {error}"),
        );
        Self {
            hint: match kind {
                "unauthorized" => Some(LOGIN_HINT.to_owned()),
                "not_found" if !service.is_empty() => Some(unsupported_hint(&service, &action)),
                _ => failure.hint,
            },
            service,
            action,
            raw,
            ..failure
        }
    }
}

/// Names the next step when the box does not know an action.
fn unsupported_hint(service: &str, action: &str) -> String {
    // The box answers only on the service of the internet connection in use.
    let other = match service {
        "WANIPConnection" => " or connects over the other WAN service, wanppp",
        "WANPPPConnection" => " or connects over the other WAN service, wanip",
        _ => "",
    };
    format!(
        "This FRITZ!Box may not support {service}.{action}{other}. List the actions: symfritz services {service}"
    )
}

/// Names the next step when a request did not get an answer from the box.
fn connection_hint(message: &str) -> Option<String> {
    if let Some((_, host)) = message.split_once("certificate pin mismatch for ") {
        return Some(format!(
            "The box shows another certificate than before. Unless you replaced, reset or updated it, somebody may be intercepting the connection. To trust the new certificate, run: symfritz auth trust --reset {host}"
        ));
    }
    (message.contains("request to ") && message.contains(" failed: "))
        .then(|| "Run: symfritz doctor".to_owned())
}

impl std::fmt::Display for HandlerError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.message)
    }
}

#[derive(Serialize)]
struct ErrorOutput<'a> {
    error: ErrorDetails<'a>,
}

#[derive(Serialize)]
struct ErrorDetails<'a> {
    kind: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    service: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    action: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    raw: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    message: &'a str,
}

#[derive(Serialize)]
struct DialOutput<'a> {
    ok: bool,
    action: &'static str,
    number: &'a str,
}

#[derive(Serialize)]
struct HangupOutput {
    ok: bool,
    action: &'static str,
}

#[derive(Serialize)]
struct RebootOutput {
    ok: bool,
    action: &'static str,
    triggered: bool,
}

#[derive(Serialize)]
struct WolOutput<'a> {
    ok: bool,
    action: &'static str,
    mac: &'a str,
}

#[derive(Serialize)]
struct GuestWlanOutput {
    ok: bool,
    action: &'static str,
    index: usize,
    enabled: bool,
}

#[derive(Serialize)]
struct HomeSwitchOutput<'a> {
    ok: bool,
    action: &'static str,
    ain: &'a str,
    state: &'a str,
}

#[derive(Serialize)]
struct HomeTempOutput<'a> {
    ok: bool,
    action: &'static str,
    ain: &'a str,
    temperature: &'a str,
}

#[derive(Serialize)]
struct AuthTrustOutput<'a> {
    ok: bool,
    action: &'static str,
    host: &'a str,
    reset: bool,
}

#[derive(Serialize)]
struct AuthTestOutput<'a> {
    ok: bool,
    action: &'static str,
    credential_source: CredentialSource,
    host: &'a str,
    user: &'a str,
    session_ok: bool,
    tr064_ok: bool,
    valid: bool,
}

#[derive(Serialize)]
struct AuthStoreOutput<'a> {
    ok: bool,
    action: &'static str,
    backend: &'a str,
    stored: bool,
}

#[derive(Serialize)]
struct AuthLoginOutput<'a> {
    ok: bool,
    action: &'static str,
    backend: &'a str,
    session_ok: bool,
    tr064_ok: bool,
    stored: bool,
}

#[derive(Clone, Copy, Debug, Default)]
struct RandomCnonce;

impl CnonceSource for RandomCnonce {
    fn next_cnonce(&mut self) -> Result<String, String> {
        let mut bytes = [0_u8; 16];
        getrandom::fill(&mut bytes).map_err(|error| error.to_string())?;
        Ok(hex::encode(bytes))
    }
}

fn main() -> ExitCode {
    let _ = symfritz_tr064::crypto_provider().install_default();
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).is_some_and(|arg| arg == "--help") && args.len() == 2 {
        print!("{}\n", Cli::command().render_long_help());
        return ExitCode::SUCCESS;
    }
    let cli = match symfritz_cli::cli::parse_args(&args) {
        Ok(cli) => cli,
        Err(symfritz_cli::cli::ParseError::Help(message)) => {
            print!("{message}");
            if !message.ends_with('\n') {
                println!();
            }
            return ExitCode::SUCCESS;
        }
        Err(symfritz_cli::cli::ParseError::Invalid(message)) => {
            eprint!("Error: {message}\n");
            return ExitCode::from(EXIT_OPERATION);
        }
    };
    if let Err(error) = install_signal_handler() {
        eprintln!("Error: {}", error.message);
        return ExitCode::from(EXIT_OPERATION);
    }
    if cli.show_version {
        println!("{TOOL} version {VERSION}");
        return ExitCode::SUCCESS;
    }

    let format = match resolve_output_format(&cli.output, cli.json) {
        Ok(format) => format,
        Err(message) => {
            eprintln!("Error: {message}");
            return ExitCode::from(EXIT_CONFIG);
        }
    };

    match execute(cli, format) {
        Ok(()) => {
            // A command that finished after cancellation still exits 130.
            if CANCEL_REQUESTED.load(Ordering::SeqCst) {
                return ExitCode::from(EXIT_CANCEL);
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            if CANCEL_REQUESTED.load(Ordering::SeqCst) {
                return ExitCode::from(EXIT_CANCEL);
            }
            if error.kind == "firmware_incomplete" {
                eprintln!("Error: {}", error.message);
                return ExitCode::from(error.exit_code);
            }
            if format != OutputFormat::Text && error.exit_code != EXIT_CONFIG && !error.status {
                let payload = ErrorOutput {
                    error: ErrorDetails {
                        kind: error.kind,
                        service: &error.service,
                        action: &error.action,
                        raw: &error.raw,
                        message: &error.message,
                    },
                };
                if let Err(error) = print_structured(&payload, format) {
                    eprintln!("Error: {error}");
                }
            } else {
                eprintln!("Error: {}", error.message);
                if let Some(hint) = error.extra_hint() {
                    eprintln!("Hint: {hint}");
                }
            }
            ExitCode::from(error.exit_code)
        }
    }
}

fn install_signal_handler() -> Result<(), HandlerError> {
    CANCEL_REQUESTED.store(false, Ordering::Relaxed);
    let cancellation = MCP_CANCELLATION.get_or_init(CancellationToken::new).clone();
    cancellation.reset();
    ctrlc::set_handler(move || {
        CANCEL_REQUESTED.store(true, Ordering::SeqCst);
        cancellation.cancel();
    })
    .map_err(|error| HandlerError::operation(format!("failed to install signal handler: {error}")))
}

fn execute(cli: Cli, format: OutputFormat) -> Result<(), HandlerError> {
    // Boundary check: an ordinary command never starts once cancellation
    // has been requested.
    if CANCEL_REQUESTED.load(Ordering::SeqCst) {
        return Err(HandlerError::cancelled());
    }
    match cli.command {
        None => print_help(&[]),
        Some(Command::Version(args)) => execute_version(args, format),
        Some(Command::Help(args)) => print_help(&args.command),
        Some(Command::Status(args)) => execute_status(args, format),
        Some(Command::Hosts(command)) => execute_hosts(command, format),
        Some(Command::Wlan(command)) => execute_wlan(command, format),
        Some(Command::Dsl(_)) => execute_dsl(format),
        Some(Command::Traffic(args)) => execute_traffic(args, format),
        Some(Command::Calls(args)) => execute_calls(args, format),
        Some(Command::Log(args)) => execute_log(args, format),
        Some(Command::Ports(_)) => ports_cli::execute(format),
        Some(Command::Services(args)) => execute_services(args, format),
        Some(Command::Call(args)) => execute_call(args, format),
        Some(Command::Detect(_)) => execute_detect(format),
        Some(Command::Config(ConfigCommand::Detect(_))) => execute_detect(format),
        Some(Command::Config(ConfigCommand::Init(args))) => execute_config_init(args),
        Some(Command::Diagnose(args)) => execute_diagnose(args, format),
        Some(Command::Dns(args)) => dns_cli::execute(args, format),
        Some(Command::Doctor) => execute_doctor(format),
        Some(Command::Mcp) => execute_mcp(),
        Some(Command::Mesh(_)) => execute_mesh(format),
        Some(Command::Home(command)) => execute_home(command, format),
        Some(Command::Dial(args)) => execute_dial(args, format),
        Some(Command::Hangup) => execute_hangup(format),
        Some(Command::Reboot(args)) => execute_reboot(args, format),
        Some(Command::Firmware(command)) => firmware_cli::execute(command, format),
        Some(Command::Wol(args)) => execute_wol(args, format),
        Some(Command::Auth(command)) => execute_auth(command, format),
        Some(Command::Scrape(args)) => execute_scrape(args),
        Some(Command::Completion(command)) => execute_completion(command),
    }
}

fn print_help(path: &[String]) -> Result<(), HandlerError> {
    let mut command = Cli::command();
    for part in path {
        command = command
            .find_subcommand_mut(part)
            .ok_or_else(|| HandlerError::config(format!("unknown command {part:?}")))?
            .clone();
    }
    if !path.is_empty() {
        command = command.bin_name(format!("symfritz {}", path.join(" ")));
    }
    if path == [String::from("auth")] {
        command = command.long_about("Resolve, verify, and store the FRITZ!Box password.\n\nResolution order: SYMFRITZ_PASSWORD env → symvault (password_ref) → macOS\nKeychain → plaintext config. 'auth login' captures the password once, verifies\nit against the box, and stores it in the Keychain or symvault so nothing sits in\na dotfile.");
    }
    print!("{}\n", command.render_long_help());
    Ok(())
}

fn execute_status(args: StatusArgs, format: OutputFormat) -> Result<(), HandlerError> {
    let (config, password) = load_connection()?;
    let mut tr064 = make_tr064(&config.box_config, &password)?;
    let result = tr064.status();
    let (status, failure) = match result {
        Ok(status) => (status, None),
        Err(StatusFailure { status, source }) => (status, Some(source)),
    };

    let cpu = if args.cpu && failure.is_none() {
        let mut web = make_web(&config.box_config, &password)?;
        web.cpu_temperatures().unwrap_or_default()
    } else {
        Vec::new()
    };
    let payload = status_payload(&status, &cpu);

    if format != OutputFormat::Text {
        print_structured(&payload, format)?;
        if let Some(source) = failure {
            let mut error = HandlerError::from_client("status failed", &source);
            error.status = true;
            return Err(error);
        }
        return Ok(());
    }
    if let Some(source) = failure {
        return Err(HandlerError::from_client("status failed", &source));
    }

    println!("Model:       {}", or_dash(&status.model_name));
    let mut firmware = or_dash(&status.firmware_version).to_owned();
    if !status.update_available.is_empty() {
        firmware.push_str(&format!(" (Update available: {})", status.update_available));
    }
    println!("Firmware:    {firmware}");
    println!("Connection:  {}", or_dash(&status.connection_state));
    println!("External IP: {}", or_dash(&status.external_ip));
    println!("Uptime (s):  {}", or_dash(&status.uptime));
    if args.cpu {
        if cpu.is_empty() {
            println!("CPU Temp:    —");
        } else {
            println!(
                "CPU Temp:    {} °C",
                cpu.iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
    }
    if status.partial {
        eprintln!();
        eprintln!("Warning: {} sub-queries failed:", status.errors.len());
        for error in &status.errors {
            eprintln!("  • {}/{}: {}", error.service, error.action, error.message);
        }
    }
    Ok(())
}

#[derive(Serialize)]
struct StatusPayload<'a> {
    model_name: &'a str,
    firmware_version: &'a str,
    external_ip: &'a str,
    connection_state: &'a str,
    uptime: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    update_available: &'a str,
    #[serde(skip_serializing_if = "slice_is_empty")]
    cpu_temperatures: &'a [i64],
    partial: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    errors: Vec<StatusErrorPayload<'a>>,
}

#[derive(Serialize)]
struct StatusErrorPayload<'a> {
    service: &'a str,
    action: &'a str,
    message: &'a str,
    kind: ErrorKind,
    error: &'a str,
}

fn slice_is_empty<T>(value: &&[T]) -> bool {
    value.is_empty()
}

fn status_payload<'a>(status: &'a Status, cpu: &'a [i64]) -> StatusPayload<'a> {
    StatusPayload {
        model_name: &status.model_name,
        firmware_version: &status.firmware_version,
        external_ip: &status.external_ip,
        connection_state: &status.connection_state,
        uptime: &status.uptime,
        update_available: &status.update_available,
        cpu_temperatures: cpu,
        partial: status.partial,
        errors: status
            .errors
            .iter()
            .map(|error| StatusErrorPayload {
                service: &error.service,
                action: &error.action,
                message: &error.message,
                kind: error.kind,
                error: &error.message,
            })
            .collect(),
    }
}

fn execute_hosts(
    command: symfritz_cli::cli::HostsCommand,
    format: OutputFormat,
) -> Result<(), HandlerError> {
    let (config, password) = load_connection()?;
    let mut client = make_tr064(&config.box_config, &password)?;
    match command {
        symfritz_cli::cli::HostsCommand::List => {
            let hosts = client
                .hosts()
                .map_err(|error| HandlerError::from_client("hosts list failed", &error))?;
            render_hosts(&hosts, format)
        }
        symfritz_cli::cli::HostsCommand::Active => {
            let hosts = client
                .active_hosts()
                .map_err(|error| HandlerError::from_client("hosts list failed", &error))?;
            render_hosts(&hosts, format)
        }
        symfritz_cli::cli::HostsCommand::Get(args) => execute_host_get(&mut client, args, format),
        symfritz_cli::cli::HostsCommand::Pin(args) => {
            execute_host_pin(&mut client, &config, &password, args, true, format)
        }
        symfritz_cli::cli::HostsCommand::Unpin(args) => {
            execute_host_pin(&mut client, &config, &password, args, false, format)
        }
    }
}

fn lookup_host(
    client: &mut Tr064Client<BlockingHttpTransport, RandomCnonce>,
    args: &HostGetArgs,
) -> Result<Host, HandlerError> {
    let result = if let Some(mac) = args.mac.as_deref() {
        client.host_by_mac(mac)
    } else if let Some(ip) = args.ip.as_deref() {
        client.host_by_ip(ip)
    } else if let Some(name) = args.name.as_deref() {
        client.resolve_host(name)
    } else {
        return Err(HandlerError::config(
            "provide a name argument or --mac/--ip",
        ));
    };
    result.map_err(|error| HandlerError::from_client("host lookup failed", &error))
}

fn execute_host_get(
    client: &mut Tr064Client<BlockingHttpTransport, RandomCnonce>,
    args: HostGetArgs,
    format: OutputFormat,
) -> Result<(), HandlerError> {
    let host = lookup_host(client, &args)?;
    if format != OutputFormat::Text {
        print_structured(&host, format)?;
    } else {
        println!("Name:    {}", or_dash(&host.name));
        println!("IP:      {}", or_dash(&host.ip));
        println!("MAC:     {}", or_dash(&host.mac));
        println!("Active:  {}", host.active);
        println!("Link:    {}", host.link());
        println!("Source:  {}", or_dash(&host.address_source));
        println!("Lease:   {}s", host.lease_time_remaining);
    }
    Ok(())
}

#[derive(Serialize)]
struct HostPinOutput {
    name: String,
    mac: String,
    ip: String,
    uid: String,
    pinned: bool,
    changed: bool,
}

/// Fields of `data.lua?page=edit_device` that `hosts pin` reads and compares.
struct EditDeviceState {
    name: String,
    ip: String,
    always_same_ip: bool,
    guarded: serde_json::Value,
}

// ponytail: data.lua is version-fragile (verified on FRITZ!Box 4060, FRITZ!OS
// 8.25). Every write is read back; switch to TR-064 if AVM ever exposes it.
fn execute_host_pin(
    client: &mut Tr064Client<BlockingHttpTransport, RandomCnonce>,
    config: &Config,
    password: &str,
    args: HostGetArgs,
    pin: bool,
    format: OutputFormat,
) -> Result<(), HandlerError> {
    let host = lookup_host(client, &args)?;
    if host.mac.trim().is_empty() {
        return Err(HandlerError::operation(format!(
            "host {:?} has no MAC address in the host table",
            host.name
        )));
    }
    eprintln!(
        "warning: this command uses the version-fragile data.lua web interface (best-effort)"
    );
    let mut web = make_web(&config.box_config, password)?;
    let uid = landevice_uid(&mut web, &host.mac)?;
    let before = read_edit_device(&mut web, &uid)?;
    let changed = before.always_same_ip != pin;
    if changed {
        // data.lua keeps the previous value when static_dhcp is absent, so
        // unpin must send "off" explicitly (verified on FRITZ!OS 8.25).
        let params = data_params(&[
            ("dev", uid.as_str()),
            ("dev_name", before.name.as_str()),
            ("dev_ip", before.ip.as_str()),
            ("static_dhcp", if pin { "on" } else { "off" }),
            ("apply", ""),
        ]);
        let raw = web
            .data_lua("edit_device", &params)
            .map_err(|error| HandlerError::operation(format!("data.lua apply failed: {error}")))?;
        let apply = serde_json::from_str::<serde_json::Value>(&raw)
            .ok()
            .and_then(|value| value["data"]["apply"].as_str().map(str::to_owned));
        if apply.as_deref() != Some("ok") {
            return Err(HandlerError::operation(format!(
                "data.lua apply was not confirmed (data.apply = {apply:?})"
            )));
        }
        let after = read_edit_device(&mut web, &uid)?;
        if after.always_same_ip != pin {
            return Err(HandlerError::operation(format!(
                "read-back failed: alwaysSameIp is still {} for {uid}",
                after.always_same_ip
            )));
        }
        if after.guarded != before.guarded {
            eprintln!(
                "warning: other device settings changed during apply; check the device in the FRITZ!Box UI"
            );
        }
    }
    let result = HostPinOutput {
        name: before.name,
        mac: host.mac,
        ip: before.ip,
        uid,
        pinned: pin,
        changed,
    };
    if format != OutputFormat::Text {
        print_structured(&result, format)?;
    } else {
        let state = if pin { "pinned" } else { "unpinned" };
        let suffix = if changed { "" } else { " (unchanged)" };
        println!(
            "OK: {} ({}) {state} to {}{suffix}",
            result.name, result.mac, result.ip
        );
    }
    Ok(())
}

fn data_params(pairs: &[(&str, &str)]) -> BTreeMap<String, Vec<String>> {
    pairs
        .iter()
        .map(|(key, value)| ((*key).to_owned(), vec![(*value).to_owned()]))
        .collect()
}

fn data_lua_json(
    web: &mut AhaClient<BlockingHttpTransport, SystemClock>,
    page: &str,
    params: &BTreeMap<String, Vec<String>>,
) -> Result<serde_json::Value, HandlerError> {
    let raw = web
        .data_lua(page, params)
        .map_err(|error| HandlerError::operation(format!("data.lua {page} failed: {error}")))?;
    serde_json::from_str(&raw)
        .map_err(|error| HandlerError::operation(format!("data.lua {page}: invalid JSON: {error}")))
}

fn landevice_uid(
    web: &mut AhaClient<BlockingHttpTransport, SystemClock>,
    mac: &str,
) -> Result<String, HandlerError> {
    let devices = data_lua_json(web, "netDev", &data_params(&[("xhrId", "all")]))?;
    ["active", "passive"]
        .iter()
        .filter_map(|list| devices["data"][list].as_array())
        .flatten()
        .find(|device| {
            device["mac"]
                .as_str()
                .is_some_and(|candidate| candidate.eq_ignore_ascii_case(mac))
        })
        .and_then(|device| device["UID"].as_str().map(str::to_owned))
        .ok_or_else(|| {
            HandlerError::operation(format!("no data.lua network device found for MAC {mac}"))
        })
}

fn read_edit_device(
    web: &mut AhaClient<BlockingHttpTransport, SystemClock>,
    uid: &str,
) -> Result<EditDeviceState, HandlerError> {
    let page = data_lua_json(
        web,
        "edit_device",
        &data_params(&[("dev", uid), ("xhrId", "all")]),
    )?;
    let dev = &page["data"]["vars"]["dev"];
    let field = |value: &serde_json::Value, what: &str| {
        value.as_str().map(str::to_owned).ok_or_else(|| {
            HandlerError::operation(format!("data.lua edit_device: missing {what} for {uid}"))
        })
    };
    let always_same_ip = dev["ipv4"]["dhcp"]["alwaysSameIp"]
        .as_bool()
        .ok_or_else(|| {
            HandlerError::operation(format!(
                "data.lua edit_device: missing ipv4.dhcp.alwaysSameIp for {uid}"
            ))
        })?;
    Ok(EditDeviceState {
        name: field(&dev["name"]["displayName"], "name.displayName")?,
        ip: field(&dev["ipv4"]["current"]["ip"], "ipv4.current.ip")?,
        always_same_ip,
        // Stable settings an incomplete form POST could reset; online-time
        // counters are excluded because they change on their own.
        guarded: serde_json::json!({
            "profile": dev["netAccess"]["kisi"]["profiles"]["selected"],
            "blocked": dev["netAccess"]["kisi"]["isDeviceBlocked"],
            "portRules": dev["netAccess"]["portRules"],
            "portForwarding": dev["ipv4"]["portForwarding"],
        }),
    })
}

fn render_hosts(hosts: &[Host], format: OutputFormat) -> Result<(), HandlerError> {
    if format != OutputFormat::Text {
        print_structured(&hosts, format)?;
    } else if hosts.is_empty() {
        println!("No hosts found.");
    } else {
        println!(
            "{:<24} {:<15} {:<17} {:<6} {:<5} SOURCE",
            "NAME", "IP", "MAC", "STATE", "LINK"
        );
        for host in hosts {
            println!(
                "{:<24} {:<15} {:<17} {:<6} {:<5} {}",
                truncate(&host.name, 24),
                host.ip,
                host.mac,
                if host.active { "up" } else { "down" },
                host.link(),
                host.address_source
            );
        }
    }
    Ok(())
}

/// Resolve the guest WLAN index, preferring an explicit `--guest-index`.
///
/// Without the flag the index comes from `tr64desc.xml`: AVM publishes the
/// guest access point as the last `WLANConfiguration` service, which is 3 on
/// dual-band boxes but 4 on tri-band models. Assuming 3 everywhere would target
/// a production radio on those boxes.
fn resolve_guest_index(
    client: &mut Tr064Client<BlockingHttpTransport, RandomCnonce>,
    explicit: Option<u16>,
) -> Result<usize, HandlerError> {
    match explicit {
        Some(index) => Ok(usize::from(index)),
        None => client
            .guest_wlan_index()
            .map_err(|error| HandlerError::from_client("guest index discovery failed", &error)),
    }
}

fn execute_wlan(
    command: symfritz_cli::cli::WlanCommand,
    format: OutputFormat,
) -> Result<(), HandlerError> {
    let Some(subcommand) = command.command else {
        return print_help(&[String::from("wlan")]);
    };
    let mut client = connect_tr064()?;
    match subcommand {
        WlanSubcommand::Radios => {
            let radios = client
                .radios(0)
                .map_err(|error| HandlerError::from_client("wlan radios failed", &error))?;
            if format != OutputFormat::Text {
                print_structured(&radios, format)?;
            } else {
                println!(
                    "{:<3} {:<24} {:<8} {:<8} STANDARD",
                    "IDX", "SSID", "ENABLED", "CHANNEL"
                );
                for radio in radios {
                    println!(
                        "{:<3} {:<24} {:<8} {:<8} {}",
                        radio.index,
                        truncate(&radio.ssid, 24),
                        radio.enabled,
                        radio.channel,
                        radio.standard
                    );
                }
            }
            Ok(())
        }
        WlanSubcommand::Clients => {
            // `0` selects advertised-radio discovery: tri-band boxes expose a
            // fourth WLANConfiguration whose clients a fixed 1..=3 window hid.
            let clients = client
                .all_wlan_clients(0)
                .map_err(|error| HandlerError::from_client("wlan clients failed", &error))?;
            if format != OutputFormat::Text {
                print_structured(&clients, format)?;
            } else {
                println!(
                    "{:<3} {:<17} {:<15} {:<7} SPEED",
                    "RAD", "MAC", "IP", "SIGNAL"
                );
                for client in clients {
                    println!(
                        "{:<3} {:<17} {:<15} {:<7} {}",
                        client.radio_index,
                        client.mac,
                        client.ip,
                        dash_if(&client.signal),
                        dash_if(&client.speed)
                    );
                }
            }
            Ok(())
        }
        WlanSubcommand::Guest(guest) => match guest {
            WlanGuestCommand::Status => {
                let index = resolve_guest_index(&mut client, command.guest_index)?;
                let radio = client
                    .guest_wlan_status(index)
                    .map_err(|error| HandlerError::from_client("guest status failed", &error))?;
                if format != OutputFormat::Text {
                    print_structured(&radio, format)?;
                } else {
                    println!(
                        "Guest WLAN (index {}): SSID={:?} enabled={}",
                        radio.index, radio.ssid, radio.enabled
                    );
                }
                Ok(())
            }
            WlanGuestCommand::On | WlanGuestCommand::Off => {
                let enable = matches!(guest, WlanGuestCommand::On);
                let index = resolve_guest_index(&mut client, command.guest_index)?;
                client
                    .set_guest_wlan(index, enable)
                    .map_err(|error| HandlerError::from_client("guest toggle failed", &error))?;
                if format != OutputFormat::Text {
                    let payload = GuestWlanOutput {
                        ok: true,
                        action: "wlan_guest",
                        index,
                        enabled: enable,
                    };
                    print_structured(&payload, format)?;
                } else {
                    println!(
                        "Guest WLAN (index {index}) {}.",
                        if enable { "enabled" } else { "disabled" }
                    );
                }
                Ok(())
            }
        },
    }
}

fn execute_dsl(format: OutputFormat) -> Result<(), HandlerError> {
    let mut client = connect_tr064()?;
    let stats = client
        .dsl_line_stats()
        .map_err(|error| HandlerError::from_client("dsl stats failed", &error))?;
    if format != OutputFormat::Text {
        print_structured(&stats, format)?;
    } else {
        println!(
            "DSL Line Statistics{}:",
            reduced_dataset_note(stats.is_reduced_dataset)
        );
        println!(
            "Noise Margin:   {} (Up) / {} (Down)",
            format_tenths_db(stats.upstream_noise_margin),
            format_tenths_db(stats.downstream_noise_margin)
        );
        println!(
            "Attenuation:    {} (Up) / {} (Down)",
            format_tenths_db(stats.upstream_attenuation),
            format_tenths_db(stats.downstream_attenuation)
        );
        println!(
            "Max Bit Rate:   {} (Up) / {} (Down)",
            format_bit_rate(stats.upstream_max_bit_rate),
            format_bit_rate(stats.downstream_max_bit_rate)
        );
    }
    Ok(())
}

fn execute_traffic(args: TrafficArgs, format: OutputFormat) -> Result<(), HandlerError> {
    let mut client = connect_tr064()?;

    loop {
        let stats = client
            .online_monitor()
            .map_err(|error| HandlerError::from_client("traffic failed", &error))?;
        match format {
            OutputFormat::Text => print_traffic(&stats),
            // One compact object per line, so a reader can follow the stream.
            OutputFormat::Json if args.watch => {
                let line = serde_json::to_string(&stats)
                    .map_err(|error| HandlerError::operation(error.to_string()))?;
                println!("{line}");
            }
            _ => print_structured(&stats, format)?,
        }

        if !args.watch {
            return Ok(());
        }
        if CANCEL_REQUESTED.load(Ordering::SeqCst) || wait_for_interval(args.interval) {
            return Err(HandlerError::operation("traffic watch canceled"));
        }
    }
}

fn wait_for_interval(interval: Duration) -> bool {
    let deadline = std::time::Instant::now() + interval;
    while !CANCEL_REQUESTED.load(Ordering::SeqCst) {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            return false;
        }
        std::thread::sleep(remaining.min(Duration::from_millis(25)));
    }
    true
}

fn execute_calls(args: CallsArgs, format: OutputFormat) -> Result<(), HandlerError> {
    let call_type = match args.call_type.to_ascii_lowercase().as_str() {
        "all" => symfritz_tr064::CALL_ALL,
        "incoming" => symfritz_tr064::CALL_INCOMING,
        "missed" => symfritz_tr064::CALL_MISSED,
        "outgoing" => symfritz_tr064::CALL_OUTGOING,
        "rejected" => symfritz_tr064::CALL_REJECTED,
        other => {
            return Err(HandlerError::config(format!(
                "invalid call type: unknown call type: {other}"
            )));
        }
    };
    let mut client = connect_tr064()?;
    let calls = client
        .calls(
            call_type,
            args.limit.unwrap_or_default().max(0) as usize,
            args.days.unwrap_or_default().max(0) as usize,
        )
        .map_err(|error| HandlerError::from_client("calls failed", &error))?;
    let calls: Vec<CallOutput<'_>> = calls.iter().map(CallOutput::from).collect();
    if format != OutputFormat::Text {
        print_structured(&calls, format)?;
    } else if calls.is_empty() {
        println!("No calls found.");
    } else {
        println!(
            "{:<18}  {:<8}  {:<24}  {:<16}  DURATION",
            "DATE", "TYPE", "NAME", "NUMBER"
        );
        for call in &calls {
            let (name, number) = call.other_party();
            println!(
                "{:<18}  {:<8}  {:<24}  {:<16}  {}",
                call.date_text(),
                call_type_text(call.call_type),
                truncate(name, 24),
                number,
                duration_text(call.duration)
            );
        }
    }
    Ok(())
}

#[derive(Serialize)]
struct CallOutput<'a> {
    #[serde(rename = "Type")]
    call_type: i32,
    #[serde(rename = "Date")]
    date: &'a str,
    #[serde(rename = "Caller")]
    caller: &'a str,
    #[serde(rename = "CallerNumber")]
    caller_number: &'a str,
    #[serde(rename = "CalledNumber")]
    called_number: &'a str,
    #[serde(rename = "Name")]
    name: &'a str,
    #[serde(rename = "Duration")]
    duration: i64,
}

impl<'a> From<&'a TrCall> for CallOutput<'a> {
    fn from(call: &'a TrCall) -> Self {
        Self {
            call_type: call.call_type,
            date: &call.date,
            caller: &call.caller,
            caller_number: &call.caller_number,
            called_number: &call.called_number,
            name: &call.name,
            duration: call.duration,
        }
    }
}
impl CallOutput<'_> {
    /// Name and number of the other end. The box lists the line of this
    /// household too: as the caller of outgoing and the callee of other calls.
    fn other_party(&self) -> (&str, &str) {
        let number = match self.call_type {
            symfritz_tr064::CALL_OUTGOING | symfritz_tr064::CALL_ACTIVE_OUTGOING => {
                self.called_number
            }
            _ => self.caller_number,
        };
        let number = if number.is_empty() { "—" } else { number };
        let name = if self.name.is_empty() {
            number
        } else {
            self.name
        };
        (name, number)
    }

    fn date_text(&self) -> String {
        let parts: Vec<_> = self.date.split(['T', '-', ':', 'Z']).collect();
        if parts.len() >= 6 {
            format!(
                "{}.{}.{} {}:{}",
                parts[2],
                parts[1],
                parts[0].get(2..).unwrap_or(parts[0]),
                parts[3],
                parts[4]
            )
        } else {
            "—".to_owned()
        }
    }
}

fn execute_log(args: LogArgs, format: OutputFormat) -> Result<(), HandlerError> {
    let mut client = connect_tr064()?;
    let events = client
        .device_log(&args.filter)
        .map_err(|error| HandlerError::from_client("log failed", &error))?;
    if format != OutputFormat::Text {
        let events: Vec<LogOutput<'_>> = events.iter().map(LogOutput::from).collect();
        print_structured(&events, format)?;
    } else if events.is_empty() {
        println!("No log events found.");
    } else {
        for event in events {
            println!(
                "{} [{}] {}",
                log_time_text(&event.time),
                event.group,
                event.msg
            );
        }
    }
    Ok(())
}

#[derive(Serialize)]
struct LogOutput<'a> {
    #[serde(rename = "ID")]
    id: &'a str,
    #[serde(rename = "Group")]
    group: &'a str,
    #[serde(rename = "Time")]
    time: &'a str,
    #[serde(rename = "Msg")]
    msg: &'a str,
}

impl<'a> From<&'a LogEvent> for LogOutput<'a> {
    fn from(event: &'a LogEvent) -> Self {
        Self {
            id: &event.id,
            group: &event.group,
            time: &event.time,
            msg: &event.msg,
        }
    }
}

fn execute_services(args: ServicesArgs, format: OutputFormat) -> Result<(), HandlerError> {
    let config = load_config().map_err(config_error)?;
    let mut client = make_tr064(&config.box_config, "")?;
    if let Some(name) = args.service {
        return show_actions(&mut client, &name, format);
    }
    let services = client
        .discover()
        .map_err(|error| HandlerError::from_client("discovery failed", &error))?;
    let services: Vec<ServiceOutput<'_>> = services.iter().map(ServiceOutput::from).collect();
    if format != OutputFormat::Text {
        print_structured(&services, format)?;
    } else {
        for service in &services {
            println!("{:<60} {}", service.service_type, service.control_url);
        }
    }
    Ok(())
}

/// Prints what `symfritz call` can do with one service.
fn show_actions(
    client: &mut Tr064Client<BlockingHttpTransport, RandomCnonce>,
    name: &str,
    format: OutputFormat,
) -> Result<(), HandlerError> {
    let service = find_service(client, name)?;
    let actions = client
        .service_actions(&service)
        .map_err(|error| HandlerError::from_client("services failed", &error))?;
    if format != OutputFormat::Text {
        return print_structured(&actions, format);
    }
    println!("{}", service.service_type);
    println!("Run an action with: symfritz call {name} <action> [Key=Value ...]");
    for action in &actions {
        println!();
        let mut line = action.name.clone();
        for input in &action.inputs {
            let value = if input.allowed.is_empty() {
                input.data_type.clone()
            } else {
                input.allowed.join("|")
            };
            line += &format!(" {}=<{value}>", input.name);
        }
        println!("{line}");
        if !action.outputs.is_empty() {
            let outputs: Vec<_> = action.outputs.iter().map(|out| out.name.as_str()).collect();
            println!("  returns {}", outputs.join(", "));
        }
    }
    Ok(())
}

#[derive(Serialize)]
struct ServiceOutput<'a> {
    #[serde(rename = "Type")]
    service_type: &'a str,
    #[serde(rename = "ControlURL")]
    control_url: &'a str,
}
impl<'a> From<&'a Service> for ServiceOutput<'a> {
    fn from(service: &'a Service) -> Self {
        Self {
            service_type: &service.service_type,
            control_url: &service.control_url,
        }
    }
}

fn execute_call(args: CallArgs, format: OutputFormat) -> Result<(), HandlerError> {
    let format = if format == OutputFormat::Text {
        OutputFormat::Json
    } else {
        format
    };
    let mut arguments = BTreeMap::new();
    for argument in args.arguments {
        let Some((key, value)) = argument.split_once('=') else {
            return Err(HandlerError::config(format!(
                "bad argument: argument {argument:?} is not Key=Value"
            )));
        };
        arguments.insert(key.to_owned(), value.to_owned());
    }
    let mut client = connect_tr064()?;
    let service = find_service(&mut client, &args.service)?;
    let values = client
        .call(&service, &args.action, &arguments)
        .map_err(|error| HandlerError::from_client("tr064 call failed", &error))?;
    print_structured(&values, format)
}

/// Resolves the service names that `symfritz call` and `symfritz services` take.
fn find_service(
    client: &mut Tr064Client<BlockingHttpTransport, RandomCnonce>,
    name: &str,
) -> Result<Service, HandlerError> {
    if let Some(service) = service_by_shortcut(name) {
        return Ok(service);
    }
    client.service_by_name(name).map_err(|error| match error {
        symfritz_tr064::ClientError::Discovery(_) => {
            HandlerError::config(format!("unknown service {name:?}: {error}"))
        }
        error => HandlerError::from_client("service discovery failed", &error),
    })
}

fn service_by_shortcut(name: &str) -> Option<Service> {
    match name.to_ascii_lowercase().as_str() {
        "deviceinfo" => Some(Service::device_info()),
        "wanip" => Some(Service::wan_ip_connection()),
        "wanppp" => Some(Service::wan_ppp_connection()),
        "wancommon" => Some(Service::wan_common_interface()),
        "hosts" => Some(Service::hosts()),
        "wlan1" => Some(Service {
            service_type: "urn:dslforum-org:service:WLANConfiguration:1".to_owned(),
            control_url: "/upnp/control/wlanconfig1".to_owned(),
        }),
        _ => None,
    }
}

fn execute_dial(args: symfritz_cli::cli::OneArg, format: OutputFormat) -> Result<(), HandlerError> {
    let mut client = connect_tr064()?;
    client
        .dial(&args.number)
        .map_err(|error| HandlerError::from_client("dial failed", &error))?;
    if format != OutputFormat::Text {
        let payload = DialOutput {
            ok: true,
            action: "dial",
            number: &args.number,
        };
        print_structured(&payload, format)?;
    } else {
        println!("Dialing {}...", args.number);
    }
    Ok(())
}

fn execute_hangup(format: OutputFormat) -> Result<(), HandlerError> {
    let mut client = connect_tr064()?;
    client
        .hangup()
        .map_err(|error| HandlerError::from_client("hangup failed", &error))?;
    if format != OutputFormat::Text {
        let payload = HangupOutput {
            ok: true,
            action: "hangup",
        };
        print_structured(&payload, format)?;
    } else {
        println!("Hanging up...");
    }
    Ok(())
}

fn execute_reboot(args: RebootArgs, format: OutputFormat) -> Result<(), HandlerError> {
    if !args.yes {
        return Err(HandlerError::config(
            "confirmation required: refusing to reboot without --yes",
        ));
    }
    let mut client = connect_tr064()?;
    client
        .reboot()
        .map_err(|error| HandlerError::from_client("reboot failed", &error))?;
    // Boundary check: cancellation requested while the Reboot exchange was
    // in flight must not print success output.
    if CANCEL_REQUESTED.load(Ordering::SeqCst) {
        return Err(HandlerError::cancelled());
    }
    if format != OutputFormat::Text {
        let payload = RebootOutput {
            ok: true,
            action: "reboot",
            triggered: true,
        };
        print_structured(&payload, format)?;
    } else {
        println!("Reboot triggered.");
    }
    Ok(())
}

fn execute_wol(args: WolArgs, format: OutputFormat) -> Result<(), HandlerError> {
    if args.mac.is_none() && args.host.is_none() {
        return Err(HandlerError::config("provide a host argument or --mac"));
    }
    let mut client = connect_tr064()?;
    let mac = if let Some(mac) = args.mac {
        mac
    } else {
        let reference = args
            .host
            .ok_or_else(|| HandlerError::config("provide a host argument or --mac"))?;
        client
            .resolve_host(&reference)
            .map_err(|error| HandlerError::from_client("host lookup failed", &error))?
            .mac
    };
    if mac.is_empty() {
        return Err(HandlerError::operation(
            "no MAC address resolved for target",
        ));
    }
    client
        .wake_on_lan(&mac)
        .map_err(|error| HandlerError::from_client("wol failed", &error))?;
    if format != OutputFormat::Text {
        let payload = WolOutput {
            ok: true,
            action: "wol",
            mac: &mac,
        };
        print_structured(&payload, format)?;
    } else {
        println!("Wake-on-LAN packet sent to {mac}.");
    }
    Ok(())
}

fn global_config_path() -> Result<std::path::PathBuf, HandlerError> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(|home| symfritz_core::config::default_config_path(std::path::Path::new(&home)))
        .ok_or_else(|| HandlerError::config("cannot determine home directory"))
}

fn execute_config_init(args: symfritz_cli::cli::InitArgs) -> Result<(), HandlerError> {
    let path = global_config_path()?;
    let outcome = symfritz_core::config::init_config(&path, args.force).map_err(config_error)?;
    let stdout = outcome.stdout();
    if !stdout.is_empty() {
        print!("{stdout}");
    }
    let stderr = outcome.stderr();
    if !stderr.is_empty() {
        eprint!("{stderr}");
    }
    // Scripts keep the frozen output; only a person at a terminal needs this.
    if matches!(outcome, InitOutcome::Written { .. }) && std::io::stdout().is_terminal() {
        println!("Next: symfritz auth login (asks for your FRITZ!Box user name and password)");
    }
    Ok(())
}

fn execute_auth(command: AuthCommand, format: OutputFormat) -> Result<(), HandlerError> {
    match command.command {
        None => print_help(&[String::from("auth")]),
        Some(AuthSubcommand::Test) => execute_auth_test(format),
        Some(AuthSubcommand::Trust(args)) => execute_auth_trust(args, format),
        Some(AuthSubcommand::Login(args)) => execute_auth_login(args.into(), format),
        Some(AuthSubcommand::Store(args)) => execute_auth_store(args, format),
    }
}

fn execute_auth_trust(args: TrustArgs, format: OutputFormat) -> Result<(), HandlerError> {
    let path = PinStore::default_path()
        .ok_or_else(|| HandlerError::config("cannot determine home directory"))?;
    let store = PinStore::new(path);
    let Some(host) = args.reset.filter(|host| !host.is_empty()) else {
        return show_pins(&store, format);
    };
    let reset = store
        .reset(&host)
        .map_err(|error| HandlerError::operation(format!("failed to reset pin: {error}")))?;
    if format != OutputFormat::Text {
        let payload = AuthTrustOutput {
            ok: true,
            action: "auth_trust",
            host: &host,
            reset,
        };
        print_structured(&payload, format)?;
    } else if reset {
        println!("Reset certificate pin for {host}.");
        println!("Next TLS connection will pin the current certificate.");
    } else {
        println!("No pin recorded for {host}.");
    }
    Ok(())
}

fn show_pins(store: &PinStore, format: OutputFormat) -> Result<(), HandlerError> {
    if let Some(error) = store.load_error() {
        return Err(HandlerError::operation(error.to_string()));
    }
    let pins = store.pins();
    if format != OutputFormat::Text {
        let pins: Vec<_> = pins
            .iter()
            .map(|(host, pin)| serde_json::json!({"host": host, "pin": pin}))
            .collect();
        return print_structured(&pins, format);
    }
    if pins.is_empty() {
        println!(
            "No certificates pinned yet. The first TLS connection to a box pins its certificate."
        );
        return Ok(());
    }
    println!("{:<24} PIN", "HOST");
    for (host, pin) in &pins {
        println!("{host:<24} {pin}");
    }
    Ok(())
}

fn execute_auth_test(format: OutputFormat) -> Result<(), HandlerError> {
    let config = load_config().map_err(config_error)?;
    let result = resolve(&SecretOptions::from(&config.box_config)).map_err(secret_error)?;
    if result.source == CredentialSource::None || result.password.trim().is_empty() {
        return Err(HandlerError::auth(
            "no credential: no password configured (run 'symfritz auth login')",
        ));
    }
    let (session, tr064) = verify_credential(&config.box_config, &result.password)?;
    let verdict = match &session {
        Ok(()) => Ok(()),
        Err(AhaClientError::InvalidCredentials) => Err(HandlerError::auth(
            "invalid credential: credential rejected by box",
        )),
        Err(error) => Err(HandlerError::from_aha("credential not verified", error)),
    };
    if format != OutputFormat::Text {
        verdict?;
        let payload = AuthTestOutput {
            ok: true,
            action: "auth_test",
            credential_source: result.source,
            host: &config.box_config.host,
            user: &config.box_config.user,
            session_ok: true,
            tr064_ok: tr064.is_ok(),
            valid: true,
        };
        print_structured(&payload, format)?;
        return Ok(());
    }
    println!("Credential source: {}", result.source);
    println!(
        "Box:               {} (user {:?})",
        config.box_config.host, config.box_config.user
    );
    print_check("Web session login (login_sid.lua)", &session);
    print_check("TR-064 access (DeviceInfo)", &tr064);
    verdict?;
    if let Err(error) = &tr064 {
        if symfritz_tr064::error_kind(error) == ErrorKind::Unauthorized {
            println!();
            println!("Note: TR-064 needs a box user with the permission \"FRITZ!Box Settings\".");
        } else {
            println!();
            println!("Note: {TR064_HINT}.");
        }
    }
    println!();
    println!("OK: credential is valid.");
    Ok(())
}

fn print_check(name: &str, result: &Result<(), impl Display>) {
    match result {
        Ok(()) => println!("  ✓ {name}"),
        Err(error) => println!("  ✗ {name}: {error}"),
    }
}

/// Tries the web login and TR-064 and keeps the reason if one of them fails.
#[allow(clippy::type_complexity)]
fn verify_credential(
    box_config: &BoxConfig,
    password: &str,
) -> Result<
    (
        Result<(), AhaClientError>,
        Result<(), symfritz_tr064::ClientError>,
    ),
    HandlerError,
> {
    let mut web = make_web(box_config, password)?;
    let mut tr064 = make_tr064(box_config, password)?;
    Ok((
        web.sid().map(|_| ()),
        tr064
            .call(&Service::device_info(), "GetInfo", &BTreeMap::new())
            .map(|_| ()),
    ))
}

fn execute_auth_login(args: AuthStoreArgs, format: OutputFormat) -> Result<(), HandlerError> {
    let mut config = load_config().map_err(config_error)?;
    let env_password = std::env::var("SYMFRITZ_PASSWORD")
        .ok()
        .filter(|password| !password.is_empty());
    // Only a person answering prompts gets the guided setup; scripted and
    // structured use keeps its output and never touches the config file.
    let guided =
        env_password.is_none() && format == OutputFormat::Text && std::io::stdin().is_terminal();
    let mut entered_user = false;
    if guided && config.box_config.user.is_empty() {
        config.box_config.user = prompt_line(
            "FRITZ!Box user name (press Enter if your box only asks for a password): ",
            false,
        )?;
        entered_user = !config.box_config.user.is_empty();
    }
    let password = match env_password {
        Some(password) => password,
        None if config.box_config.user.is_empty() => prompt_line(
            &format!(
                "FRITZ!Box password for {} (no user name configured): ",
                config.box_config.host
            ),
            true,
        )?,
        None => prompt_line(
            &format!(
                "FRITZ!Box password for {}@{}: ",
                config.box_config.user, config.box_config.host
            ),
            true,
        )?,
    };
    if password.trim().is_empty() {
        return Err(HandlerError::config("empty password"));
    }
    let (session, tr064) = verify_credential(&config.box_config, &password)?;
    match &session {
        Ok(()) => {}
        Err(AhaClientError::InvalidCredentials) => {
            let user = &config.box_config.user;
            return Err(HandlerError {
                hint: Some(if user.is_empty() {
                    "Check the password. If the box also asks for a user name, set 'user' in the config file.".to_owned()
                } else {
                    format!("Check the password and the user name {user:?}, then try again.")
                }),
                ..HandlerError::auth("box rejected the password")
            });
        }
        Err(error) => {
            return Err(HandlerError::from_aha(
                "password not stored because it could not be verified",
                error,
            ));
        }
    }
    let tr064_ok = tr064.is_ok();
    let (backend, hint) = store_credential(&config.box_config, &password, &args)?;
    if format != OutputFormat::Text {
        let payload = AuthLoginOutput {
            ok: true,
            action: "auth_login",
            backend: &backend,
            session_ok: true,
            tr064_ok,
            stored: true,
        };
        print_structured(&payload, format)?;
    } else {
        println!(
            "Verified: web login ✓  TR-064 {}",
            if tr064_ok {
                "✓"
            } else {
                "✗ (disabled or unavailable)"
            }
        );
        println!("Stored in {backend}.");
        if guided {
            save_login_settings(&config.box_config, entered_user, &args, &hint)?;
        } else if !hint.is_empty() {
            println!("{hint}");
        }
    }
    Ok(())
}

/// Record what `auth login` learned, so the next command works without a
/// manual edit. Values the user already changed are left alone and named.
fn save_login_settings(
    box_config: &BoxConfig,
    entered_user: bool,
    args: &AuthStoreArgs,
    hint: &str,
) -> Result<(), HandlerError> {
    // A JSON string literal is a valid TOML basic string once DEL is escaped.
    let quoted = |value: &str| {
        serde_json::Value::from(value)
            .to_string()
            .replace('\u{7f}', "\\u007f")
    };
    let mut updates = Vec::new();
    if entered_user {
        updates.push(("user", "\"\"", quoted(&box_config.user)));
    }
    match args.symvault.as_deref() {
        Some(reference) if box_config.password_ref != reference => {
            updates.push(("password_ref", "\"\"", quoted(reference)));
        }
        None if !box_config.keychain => updates.push(("keychain", "false", "true".to_owned())),
        _ => {}
    }
    // password_ref wins over the Keychain, so the stored password stays unused
    // until the user drops that reference.
    let shadowed = args.symvault.is_none() && !box_config.password_ref.is_empty();
    if shadowed || !updates.is_empty() {
        let path = global_config_path()?;
        if !shadowed
            && symfritz_core::config::fill_defaults(&path, &updates).map_err(config_error)?
        {
            let keys: Vec<_> = updates.iter().map(|(key, ..)| *key).collect();
            println!("Saved {} in {}.", keys.join(" and "), path.display());
        } else {
            if entered_user {
                println!(
                    "Set 'user = {}' in {} to use it.",
                    quoted(&box_config.user),
                    path.display()
                );
            }
            if shadowed {
                println!(
                    "Set 'password_ref = \"\"' in {}; it takes precedence over the Keychain.",
                    path.display()
                );
            }
            println!("{hint}");
            return Ok(());
        }
    }
    println!("Next: symfritz status");
    Ok(())
}

fn execute_auth_store(args: AuthStoreArgs, format: OutputFormat) -> Result<(), HandlerError> {
    let config = load_config().map_err(config_error)?;
    let password = match std::env::var("SYMFRITZ_PASSWORD") {
        Ok(password) if !password.is_empty() => password,
        _ => prompt_line(
            &format!("Password to store for {}: ", config.box_config.host),
            true,
        )?,
    };
    if password.trim().is_empty() {
        return Err(HandlerError::config("empty password"));
    }
    let (backend, hint) = store_credential(&config.box_config, &password, &args)?;
    if format != OutputFormat::Text {
        let payload = AuthStoreOutput {
            ok: true,
            action: "auth_store",
            backend: &backend,
            stored: true,
        };
        print_structured(&payload, format)?;
    } else {
        println!("Stored in {backend}.");
        if !hint.is_empty() {
            println!("{hint}");
        }
    }
    Ok(())
}

fn store_credential(
    box_config: &BoxConfig,
    password: &str,
    args: &AuthStoreArgs,
) -> Result<(String, String), HandlerError> {
    // Boundary check: a credential-store operation that was preceded by a
    // cancellation request must not touch the Keychain or symvault.
    if CANCEL_REQUESTED.load(Ordering::SeqCst) {
        return Err(HandlerError::cancelled());
    }
    if let Some(reference) = args.symvault.as_deref() {
        symfritz_core::secret::symvault_set(reference, password)
            .map_err(|error| HandlerError::operation(format!("store failed: {error}")))?;
        return Ok((
            format!("symvault ({reference})"),
            format!(
                "Set 'password_ref = \"{reference}\"' in ~/.config/symfritz/config.toml to use it."
            ),
        ));
    }
    if args.keychain || symfritz_core::secret::keychain_available() {
        let account = if box_config.keychain_account.is_empty() {
            box_config.host.as_str()
        } else {
            box_config.keychain_account.as_str()
        };
        symfritz_core::secret::keychain_set(
            symfritz_core::secret::KEYCHAIN_SERVICE,
            Some(account),
            password,
        )
        .map_err(|error| HandlerError::operation(format!("store failed: {error}")))?;
        return Ok((
            format!(
                "macOS Keychain (service {:?}, account {:?})",
                symfritz_core::secret::KEYCHAIN_SERVICE,
                account
            ),
            String::from("Set 'keychain = true' in ~/.config/symfritz/config.toml to use it."),
        ));
    }
    Err(HandlerError::operation(
        "no storage backend available; use --symvault <path> (symvault not required to be running for storage on macOS Keychain)",
    ))
}

#[cfg(unix)]
struct TerminalEchoGuard {
    saved: String,
}

#[cfg(unix)]
impl TerminalEchoGuard {
    fn new() -> Result<Self, HandlerError> {
        let saved = ProcessCommand::new("stty")
            .arg("-g")
            .stdin(Stdio::inherit())
            .output()
            .map_err(|error| {
                HandlerError::operation(format!("cannot read terminal settings: {error}"))
            })?;
        if !saved.status.success() {
            return Err(HandlerError::operation("cannot read terminal settings"));
        }
        // From here on every way out restores the settings, also if the next
        // command is interrupted after it has switched the echo off.
        let guard = Self {
            saved: String::from_utf8_lossy(&saved.stdout).trim().to_owned(),
        };
        let disabled = ProcessCommand::new("stty")
            .arg("-echo")
            .stdin(Stdio::inherit())
            .status()
            .map_err(|error| {
                HandlerError::operation(format!("cannot disable password echo: {error}"))
            })?;
        if !disabled.success() {
            return Err(HandlerError::operation("cannot disable password echo"));
        }
        Ok(guard)
    }
}

#[cfg(unix)]
impl Drop for TerminalEchoGuard {
    fn drop(&mut self) {
        // Drop is the final safety net for read errors, cancellation, and panic
        // unwinding. Never replace the user's terminal mode with a guess.
        let _ = ProcessCommand::new("stty")
            .arg(&self.saved)
            .stdin(Stdio::inherit())
            .status();
    }
}

/// Strips what does not belong to a typed line. A password keeps its spaces.
fn typed_text(line: &str, password: bool) -> &str {
    if password {
        line.trim_end_matches(['\r', '\n'])
    } else {
        line.trim()
    }
}

/// Read one line from the terminal; `hidden` turns the echo off.
fn prompt_line(prompt: &str, hidden: bool) -> Result<String, HandlerError> {
    let stdin = std::io::stdin();
    let terminal = stdin.is_terminal();
    // The question comes last, so that an answer right after it stays hidden.
    #[cfg(unix)]
    let _echo_guard = (hidden && terminal)
        .then(TerminalEchoGuard::new)
        .transpose()?;
    eprint!("{prompt}");
    if !terminal {
        return Err(HandlerError::operation(
            "cannot prompt for password: stdin is not a terminal (set SYMFRITZ_PASSWORD instead)",
        ));
    }
    #[cfg(unix)]
    {
        // Blocking stdin does not wake for the ctrlc handler on every Unix
        // platform. Keep the echo guard on this thread so cancellation can
        // restore the terminal before the process exits.
        // ponytail: the reader thread may remain blocked until process exit;
        // use pollable terminal input if this CLI ever continues after cancel.
        let (sender, receiver) = std::sync::mpsc::sync_channel(1);
        std::thread::spawn(move || {
            let mut value = String::new();
            let read_result = stdin.read_line(&mut value);
            let _ = sender.send((read_result, value));
        });
        let (read_result, value) = loop {
            if CANCEL_REQUESTED.load(Ordering::SeqCst) {
                eprintln!();
                return Err(HandlerError::cancelled());
            }
            match receiver.recv_timeout(Duration::from_millis(50)) {
                Ok(result) => break result,
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    return Err(HandlerError::operation("terminal input stopped"));
                }
            }
        };
        if hidden {
            eprintln!();
        }
        read_result.map_err(|error| HandlerError::operation(format!("reading input: {error}")))?;
        Ok(typed_text(&value, hidden).to_owned())
    }
    #[cfg(not(unix))]
    {
        let _ = (stdin, hidden);
        Err(HandlerError::operation(
            "cannot prompt for password: hidden terminal input is unsupported on this platform",
        ))
    }
}

struct FritzMcpCapabilities {
    firmware: firmware_cli::FirmwareClient,
    tr064: Tr064Client<BlockingHttpTransport, RandomCnonce>,
    web: AhaClient<BlockingHttpTransport, SystemClock>,
}

#[derive(Serialize)]
struct McpStatusOutput {
    #[serde(rename = "ModelName")]
    model_name: String,
    #[serde(rename = "FirmwareVersion")]
    firmware_version: String,
    #[serde(rename = "ExternalIP")]
    external_ip: String,
    #[serde(rename = "ConnectionState")]
    connection_state: String,
    #[serde(rename = "Uptime")]
    uptime: String,
    #[serde(rename = "UpdateAvailable")]
    update_available: String,
    #[serde(rename = "Partial")]
    partial: bool,
    #[serde(rename = "Errors")]
    errors: Option<Vec<McpStatusError>>,
}

#[derive(Serialize)]
struct McpStatusError {
    service: String,
    action: String,
    message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    kind: Option<ErrorKind>,
}

fn mcp_serialized<T: Serialize>(value: &T) -> serde_json::Value {
    serde_json::Value::String(
        serde_json::to_string(value).expect("MCP backend output is serializable"),
    )
}

fn mcp_status_value(status: &Status) -> serde_json::Value {
    let errors = (!status.errors.is_empty()).then(|| {
        status
            .errors
            .iter()
            .map(|error| McpStatusError {
                service: error.service.clone(),
                action: error.action.clone(),
                message: error.message.clone(),
                kind: (error.kind != ErrorKind::Unknown).then_some(error.kind),
            })
            .collect()
    });
    mcp_serialized(&McpStatusOutput {
        model_name: status.model_name.clone(),
        firmware_version: status.firmware_version.clone(),
        external_ip: status.external_ip.clone(),
        connection_state: status.connection_state.clone(),
        uptime: status.uptime.clone(),
        update_available: status.update_available.clone(),
        partial: status.partial,
        errors,
    })
}

impl McpCapabilities for FritzMcpCapabilities {
    fn firmware_status(&mut self) -> Result<serde_json::Value, String> {
        self.firmware
            .firmware_status(firmware_cli::cancelled)
            .map(|s| mcp_serialized(&s))
            .map_err(|e| e.to_string())
    }
    fn firmware_check(&mut self) -> Result<serde_json::Value, String> {
        firmware_cli::mcp_check(&mut self.firmware)
    }
    fn firmware_install(&mut self, verify: bool) -> Result<serde_json::Value, String> {
        firmware_cli::mcp_install(&mut self.firmware, verify)
    }

    fn status(&mut self) -> Result<serde_json::Value, String> {
        let status = self
            .tr064
            .status()
            .map_err(|error| format!("status: {error}"))?;
        Ok(mcp_status_value(&status))
    }

    fn host_list(&mut self, active_only: bool) -> Result<serde_json::Value, String> {
        let hosts = if active_only {
            self.tr064.active_hosts()
        } else {
            self.tr064.hosts()
        }
        .map_err(|error| format!("host_list: {error}"))?;
        Ok(mcp_serialized(&hosts))
    }

    fn host_get(
        &mut self,
        name: Option<&str>,
        mac: Option<&str>,
        ip: Option<&str>,
    ) -> Result<serde_json::Value, String> {
        let host = if let Some(mac) = mac {
            self.tr064.host_by_mac(mac)
        } else if let Some(ip) = ip {
            self.tr064.host_by_ip(ip)
        } else if let Some(name) = name {
            self.tr064.resolve_host(name)
        } else {
            return Err("provide one of name, mac, or ip".to_owned());
        }
        .map_err(|error| format!("host_get: {error}"))?;
        Ok(mcp_serialized(&host))
    }

    fn diagnose(&mut self, host: &str, ports: &[i64]) -> Result<serde_json::Value, String> {
        let probes = ports
            .iter()
            .map(|port| {
                let port = u16::try_from(*port).map_err(|_| format!("invalid port: {port}"))?;
                Ok(symfritz_tr064::PortProbe {
                    port,
                    label: "custom".to_owned(),
                    probe_type: "tcp".to_owned(),
                    optional: false,
                })
            })
            .collect::<Result<Vec<_>, String>>()?;
        let diagnosis = self.tr064.diagnose(
            host,
            symfritz_tr064::DiagnoseOptions {
                ports: probes,
                dial_timeout_ms: 0,
            },
        );
        Ok(mcp_serialized(&diagnosis))
    }

    fn mesh(&mut self) -> Result<serde_json::Value, String> {
        let mesh = self
            .web
            .mesh_topology(&mut self.tr064)
            .map_err(|error| format!("mesh: {error}"))?;
        Ok(mcp_serialized(&mesh))
    }

    fn port_forwards(&mut self) -> Result<serde_json::Value, String> {
        let forwards = self
            .tr064
            .port_forwards()
            .map_err(|error| format!("port_forwards: {error}"))?;
        Ok(mcp_serialized(&forwards))
    }

    fn wlan_clients(&mut self) -> Result<serde_json::Value, String> {
        // Same advertised-radio discovery as `symfritz wlan clients`: no fixed
        // three-radio cap, so radio 4 on tri-band boxes is included.
        let clients = self
            .tr064
            .all_wlan_clients(0)
            .map_err(|error| format!("wlan_clients: {error}"))?;
        Ok(mcp_serialized(&clients))
    }

    fn wake_on_lan(
        &mut self,
        host: Option<&str>,
        mac: Option<&str>,
    ) -> Result<serde_json::Value, String> {
        let mac = if let Some(mac) = mac {
            mac.to_owned()
        } else if let Some(host) = host {
            self.tr064
                .resolve_host(host)
                .map_err(|error| format!("wake_on_lan: {error}"))?
                .mac
        } else {
            return Err("provide host or mac".to_owned());
        };
        self.tr064
            .wake_on_lan(&mac)
            .map_err(|error| format!("wake_on_lan: {error}"))?;
        Ok(mcp_serialized(&serde_json::json!({"woke": mac})))
    }

    fn home_list(&mut self) -> Result<serde_json::Value, String> {
        let devices = self
            .web
            .devices()
            .map_err(|error| format!("home_list: {error}"))?;
        let payload: Vec<_> = devices.iter().map(AhaDeviceOutput::from).collect();
        Ok(mcp_serialized(&payload))
    }

    fn home_switch(&mut self, ain: &str, on: bool) -> Result<serde_json::Value, String> {
        if on {
            self.web
                .switch_on(ain)
                .map_err(|error| format!("home_switch: {error}"))?;
        } else {
            self.web
                .switch_off(ain)
                .map_err(|error| format!("home_switch: {error}"))?;
        }
        Ok(mcp_serialized(&serde_json::json!({"ain": ain, "on": on})))
    }
}

/// MCP capabilities that connect to the box on the first tool call.
///
/// The server must answer `initialize` and `tools/list` even when the password
/// cannot be resolved (for example while the SymVault session is locked), so
/// the connection is built lazily and a failure becomes a normal tool error.
/// Failures are not cached: the next call retries after the store is unlocked.
struct LazyFritzMcp {
    connect: fn() -> Result<FritzMcpCapabilities, HandlerError>,
    connected: Option<FritzMcpCapabilities>,
}

impl LazyFritzMcp {
    fn new(connect: fn() -> Result<FritzMcpCapabilities, HandlerError>) -> Self {
        Self {
            connect,
            connected: None,
        }
    }

    /// Runs a tool on the shared connection.
    fn run<V>(
        &mut self,
        tool: impl FnOnce(&mut FritzMcpCapabilities) -> Result<V, String>,
    ) -> Result<V, String> {
        let mut connected = match self.connected.take() {
            Some(connected) => connected,
            None => (self.connect)().map_err(mcp_connect_error)?,
        };
        let result = tool(&mut connected);
        // The user corrects the password or the certificate pin outside of this
        // process, so the next call has to read both again.
        if !matches!(&result, Err(error) if is_rejection(error)) {
            self.connected = Some(connected);
        }
        result.map_err(|error| match connection_hint(&error) {
            Some(hint) => format!("{error}. {hint}"),
            None => error,
        })
    }
}

/// Reports whether the box refused the login or showed another certificate.
fn is_rejection(error: &str) -> bool {
    [
        "certificate pin mismatch",
        "rejected the login",
        "invalid credentials",
    ]
    .iter()
    .any(|text| error.contains(text))
}

fn mcp_connect_error(error: HandlerError) -> String {
    let message = &error.message;
    if message.starts_with("could not resolve password") {
        format!(
            "{message}. Unlock the secret store (e.g. 'symvault unlock') or set SYMFRITZ_PASSWORD for the MCP server, then retry."
        )
    } else if let Some(hint) = error.extra_hint() {
        format!("{message}. {hint}")
    } else {
        error.message
    }
}

impl McpCapabilities for LazyFritzMcp {
    fn firmware_status(&mut self) -> Result<serde_json::Value, String> {
        self.run(|fritz| fritz.firmware_status())
    }
    fn firmware_check(&mut self) -> Result<serde_json::Value, String> {
        self.run(|fritz| fritz.firmware_check())
    }
    fn firmware_install(&mut self, verify: bool) -> Result<serde_json::Value, String> {
        self.run(|fritz| fritz.firmware_install(verify))
    }
    fn status(&mut self) -> Result<serde_json::Value, String> {
        self.run(|fritz| fritz.status())
    }
    fn host_list(&mut self, active_only: bool) -> Result<serde_json::Value, String> {
        self.run(|fritz| fritz.host_list(active_only))
    }
    fn host_get(
        &mut self,
        name: Option<&str>,
        mac: Option<&str>,
        ip: Option<&str>,
    ) -> Result<serde_json::Value, String> {
        self.run(|fritz| fritz.host_get(name, mac, ip))
    }
    fn diagnose(&mut self, host: &str, ports: &[i64]) -> Result<serde_json::Value, String> {
        self.run(|fritz| fritz.diagnose(host, ports))
    }
    fn mesh(&mut self) -> Result<serde_json::Value, String> {
        self.run(|fritz| fritz.mesh())
    }
    fn port_forwards(&mut self) -> Result<serde_json::Value, String> {
        self.run(|fritz| fritz.port_forwards())
    }
    fn wlan_clients(&mut self) -> Result<serde_json::Value, String> {
        self.run(|fritz| fritz.wlan_clients())
    }
    fn wake_on_lan(
        &mut self,
        host: Option<&str>,
        mac: Option<&str>,
    ) -> Result<serde_json::Value, String> {
        self.run(|fritz| fritz.wake_on_lan(host, mac))
    }
    fn home_list(&mut self) -> Result<serde_json::Value, String> {
        self.run(|fritz| fritz.home_list())
    }
    fn home_switch(&mut self, ain: &str, on: bool) -> Result<serde_json::Value, String> {
        self.run(|fritz| fritz.home_switch(ain, on))
    }
}

fn connect_mcp() -> Result<FritzMcpCapabilities, HandlerError> {
    let (config, password) = load_connection()?;
    let tr064 = make_tr064(&config.box_config, &password)?;
    let web = make_web(&config.box_config, &password)?;
    Ok(FritzMcpCapabilities {
        firmware: firmware_cli::client(&config.box_config, &password)?,
        tr064,
        web,
    })
}

fn execute_mcp() -> Result<(), HandlerError> {
    let cancellation = MCP_CANCELLATION.get_or_init(CancellationToken::new).clone();
    McpServer::new(TOOL, VERSION, LazyFritzMcp::new(connect_mcp))
        .serve_stdio_with_context(&cancellation)
        .map_err(|error| HandlerError::from_operation("mcp server failed", error))
}

/// Writes a JSON or YAML payload to stdout.
fn print_structured<T: Serialize>(value: &T, format: OutputFormat) -> Result<(), HandlerError> {
    print!(
        "{}",
        output::render(value, format).map_err(HandlerError::operation)?
    );
    Ok(())
}

/// Loads the configuration and mentions a project file that was left out.
fn load_config() -> Result<Config, symfritz_core::config::ConfigError> {
    use symfritz_core::config::{PROJECT_CONFIG_ENV, project_config_path};

    static NOTE: std::sync::Once = std::sync::Once::new();
    let config = symfritz_core::config::load_config()?;
    let decided = std::env::var_os(PROJECT_CONFIG_ENV).is_some_and(|value| !value.is_empty());
    if !decided && project_config_path(std::path::Path::new(".")).exists() {
        NOTE.call_once(|| {
            eprintln!(
                "note: ignoring .symfritz.toml in this directory; set {PROJECT_CONFIG_ENV}=true to use it"
            );
        });
    }
    Ok(config)
}

fn load_connection() -> Result<(Config, String), HandlerError> {
    let config = load_config().map_err(config_error)?;
    let result = resolve(&SecretOptions::from(&config.box_config)).map_err(secret_error)?;
    if result.source == CredentialSource::None || result.password.trim().is_empty() {
        return Err(HandlerError::auth(
            "no password configured (run 'symfritz auth login')",
        ));
    }
    if result.source == CredentialSource::Config {
        eprintln!(
            "warning: password loaded from plaintext config. Consider 'symfritz auth login' for Keychain/symvault storage."
        );
    }
    Ok((config, result.password))
}

/// Connects to the configured box with the configured credential.
fn connect_tr064() -> Result<Tr064Client<BlockingHttpTransport, RandomCnonce>, HandlerError> {
    let (config, password) = load_connection()?;
    make_tr064(&config.box_config, &password)
}

fn make_transport(
    box_config: &BoxConfig,
    origin: &Url,
    purpose: &str,
) -> Result<BlockingHttpTransport, HandlerError> {
    let pin_store = PinStore::default_path()
        .ok_or_else(|| HandlerError::config("cannot determine home directory"))?;
    let mut transport = BlockingHttpTransport::new(HttpTransportConfig {
        insecure_tls: box_config.insecure_tls,
        allow_http_fallback: box_config.allow_http_fallback,
        timeout: box_config.timeout(),
        ..HttpTransportConfig::new(origin.clone(), PinStore::new(pin_store))
    })
    .map_err(|error| match error {
        HttpTransportError::UnknownHost(cause) => HandlerError {
            hint: Some("Run: symfritz detect".to_owned()),
            ..HandlerError::operation(format!(
                "cannot find the box {:?}: {cause}",
                box_config.host
            ))
        },
        error => {
            HandlerError::from_operation(&format!("failed to create {purpose} transport"), error)
        }
    })?;
    // Share the signal handler's flag with every dispatch, so neither a
    // pending Digest challenge nor the SID login can turn into an
    // authenticated retry after cancellation.
    transport.set_cancellation(std::sync::Arc::new(|| {
        CANCEL_REQUESTED.load(Ordering::SeqCst)
    }));
    Ok(transport)
}

fn make_tr064(
    box_config: &BoxConfig,
    password: &str,
) -> Result<Tr064Client<BlockingHttpTransport, RandomCnonce>, HandlerError> {
    let origin = origin_url(box_config, true)?;
    Ok(Tr064Client::new(
        make_transport(box_config, &origin, "TR-064")?,
        RandomCnonce,
        origin.as_str(),
        &box_config.user,
        password,
    ))
}

fn make_web(
    box_config: &BoxConfig,
    password: &str,
) -> Result<AhaClient<BlockingHttpTransport, SystemClock>, HandlerError> {
    let origin = origin_url(box_config, false)?;
    Ok(AhaClient::new(
        make_transport(box_config, &origin, "web")?,
        SystemClock,
        origin.as_str(),
        &box_config.user,
        password,
    ))
}

fn origin_url(box_config: &BoxConfig, tr064: bool) -> Result<Url, HandlerError> {
    let mut host = box_config.host.trim().trim_end_matches('/').to_owned();
    host = host
        .strip_prefix("http://")
        .or_else(|| host.strip_prefix("https://"))
        .unwrap_or(&host)
        .to_owned();
    let (host, explicit_port) = match host.rsplit_once(':') {
        Some((host, port))
            if (!host.contains(':') || (host.starts_with('[') && host.ends_with(']')))
                && port.parse::<u16>().is_ok() =>
        {
            (host.to_owned(), port.parse::<u16>().ok())
        }
        _ => (host, None),
    };
    let (scheme, default_port) = if box_config.use_tls {
        if tr064 {
            ("https", 49443)
        } else {
            ("https", 443)
        }
    } else if tr064 {
        ("http", 49000)
    } else {
        ("http", 80)
    };
    let host = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host
    };
    let port = explicit_port.unwrap_or(default_port);
    Url::parse(&format!("{scheme}://{host}:{port}"))
        .map_err(|error| HandlerError::config(format!("invalid configured box origin: {error}")))
}

fn config_error(error: ConfigError) -> HandlerError {
    HandlerError::config(error.to_string())
}
fn secret_error(error: SecretError) -> HandlerError {
    HandlerError::config(format!("could not resolve password: {error}"))
}

fn or_dash(value: &str) -> &str {
    if value.trim().is_empty() {
        "—"
    } else {
        value
    }
}
fn dash_if(value: &str) -> &str {
    or_dash(value)
}
fn truncate(value: &str, max: usize) -> String {
    let mut chars = value.chars();
    let truncated: String = chars.by_ref().take(max).collect();
    if chars.next().is_none() {
        value.to_owned()
    } else if max <= 1 {
        truncated
    } else {
        let prefix: String = value.chars().take(max - 1).collect();
        format!("{prefix}…")
    }
}
/// The box answers a few line values without a login. Say so, or a rejected
/// password looks like a line without data.
fn reduced_dataset_note(reduced: bool) -> &'static str {
    if reduced {
        " (login rejected, public values only; run: symfritz auth login)"
    } else {
        ""
    }
}

/// Formats the tenths of a decibel that the box reports.
fn format_tenths_db(value: i64) -> String {
    if value == 0 {
        "—".to_owned()
    } else {
        format!("{} dB", value as f64 / 10.0)
    }
}

fn format_bit_rate(value: i64) -> String {
    if value == 0 {
        "—".to_owned()
    } else if value >= 1_000_000 {
        format!("{:.2} Mbit/s", value as f64 / 1_000_000.0)
    } else if value >= 1_000 {
        format!("{:.2} kbit/s", value as f64 / 1_000.0)
    } else {
        format!("{value} bit/s")
    }
}
fn format_speed(value: f64) -> String {
    if value == 0.0 {
        "—".to_owned()
    } else if value >= 1_000_000.0 {
        format!("{:.2} Mbit/s", value / 1_000_000.0)
    } else if value >= 1_000.0 {
        format!("{:.2} kbit/s", value / 1_000.0)
    } else {
        format!("{value:.0} bit/s")
    }
}
fn duration_text(value: i64) -> String {
    if value <= 0 {
        return "—".to_owned();
    }
    let total = (value + 500_000_000) / 1_000_000_000;
    if total >= 60 {
        format!("{}m{}s", total / 60, total % 60)
    } else {
        format!("{total}s")
    }
}
fn call_type_text(value: i32) -> &'static str {
    match value {
        symfritz_tr064::CALL_INCOMING | symfritz_tr064::CALL_ACTIVE_INCOMING => "incoming",
        symfritz_tr064::CALL_MISSED => "missed",
        symfritz_tr064::CALL_OUTGOING | symfritz_tr064::CALL_ACTIVE_OUTGOING => "outgoing",
        symfritz_tr064::CALL_REJECTED => "rejected",
        _ => "unknown",
    }
}
fn log_time_text(value: &str) -> String {
    let parts: Vec<_> = value.split(['T', '-', ':', 'Z']).collect();
    if parts.len() >= 6 {
        format!(
            "{}.{}.{} {}:{}:{}",
            parts[2],
            parts[1],
            parts[0].get(2..).unwrap_or(parts[0]),
            parts[3],
            parts[4],
            parts[5]
        )
    } else {
        "—".to_owned()
    }
}

fn print_traffic(stats: &TrafficData) {
    println!(
        "WAN Traffic Statistics{}:",
        reduced_dataset_note(stats.is_reduced_dataset)
    );
    println!("┌─ Downstream ────────────────────────────────────────┐");
    print_traffic_category("Internet", &stats.downstream_internet);
    print_traffic_category("Media", &stats.downstream_media);
    print_traffic_category("Guest", &stats.downstream_guest);
    println!("├─ Upstream ───────────────────────────────────────────┤");
    print_traffic_category("Realtime", &stats.upstream_realtime);
    print_traffic_category("High Priority", &stats.upstream_high_priority);
    print_traffic_category("Default", &stats.upstream_default_priority);
    print_traffic_category("Low Priority", &stats.upstream_low_priority);
    print_traffic_category("Guest", &stats.upstream_guest);
    println!("└──────────────────────────────────────────────────────┘");
}
fn print_traffic_category(name: &str, values: &[f64]) {
    let value = values.first().copied().unwrap_or_default();
    println!("│  {name:<50} {:>12} │", format_speed(value));
}

#[cfg(test)]
mod tests {
    use super::{
        ErrorDetails, ErrorOutput, HandlerError, duration_text, format_bit_rate, format_speed,
        service_by_shortcut, truncate,
    };

    #[test]
    fn ports_named_by_the_user_must_be_open_on_the_router_too() {
        let strict = |ports| {
            let probes = super::custom_probes(ports, true);
            assert!(!probes.is_empty());
            probes.iter().all(|probe| !probe.optional)
        };
        assert!(strict(vec![8443]));
        assert!(!strict(vec![]));
    }

    #[test]
    fn calls_show_the_other_end_and_never_the_own_line() {
        let own = "SIP: 98765";
        for (call_type, caller, called, name, expected) in [
            (3, own, "0221999888", "", ("0221999888", "0221999888")),
            (11, own, "0221999888", "Max", ("Max", "0221999888")),
            (1, "0301234567", own, "Eva", ("Eva", "0301234567")),
            (9, "0301234567", own, "", ("0301234567", "0301234567")),
            // The caller withheld the number.
            (2, "", own, "", ("—", "—")),
        ] {
            let call = symfritz_tr064::Call {
                call_type,
                caller_number: caller.to_owned(),
                called_number: called.to_owned(),
                name: name.to_owned(),
                ..Default::default()
            };
            let call = super::CallOutput::from(&call);
            assert_eq!(call.other_party(), expected, "type {call_type}");
            assert_ne!(super::call_type_text(call_type), "unknown");
        }
    }

    #[test]
    fn only_the_configured_router_may_see_the_login() {
        use std::net::IpAddr;

        struct Network {
            dns: Vec<IpAddr>,
            gateway: IpAddr,
            boxes: Vec<IpAddr>,
        }
        impl super::DetectionRuntime for Network {
            fn resolve(&mut self, _: &str) -> Vec<IpAddr> {
                self.dns.clone()
            }
            fn gateway(&mut self) -> Option<IpAddr> {
                Some(self.gateway)
            }
            fn probe(&mut self, ip: IpAddr, _: u16) -> bool {
                self.boxes.contains(&ip)
            }
        }

        let own: IpAddr = "192.168.178.1".parse().unwrap();
        let foreign: IpAddr = "10.0.0.1".parse().unwrap();
        for (dns, boxes, expected) in [
            (vec![own], vec![own, foreign], (own, true)),
            (vec![own], vec![foreign], (foreign, false)),
            (vec![], vec![foreign], (foreign, false)),
        ] {
            let mut network = Network {
                dns,
                gateway: foreign,
                boxes,
            };
            let (router, configured) = super::find_router(&mut network, "fritz.box").unwrap();
            assert_eq!((router, configured), (expected.0.to_string(), expected.1));
        }
    }

    #[test]
    fn detection_accepts_a_description_longer_than_it_reads() {
        use super::DetectionRuntime;
        use std::io::{Read, Write};

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            for status in ["200 OK", "404 Not Found"] {
                let (mut stream, _) = listener.accept().unwrap();
                assert!(stream.read(&mut [0; 1024]).unwrap() > 0);
                let body = format!(
                    "<root xmlns=\"urn:dslforum-org:device-1-0\">{}</root>",
                    " ".repeat(20_000)
                );
                // The probe hangs up as soon as it has read enough.
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
            }
        });
        let mut runtime = super::SystemDetectionRuntime;
        assert!(runtime.probe(address.ip(), address.port()));
        assert!(!runtime.probe(address.ip(), address.port()));
        server.join().unwrap();
    }

    #[test]
    fn mcp_server_starts_without_credentials_and_retries_connect() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        static ATTEMPTS: AtomicUsize = AtomicUsize::new(0);
        fn locked_vault() -> Result<super::FritzMcpCapabilities, HandlerError> {
            ATTEMPTS.fetch_add(1, Ordering::SeqCst);
            Err(HandlerError::config(
                "could not resolve password: helper session locked",
            ))
        }

        let input = [
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}"#,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"status","arguments":{}}}"#,
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"mesh","arguments":{}}}"#,
        ]
        .join("\n")
            + "\n";
        let mut output = Vec::new();
        symfritz_mcp::Server::new("symfritz", "test", super::LazyFritzMcp::new(locked_vault))
            .serve_io(std::io::Cursor::new(input), &mut output)
            .unwrap();
        let responses: Vec<serde_json::Value> = String::from_utf8(output)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(responses.len(), 4);
        assert!(responses[0]["result"]["serverInfo"].is_object());
        assert!(
            !responses[1]["result"]["tools"]
                .as_array()
                .unwrap()
                .is_empty()
        );
        for response in &responses[2..] {
            assert_eq!(response["result"]["isError"], true);
            let text = response["result"]["content"][0]["text"].as_str().unwrap();
            assert!(text.contains("symvault unlock"), "{text}");
            assert!(text.contains("SYMFRITZ_PASSWORD"), "{text}");
        }
        assert_eq!(ATTEMPTS.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn every_mcp_tool_returns_a_tool_error_without_credentials() {
        use symfritz_mcp::Capabilities;

        fn locked_vault() -> Result<super::FritzMcpCapabilities, HandlerError> {
            Err(HandlerError::config(
                "could not resolve password: helper session locked",
            ))
        }

        let mut lazy = super::LazyFritzMcp::new(locked_vault);
        let results = [
            lazy.firmware_status(),
            lazy.firmware_check(),
            lazy.firmware_install(true),
            lazy.status(),
            lazy.host_list(true),
            lazy.host_get(Some("nas"), None, None),
            lazy.diagnose("nas", &[22]),
            lazy.mesh(),
            lazy.port_forwards(),
            lazy.wlan_clients(),
            lazy.wake_on_lan(None, Some("00:11:22:33:44:55")),
            lazy.home_list(),
            lazy.home_switch("12345 6789012", true),
        ];
        for result in results {
            let error = result.unwrap_err();
            assert!(error.contains("symvault unlock"), "{error}");
            assert!(error.contains("SYMFRITZ_PASSWORD"), "{error}");
        }
    }

    #[test]
    fn a_typed_password_keeps_its_spaces() {
        assert_eq!(super::typed_text(" pass word \r\n", true), " pass word ");
        assert_eq!(super::typed_text(" admin \n", false), "admin");
    }

    #[test]
    fn an_unknown_action_leads_to_the_list_of_actions() {
        let hint = super::unsupported_hint("DeviceInfo", "GetTime");
        assert!(hint.ends_with("symfritz services DeviceInfo"), "{hint}");
        assert!(!hint.contains("WAN"), "{hint}");
        let hint = super::unsupported_hint("WANPPPConnection", "GetInfo");
        assert!(hint.contains("the other WAN service, wanip."), "{hint}");
    }

    #[test]
    fn a_changed_certificate_names_the_command_that_accepts_it() {
        let failure = "status failed: request to https://fritz.box:49443/upnp failed: completing TLS handshake: certificate pin mismatch for fritz.box";
        let error = HandlerError::operation(failure);
        let hint = error.extra_hint().unwrap();
        assert!(
            hint.ends_with("symfritz auth trust --reset fritz.box"),
            "{hint}"
        );
        assert!(super::is_rejection(failure));
    }

    #[test]
    fn mcp_connects_again_only_after_a_rejection() {
        let rejected = symfritz_tr064::ClientError::SoapFault {
            service: String::new(),
            action: String::new(),
            status: 401,
            code: 0,
            description: String::new(),
        };
        assert!(super::is_rejection(&format!("status: {rejected}")));
        let rejected = symfritz_aha::ClientError::InvalidCredentials;
        assert!(super::is_rejection(&format!("home_list: {rejected}")));
        assert!(!super::is_rejection("host_get: no host named \"nas\""));
    }

    #[test]
    fn mcp_connect_error_appends_handler_hint_for_other_failures() {
        let message = super::mcp_connect_error(HandlerError::auth("no password configured"));
        assert_eq!(message, "no password configured. Run: symfritz auth login");
        let message = super::mcp_connect_error(HandlerError::auth(
            "no password configured (run 'symfritz auth login')",
        ));
        assert_eq!(
            message,
            "no password configured (run 'symfritz auth login')"
        );
        let message = super::mcp_connect_error(HandlerError::config("bad host"));
        assert_eq!(message, "bad host");
    }

    #[test]
    fn formatting_matches_go_boundaries() {
        assert_eq!(format_speed(0.0), "—");
        assert_eq!(format_speed(1_234.0), "1.23 kbit/s");
        assert_eq!(format_speed(1_234_567.0), "1.23 Mbit/s");
        assert_eq!(format_bit_rate(1_234), "1.23 kbit/s");
        assert_eq!(duration_text(1_500_000_000), "2s");
        assert_eq!(duration_text(90_000_000_000), "1m30s");
    }

    #[test]
    fn truncation_is_utf8_safe() {
        assert_eq!(truncate("äbcdef", 4), "äbc…");
        assert_eq!(truncate("abc", 4), "abc");
    }

    #[test]
    fn raw_call_shortcuts_are_case_insensitive_and_complete() {
        for shortcut in [
            "deviceinfo",
            "wanip",
            "wanppp",
            "wancommon",
            "hosts",
            "wlan1",
        ] {
            assert!(service_by_shortcut(shortcut).is_some());
            assert!(service_by_shortcut(&shortcut.to_ascii_uppercase()).is_some());
        }
        assert!(service_by_shortcut("unknown").is_none());
    }

    #[test]
    fn structured_errors_are_machine_readable() {
        let error = HandlerError::auth("invalid credential: credential rejected by box");
        let value = serde_json::to_value(ErrorOutput {
            error: ErrorDetails {
                kind: error.kind,
                service: &error.service,
                action: &error.action,
                raw: &error.raw,
                message: &error.message,
            },
        })
        .unwrap();
        assert_eq!(value["error"]["kind"], "auth");
        assert_eq!(
            value["error"]["message"],
            "invalid credential: credential rejected by box"
        );
        assert_eq!(value["error"].get("service"), None);
        assert_eq!(value["error"].get("action"), None);
        assert!(serde_json::to_string(&value).unwrap().starts_with('{'));
    }
}

fn execute_diagnose(args: DiagnoseArgs, format: OutputFormat) -> Result<(), HandlerError> {
    match args.command {
        Some(DiagnoseSubcommand::Router(router)) => execute_diagnose_router(router.ports, format),
        None => {
            let reference = args.host.ok_or_else(|| {
                HandlerError::config("diagnose requires a host or the router subcommand")
            })?;
            let mut client = connect_tr064()?;
            let diagnosis = client.diagnose(
                &reference,
                symfritz_tr064::DiagnoseOptions {
                    ports: custom_probes(args.ports, false),
                    dial_timeout_ms: 2_000,
                },
            );
            render_diagnosis(
                &diagnosis,
                format,
                &format!("Diagnose {}", diagnosis.reference),
            )?;
            if diagnosis.ok {
                Ok(())
            } else {
                Err(HandlerError::operation("host not fully reachable"))
            }
        }
    }
}

fn execute_diagnose_router(ports: Vec<u16>, format: OutputFormat) -> Result<(), HandlerError> {
    let config = load_config().map_err(config_error)?;
    let (router_host, configured) = match std::env::var("SYMFRITZ_HOST") {
        Ok(value) if !value.is_empty() => (value, true),
        _ => {
            let origin = origin_url(&config.box_config, true)?;
            let host = origin.host_str().unwrap_or_default();
            find_router(&mut SystemDetectionRuntime, host.trim_matches(['[', ']']))?
        }
    };
    let options = symfritz_tr064::DiagnoseOptions {
        ports: if ports.is_empty() {
            router_probes()
        } else {
            custom_probes(ports, true)
        },
        dial_timeout_ms: 2_000,
    };
    let diagnosis = if configured {
        let password = resolve(&SecretOptions::from(&config.box_config))
            .map_err(secret_error)?
            .password;
        // Connects by the configured name, so its certificate pin applies.
        make_tr064(&config.box_config, &password)?.diagnose(&router_host, options)
    } else {
        symfritz_tr064::diagnose_without_login(
            &router_host,
            &options,
            &format!(
                "login withheld: not the configured box; if it is yours, set SYMFRITZ_HOST={router_host}"
            ),
        )
    };
    render_diagnosis(
        &diagnosis,
        format,
        &format!("Diagnose router  →  {router_host}"),
    )?;
    if diagnosis.ok {
        Ok(())
    } else {
        Err(HandlerError::operation("router not fully reachable"))
    }
}

fn render_diagnosis(
    diagnosis: &Diagnosis,
    format: OutputFormat,
    title: &str,
) -> Result<(), HandlerError> {
    if format != OutputFormat::Text {
        print_structured(diagnosis, format)?;
    } else {
        println!("{title}");
        for check in &diagnosis.checks {
            println!(
                "  {} {:<26} {}",
                check_glyph(check.status),
                check.name,
                check.detail
            );
        }
        println!();
        println!(
            "Result: {}",
            if diagnosis.ok {
                "reachable (no failed checks)"
            } else {
                "problems detected"
            }
        );
    }
    Ok(())
}

fn check_glyph(status: symfritz_tr064::CheckStatus) -> &'static str {
    match status {
        symfritz_tr064::CheckStatus::Ok => "✓",
        symfritz_tr064::CheckStatus::Fail => "✗",
        symfritz_tr064::CheckStatus::Warn => "!",
        symfritz_tr064::CheckStatus::Skip => "·",
    }
}

fn custom_probes(ports: Vec<u16>, router: bool) -> Vec<symfritz_tr064::PortProbe> {
    if ports.is_empty() {
        return if router { router_probes() } else { Vec::new() };
    }
    ports
        .into_iter()
        .map(|port| symfritz_tr064::PortProbe {
            port,
            label: String::from("custom"),
            probe_type: String::from("tcp"),
            optional: false,
        })
        .collect()
}

fn router_probes() -> Vec<symfritz_tr064::PortProbe> {
    [
        (49_000, "TR-064 HTTP"),
        (49_443, "TR-064 HTTPS"),
        (80, "web UI HTTP"),
        (443, "web UI HTTPS"),
    ]
    .into_iter()
    .map(|(port, label)| symfritz_tr064::PortProbe {
        port,
        label: label.to_owned(),
        probe_type: String::from("tcp"),
        optional: true,
    })
    .collect()
}

trait DetectionRuntime {
    fn resolve(&mut self, host: &str) -> Vec<IpAddr>;
    fn gateway(&mut self) -> Option<IpAddr>;
    fn probe(&mut self, ip: IpAddr, port: u16) -> bool;
}

struct SystemDetectionRuntime;

impl DetectionRuntime for SystemDetectionRuntime {
    fn resolve(&mut self, host: &str) -> Vec<IpAddr> {
        if let Ok(ip) = host.parse() {
            return vec![ip];
        }
        (host, 0)
            .to_socket_addrs()
            .map(|addresses| addresses.map(|address| address.ip()).collect())
            .unwrap_or_default()
    }
    fn gateway(&mut self) -> Option<IpAddr> {
        let output = if cfg!(target_os = "macos") {
            ProcessCommand::new("route")
                .args(["-n", "get", "default"])
                .output()
                .ok()
        } else {
            ProcessCommand::new("ip")
                .args(["route", "show", "default"])
                .output()
                .ok()
        }?;
        let text = String::from_utf8_lossy(&output.stdout);
        if cfg!(target_os = "macos") {
            text.lines().find_map(|line| {
                line.trim()
                    .strip_prefix("gateway:")
                    .and_then(|value| value.trim().parse().ok())
            })
        } else {
            symfritz_tr064::parse_linux_default_gateway(&text)
        }
    }
    fn probe(&mut self, ip: IpAddr, port: u16) -> bool {
        let scheme = if port == 49_443 { "https" } else { "http" };
        let Ok(origin) = Url::parse(&format!("{scheme}://{}", SocketAddr::new(ip, port))) else {
            return false;
        };
        // The probe sends no login, so it takes any certificate and pins none.
        let config = HttpTransportConfig {
            insecure_tls: true,
            timeout: Duration::from_secs(3),
            ..HttpTransportConfig::new(origin.clone(), PinStore::new(""))
        };
        BlockingHttpTransport::new(config)
            .is_ok_and(|mut transport| symfritz_tr064::probe_tr064(&mut transport, &origin))
    }
}

/// Finds the router to diagnose and tells whether it is the configured one.
/// Discovery also accepts whatever answers at the default gateway, and that
/// device must not see the login.
fn find_router<R: DetectionRuntime>(
    runtime: &mut R,
    configured_host: &str,
) -> Result<(String, bool), HandlerError> {
    let router = discover_box_with(runtime, configured_host)?;
    let configured = runtime
        .resolve(configured_host)
        .iter()
        .any(|ip| ip.to_string() == router);
    Ok((router, configured))
}

fn discover_box_with<R: DetectionRuntime>(
    runtime: &mut R,
    configured_host: &str,
) -> Result<String, HandlerError> {
    if !configured_host.is_empty() {
        for ip in runtime.resolve(configured_host) {
            if symfritz_tr064::is_private_ip(ip)
                && (runtime.probe(ip, 49_000) || runtime.probe(ip, 49_443))
            {
                return Ok(ip.to_string());
            }
        }
    }
    let gateway = runtime.gateway();
    if let Some(ip) = gateway
        && (runtime.probe(ip, 49_000) || runtime.probe(ip, 49_443))
    {
        return Ok(ip.to_string());
    }
    for candidate in [
        "192.168.178.1",
        "192.168.1.1",
        "192.168.0.1",
        "192.168.188.1",
    ] {
        let ip: IpAddr = candidate.parse().expect("static discovery candidate");
        if Some(ip) != gateway && (runtime.probe(ip, 49_000) || runtime.probe(ip, 49_443)) {
            return Ok(candidate.to_owned());
        }
    }
    let hint = gateway.map_or_else(String::new, |ip| {
        format!(" or set SYMFRITZ_HOST={ip} (your default gateway)")
    });
    Err(HandlerError::operation(format!(
        "discover: could not find a FRITZ!Box on the local network; connect to its network{hint}"
    )))
}

#[derive(Serialize)]
struct DetectOutput {
    host: String,
    ip: String,
    ready: bool,
}

fn execute_detect(format: OutputFormat) -> Result<(), HandlerError> {
    let config = match load_config() {
        Ok(config) => config,
        Err(error) => {
            eprintln!("warning: config error: {error}");
            Config::default()
        }
    };
    let configured_host = config.box_config.host;
    let ip = discover_box_with(&mut SystemDetectionRuntime, &configured_host)?;
    if format != OutputFormat::Text {
        let payload = DetectOutput {
            host: configured_host,
            ip,
            ready: true,
        };
        print_structured(&payload, format)?;
    } else {
        println!("Detected FRITZ!Box at: {ip}");
        if ip != configured_host {
            println!("Configured host: {configured_host}");
            println!();
            println!("Suggested config snippet:");
            println!("  [box]");
            println!("  host = \"{ip}\"");
        }
        println!();
        println!("Verifying connection... ok");
    }
    Ok(())
}

fn execute_mesh(format: OutputFormat) -> Result<(), HandlerError> {
    let (config, password) = load_connection()?;
    let mut tr064 = make_tr064(&config.box_config, &password)?;
    let mut web = make_web(&config.box_config, &password)?;
    let topology = web
        .mesh_topology(&mut tr064)
        .map_err(|error| HandlerError::from_operation("mesh failed", error))?;
    if format != OutputFormat::Text {
        print_structured(&topology, format)?;
        return Ok(());
    }
    for node in &topology.nodes {
        let role = if node.mesh_role.is_empty() {
            "client"
        } else {
            &node.mesh_role
        };
        println!(
            "● {}  [{}{}]",
            or_dash(&node.device_name),
            role,
            model_suffix(&node.device_model)
        );
        for interface in &node.node_interfaces {
            for link in &interface.node_links {
                if link.state.is_empty() {
                    continue;
                }
                let mut peer = topology.node_name(&link.node_2);
                if peer == node.device_name || peer == link.node_2 {
                    peer = topology.node_name(&link.node_1);
                }
                println!(
                    "    {:<5} {:<9} → {:<20} {}",
                    interface.interface_type,
                    link.state,
                    peer,
                    mesh_data_rate(link)
                );
            }
        }
    }
    Ok(())
}
fn mesh_data_rate(link: &symfritz_tr064::MeshLink) -> String {
    if link.cur_data_rate_rx == 0 && link.cur_data_rate_tx == 0 {
        String::new()
    } else {
        format!(
            "({}/{}) Mbit/s",
            link.cur_data_rate_rx, link.cur_data_rate_tx
        )
    }
}
fn model_suffix(model: &str) -> String {
    if model.trim().is_empty() {
        String::new()
    } else {
        format!(" {model}")
    }
}

fn execute_home(command: HomeCommand, format: OutputFormat) -> Result<(), HandlerError> {
    match command {
        HomeCommand::List(args) => execute_home_list(args, format),
        HomeCommand::Switch(args) => execute_home_switch(args, format),
        HomeCommand::Temp(args) => execute_home_temp(args, format),
    }
}

fn execute_home_switch(args: HomeSwitchArgs, format: OutputFormat) -> Result<(), HandlerError> {
    let state = match args.state.to_ascii_lowercase().as_str() {
        "on" => true,
        "off" => false,
        _ => return Err(HandlerError::config("state must be on or off")),
    };
    let (config, password) = load_connection()?;
    if args.tr064 {
        let mut client = make_tr064(&config.box_config, &password)?;
        client
            .homeauto_switch(&args.ain, state)
            .map_err(|error| HandlerError::from_client("switch failed", &error))?;
    } else {
        let mut client = make_web(&config.box_config, &password)?;
        if state {
            client
                .switch_on(&args.ain)
                .map_err(|error| HandlerError::from_aha("switch failed", &error))?;
        } else {
            client
                .switch_off(&args.ain)
                .map_err(|error| HandlerError::from_aha("switch failed", &error))?;
        }
    }
    let state_text = if state { "on" } else { "off" };
    if format != OutputFormat::Text {
        let payload = HomeSwitchOutput {
            ok: true,
            action: "home_switch",
            ain: &args.ain,
            state: state_text,
        };
        print_structured(&payload, format)?;
    } else {
        println!("OK: {} -> {}", args.ain, state_text);
    }
    Ok(())
}

fn execute_home_temp(args: HomeTempArgs, format: OutputFormat) -> Result<(), HandlerError> {
    let value = match args.temperature.to_ascii_lowercase().as_str() {
        "on" => 254.0,
        "off" => 253.0,
        // The box takes half degrees, and its codes for on and off lie above
        // this range, so a typo such as 127 would heat without end.
        _ => match args.temperature.parse::<f64>() {
            Ok(value) if (8.0..=28.0).contains(&value) => value,
            Ok(value) if value.is_finite() => {
                return Err(HandlerError::config(
                    "temperature must be between 8 and 28 °C",
                ));
            }
            _ => {
                return Err(HandlerError::config(
                    "temperature must be 'on', 'off', or a number (e.g. 20.5)",
                ));
            }
        },
    };
    let (config, password) = load_connection()?;
    let mut client = make_web(&config.box_config, &password)?;
    client
        .set_hkr_temp(&args.ain, value)
        .map_err(|error| HandlerError::from_aha("set temp failed", &error))?;
    if format != OutputFormat::Text {
        let payload = HomeTempOutput {
            ok: true,
            action: "home_temp",
            ain: &args.ain,
            temperature: &args.temperature,
        };
        print_structured(&payload, format)?;
    } else {
        println!("OK: {} -> {}", args.ain, args.temperature);
    }
    Ok(())
}
fn execute_home_list(args: HomeListArgs, format: OutputFormat) -> Result<(), HandlerError> {
    let (config, password) = load_connection()?;
    if args.tr064 {
        let mut client = make_tr064(&config.box_config, &password)?;
        let devices = client
            .homeauto_devices()
            .map_err(|error| HandlerError::from_client("device list failed", &error))?;
        if format != OutputFormat::Text {
            let values: Vec<_> = devices.iter().map(HomeautoOutput::from).collect();
            print_structured(&values, format)?;
        } else if devices.is_empty() {
            println!("No TR-064 smart-home devices found.");
        } else {
            println!(
                "{:<16}  {:<24}  {:<16}  VERSION",
                "AIN", "PRODUCT NAME", "MANUFACTURER"
            );
            for device in devices {
                println!(
                    "{:<16}  {:<24}  {:<16}  {}",
                    device.ain,
                    truncate(&device.product_name, 24),
                    truncate(&device.manufacturer, 16),
                    device.firmware_version
                );
            }
        }
        return Ok(());
    }
    let mut web = make_web(&config.box_config, &password)?;
    let list = web
        .device_list()
        .map_err(|error| HandlerError::from_aha("device list failed", &error))?;
    let devices = list.devices;
    let groups = list.groups;
    if format != OutputFormat::Text {
        let payload = AhaCombinedOutput {
            devices: devices.iter().map(AhaDeviceOutput::from).collect(),
            groups: groups.iter().map(AhaGroupOutput::from).collect(),
        };
        print_structured(&payload, format)?;
        return Ok(());
    }
    if devices.is_empty() && groups.is_empty() {
        println!("No DECT smart-home actors found.");
        return Ok(());
    }
    if !devices.is_empty() {
        println!("Devices:");
        println!(
            "{:<16}  {:<20}  {:<8}  {:<8}  INFO",
            "AIN", "NAME", "STATE", "PRESENT"
        );
        for device in &devices {
            let state = match device.switch.state.as_str() {
                "1" => "on",
                "0" => "off",
                _ => "n/a",
            };
            let present = if device.present == 1 {
                "online"
            } else {
                "offline"
            };
            let mut extra = Vec::new();
            if !device.hkr.tsoll.is_empty() {
                extra.push(format!(
                    "temp: {}°C (target {}°C)",
                    parse_hkr_temp(&device.hkr.tist),
                    parse_hkr_temp(&device.hkr.tsoll)
                ));
                if !device.hkr.battery.is_empty() {
                    extra.push(format!("bat: {}%", device.hkr.battery));
                }
                if device.hkr.windowopenactiv == "1" {
                    extra.push(String::from("window: open"));
                }
                if device.hkr.errorcode != "0" && !device.hkr.errorcode.is_empty() {
                    extra.push(
                        symfritz_aha::hkr_error_description(&device.hkr.errorcode)
                            .unwrap_or("unknown error")
                            .to_owned(),
                    );
                }
            }
            if !device.powermeter.power.is_empty() {
                let power = device.powermeter.power.parse::<f64>().unwrap_or(0.0) / 1000.0;
                let energy = device.powermeter.energy.parse::<f64>().unwrap_or(0.0);
                extra.push(format!("power: {power:.2}W (total {energy:.1}Wh)"));
            }
            let info = if extra.is_empty() {
                String::new()
            } else {
                format!("({})", extra.join(", "))
            };
            println!(
                "{:<16}  {:<20}  {:<8}  {:<8}  {}",
                device.identifier,
                truncate(&device.name, 20),
                state,
                present,
                info
            );
        }
    }
    if !groups.is_empty() {
        println!();
        println!("Groups:");
        println!("{:<16}  {:<20}  MEMBERS", "AIN", "NAME");
        for group in groups {
            println!(
                "{:<16}  {:<20}  {}",
                group.identifier,
                truncate(&group.name, 20),
                group.members.join(", ")
            );
        }
    }
    Ok(())
}
fn parse_hkr_temp(value: &str) -> String {
    let Ok(value) = value.parse::<i32>() else {
        return String::from("—");
    };
    match value {
        254 => String::from("ON"),
        253 => String::from("OFF"),
        value => format!("{:.1}", value as f64 / 2.0),
    }
}

#[derive(Serialize)]
struct HomeautoOutput<'a> {
    #[serde(rename = "AIN")]
    ain: &'a str,
    #[serde(rename = "FunctionBitMask")]
    function_bit_mask: i32,
    #[serde(rename = "Manufacturer")]
    manufacturer: &'a str,
    #[serde(rename = "ProductName")]
    product_name: &'a str,
    #[serde(rename = "FirmwareVersion")]
    firmware_version: &'a str,
}
impl<'a> From<&'a symfritz_tr064::HomeautoDevice> for HomeautoOutput<'a> {
    fn from(value: &'a symfritz_tr064::HomeautoDevice) -> Self {
        Self {
            ain: &value.ain,
            function_bit_mask: value.function_bit_mask,
            manufacturer: &value.manufacturer,
            product_name: &value.product_name,
            firmware_version: &value.firmware_version,
        }
    }
}

#[derive(Serialize)]
struct AhaCombinedOutput {
    devices: Vec<AhaDeviceOutput>,
    groups: Vec<AhaGroupOutput>,
}
#[derive(Serialize)]
struct AhaDeviceOutput {
    #[serde(rename = "Identifier")]
    identifier: String,
    #[serde(rename = "ID")]
    id: String,
    #[serde(rename = "Name")]
    name: String,
    #[serde(rename = "Present")]
    present: i32,
    #[serde(rename = "Switch")]
    switch: AhaSwitchOutput,
    #[serde(rename = "Temperature")]
    temperature: AhaTemperatureOutput,
    #[serde(rename = "Hkr")]
    hkr: AhaHkrOutput,
    #[serde(rename = "PowerMeter")]
    power_meter: AhaPowerOutput,
}
#[derive(Serialize)]
struct AhaSwitchOutput {
    #[serde(rename = "State")]
    state: String,
}
#[derive(Serialize)]
struct AhaTemperatureOutput {
    #[serde(rename = "Celsius")]
    celsius: String,
}
#[derive(Serialize)]
struct AhaHkrOutput {
    #[serde(rename = "Tist")]
    tist: String,
    #[serde(rename = "Tsoll")]
    tsoll: String,
    #[serde(rename = "BatteryLow")]
    battery_low: String,
    #[serde(rename = "BatteryCharge")]
    battery_charge: String,
    #[serde(rename = "WindowOpen")]
    window_open: String,
    #[serde(rename = "ErrorCode")]
    error_code: String,
    #[serde(rename = "NextChange")]
    next_change: AhaNextChangeOutput,
}
#[derive(Serialize)]
struct AhaNextChangeOutput {
    #[serde(rename = "End")]
    end: String,
    #[serde(rename = "Start")]
    start: String,
    #[serde(rename = "TChange")]
    t_change: i32,
}
#[derive(Serialize)]
struct AhaPowerOutput {
    #[serde(rename = "Power")]
    power: String,
    #[serde(rename = "Energy")]
    energy: String,
}
impl From<&AhaDevice> for AhaDeviceOutput {
    fn from(value: &AhaDevice) -> Self {
        Self {
            identifier: value.identifier.clone(),
            id: value.id.clone(),
            name: value.name.clone(),
            present: value.present,
            switch: AhaSwitchOutput {
                state: value.switch.state.clone(),
            },
            temperature: AhaTemperatureOutput {
                celsius: value.temperature.celsius.clone(),
            },
            hkr: AhaHkrOutput {
                tist: value.hkr.tist.clone(),
                tsoll: value.hkr.tsoll.clone(),
                battery_low: value.hkr.batterylow.clone(),
                battery_charge: value.hkr.battery.clone(),
                window_open: value.hkr.windowopenactiv.clone(),
                error_code: value.hkr.errorcode.clone(),
                next_change: AhaNextChangeOutput {
                    end: value.hkr.nextchange.end.clone(),
                    start: value.hkr.nextchange.start.clone(),
                    t_change: value.hkr.nextchange.tchange,
                },
            },
            power_meter: AhaPowerOutput {
                power: value.powermeter.power.clone(),
                energy: value.powermeter.energy.clone(),
            },
        }
    }
}
#[derive(Serialize)]
struct AhaGroupOutput {
    #[serde(rename = "Identifier")]
    identifier: String,
    #[serde(rename = "ID")]
    id: String,
    #[serde(rename = "Name")]
    name: String,
    #[serde(rename = "Members")]
    members: Vec<String>,
    #[serde(rename = "GroupInfo")]
    group_info: AhaGroupInfoOutput,
}
#[derive(Serialize)]
struct AhaGroupInfoOutput {
    #[serde(rename = "MasterDeviceID")]
    master_device_id: String,
    #[serde(rename = "MembersStr")]
    members_str: String,
}
impl From<&AhaGroup> for AhaGroupOutput {
    fn from(value: &AhaGroup) -> Self {
        Self {
            identifier: value.identifier.clone(),
            id: value.id.clone(),
            name: value.name.clone(),
            members: value.members.clone(),
            group_info: AhaGroupInfoOutput {
                master_device_id: value.master_device_id.clone(),
                members_str: value.members.join(","),
            },
        }
    }
}

fn execute_scrape(args: ScrapeArgs) -> Result<(), HandlerError> {
    let mut params = BTreeMap::new();
    for argument in args.arguments {
        let Some((key, value)) = argument.split_once('=') else {
            return Err(HandlerError::config(format!(
                "bad argument: argument {argument:?} is not Key=Value"
            )));
        };
        params
            .entry(key.to_owned())
            .or_insert_with(Vec::new)
            .push(value.to_owned());
    }
    let (config, password) = load_connection()?;
    let mut client = make_web(&config.box_config, &password)?;
    let raw = client
        .scrape_data_lua(&args.page, &params)
        .map_err(|error| HandlerError::operation(format!("scrape failed: {error}")))?;
    // A raw carriage return in JSON is white space between two values.
    print!("{}\n", output::escape_controls(&raw).replace('\r', ""));
    Ok(())
}

#[derive(Default, Serialize)]
struct DoctorReport {
    config_path: String,
    host: String,
    checks: Vec<DoctorCheck>,
    healthy: bool,
}
#[derive(Serialize)]
struct DoctorCheck {
    name: String,
    status: String,
    detail: String,
}
fn execute_doctor(format: OutputFormat) -> Result<(), HandlerError> {
    let config_path = std::env::var_os("HOME")
        .map(std::path::PathBuf::from)
        .map(|home| symfritz_core::config::default_config_path(&home))
        .unwrap_or_else(|| std::path::PathBuf::from(".config/symfritz/config.toml"));
    let mut report = DoctorReport {
        config_path: config_path.display().to_string(),
        healthy: true,
        ..DoctorReport::default()
    };
    let config_missing = matches!(
        std::fs::metadata(&config_path),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound
    );
    let mut add = |name: &str, status: &str, detail: String| {
        if status == "fail" {
            report.healthy = false;
        }
        report.checks.push(DoctorCheck {
            name: name.to_owned(),
            status: status.to_owned(),
            detail,
        });
    };
    match std::fs::metadata(&config_path) {
        Ok(metadata) if metadata.is_dir() => {
            add("config file", "fail", String::from("path is a directory"))
        }
        Ok(_) => add("config file", "ok", report.config_path.clone()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => add(
            "config file",
            "fail",
            String::from("not found; run 'symfritz config init'"),
        ),
        Err(error) => add(
            "config file",
            "fail",
            format!("cannot inspect configuration file: {error}"),
        ),
    }
    let mut config = match load_config() {
        Ok(config) => {
            if config_missing {
                add(
                    "config parse",
                    "skip",
                    String::from("not checked because the config file is missing"),
                );
            } else {
                add("config parse", "ok", String::from("configuration is valid"));
            }
            config
        }
        Err(error) => {
            add(
                "config parse",
                "fail",
                format!("configuration is not parseable: {error}"),
            );
            Config::default()
        }
    };
    if let Ok(host) = std::env::var("SYMFRITZ_HOST")
        && !host.is_empty()
    {
        config.box_config.host = host;
    }
    if let Ok(user) = std::env::var("SYMFRITZ_USER")
        && !user.is_empty()
    {
        config.box_config.user = user;
    }
    report.host = config.box_config.host.clone();
    let credential = match resolve(&SecretOptions::from(&config.box_config)) {
        Ok(result) if result.source != CredentialSource::None && !result.password.is_empty() => {
            add(
                "credentials",
                "ok",
                format!("resolved from {}", result.source),
            );
            Some(result.password)
        }
        Ok(_) => {
            add(
                "credentials",
                "fail",
                String::from("no credential resolved; run 'symfritz auth login'"),
            );
            None
        }
        Err(error) => {
            add(
                "credentials",
                "fail",
                format!("credential resolution failed: {error}"),
            );
            None
        }
    };
    let mut next_step = None;
    if let Some(password) = credential {
        let discovery = make_tr064(&config.box_config, &password).and_then(|mut tr064| {
            tr064.discover().map_err(|error| {
                HandlerError::from_client("TR-064 discovery request failed", &error)
            })
        });
        let session = make_web(&config.box_config, &password).and_then(|mut web| {
            web.sid().map_err(|error| {
                HandlerError::from_aha("FRITZ!Box session login failed", &error)
            })?;
            Ok(web)
        });
        next_step = match (&discovery, &session) {
            (Err(_), Ok(_)) => Some(TR064_HINT.to_owned()),
            (_, Err(error)) => Some(
                error
                    .hint
                    .clone()
                    .filter(|hint| !hint.contains("symfritz doctor"))
                    .unwrap_or_else(|| "Run: symfritz detect".to_owned()),
            ),
            _ => None,
        };
        match &discovery {
            Ok(services) => {
                add(
                    "box reachable",
                    "ok",
                    String::from("TR-064 service description responded"),
                );
                if services.is_empty() {
                    add(
                        "TR-064 enabled",
                        "fail",
                        String::from("no services advertised"),
                    );
                } else {
                    add(
                        "TR-064 enabled",
                        "ok",
                        format!("{} service(s) advertised", services.len()),
                    );
                }
            }
            Err(error) => {
                add("box reachable", "fail", error.message.clone());
                add(
                    "TR-064 enabled",
                    "fail",
                    String::from("service description unavailable"),
                );
            }
        }
        match &session {
            Ok(_) => add("session login", "ok", String::from("session established")),
            Err(error) => add("session login", "fail", error.message.clone()),
        }
        if let (Ok(_), Ok(mut web)) = (discovery, session) {
            match web.devices() {
                Ok(devices) if !devices.is_empty() => add(
                    "AHA endpoint",
                    "ok",
                    format!("{} actor(s) reachable", devices.len()),
                ),
                Ok(_) => add(
                    "AHA endpoint",
                    "skip",
                    String::from("no smart-home actors reported"),
                ),
                Err(_) => add(
                    "AHA endpoint",
                    "skip",
                    String::from("no smart-home actors configured or endpoint unavailable"),
                ),
            }
        } else {
            add(
                "AHA endpoint",
                "skip",
                String::from("requires a reachable box and successful session login"),
            );
        }
    } else {
        add(
            "box reachable",
            "skip",
            String::from("requires resolved credentials"),
        );
        add(
            "TR-064 enabled",
            "skip",
            String::from("requires a reachable box"),
        );
        add(
            "session login",
            "skip",
            String::from("requires resolved credentials"),
        );
        add(
            "AHA endpoint",
            "skip",
            String::from("requires a reachable box and successful session login"),
        );
    }
    if format == OutputFormat::Text {
        println!("symfritz doctor ({})", report.host);
        for check in &report.checks {
            let glyph = match check.status.as_str() {
                "ok" => "✓",
                "fail" => "✗",
                _ => "·",
            };
            println!("  {glyph} {:<18} {}", check.name, check.detail);
        }
        println!();
        println!(
            "Result: {}",
            if report.healthy {
                "healthy"
            } else {
                "problems detected"
            }
        );
    } else {
        print_structured(&report, format)?;
    }
    if report.healthy {
        Ok(())
    } else {
        Err(HandlerError {
            hint: next_step,
            status: true,
            ..HandlerError::operation("doctor found failing checks")
        })
    }
}

fn execute_version(args: VersionArgs, format: OutputFormat) -> Result<(), HandlerError> {
    if args.check && format != OutputFormat::Text {
        let update = match check_for_update(VERSION) {
            Ok(Some(release)) => serde_json::json!({
                "available": true,
                "version": release.tag_name,
                "url": release.html_url,
            }),
            Ok(None) => serde_json::json!({"available": false}),
            Err(error) => serde_json::json!({"error": error}),
        };
        let version = serde_json::json!({
            "tool": TOOL,
            "version": VERSION,
            "schema_version": 1,
            "update": update,
        });
        return print_structured(&version, format);
    }
    print!("{}", render_version(format, VERSION));
    if args.check {
        match check_for_update(VERSION) {
            Ok(Some(release)) => {
                println!("Update available: {}", release.tag_name);
                println!("Download: {}", release.html_url);
            }
            Ok(None) => println!("Already up to date."),
            Err(error) => eprintln!("update check failed: {error}"),
        }
    }
    Ok(())
}
#[derive(Deserialize)]
struct LatestRelease {
    tag_name: String,
    html_url: String,
    draft: bool,
    prerelease: bool,
}
fn check_for_update(current: &str) -> Result<Option<LatestRelease>, String> {
    let Some(current) = parse_stable_version(current) else {
        return Ok(None);
    };
    let tls = ureq::tls::TlsConfig::builder()
        .root_certs(ureq::tls::RootCerts::PlatformVerifier)
        .build();
    let mut response =
        ureq::get("https://api.github.com/repos/danieljustus/symaira-fritz/releases/latest")
            .config()
            .timeout_global(Some(Duration::from_secs(3)))
            .max_redirects(0)
            .http_status_as_error(false)
            .tls_config(tls)
            .build()
            .header("Accept", "application/vnd.github+json")
            .header("User-Agent", format!("symfritz-updatecheck/{VERSION}"))
            .call()
            .map_err(|error| error.to_string())?;
    if response.status() != 200 {
        return Err(format!("GitHub API returned HTTP {}", response.status()));
    }
    let body = response
        .body_mut()
        .with_config()
        .limit(1 << 20)
        .read_to_vec()
        .map_err(|error| error.to_string())?;
    let release: LatestRelease = serde_json::from_slice(&body)
        .map_err(|error| format!("decode latest release response: {error}"))?;
    if release.draft {
        return Err(String::from(
            "latest release response returned a draft release",
        ));
    }
    if release.prerelease {
        return Err(String::from(
            "latest release response returned a prerelease",
        ));
    }
    let latest = parse_stable_version(&release.tag_name).ok_or_else(|| {
        format!(
            "latest release tag {:?} is not a stable semantic version",
            release.tag_name
        )
    })?;
    if latest > current && !(current.0 == 0 && latest.0 > 0) {
        Ok(Some(release))
    } else {
        Ok(None)
    }
}
fn parse_stable_version(raw: &str) -> Option<(u64, u64, u64)> {
    let raw = raw.trim();
    if raw.is_empty() || raw.contains(['-', '+']) {
        return None;
    }
    let raw = raw.strip_prefix('v').unwrap_or(raw);
    let mut parts = raw.split('.');
    Some((
        parts.next()?.parse().ok()?,
        parts.next()?.parse().ok()?,
        parts.next()?.parse().ok()?,
    ))
}

fn execute_completion(command: CompletionCommand) -> Result<(), HandlerError> {
    let (shell, args) = match command {
        CompletionCommand::Bash(args) => (Shell::Bash, args),
        CompletionCommand::Fish(args) => (Shell::Fish, args),
        CompletionCommand::Powershell(args) => (Shell::PowerShell, args),
        CompletionCommand::Zsh(args) => (Shell::Zsh, args),
    };
    let mut root = Cli::command();
    if args.no_descriptions {
        strip_command_descriptions(&mut root);
    }
    let mut script = Vec::new();
    generate(shell, &mut root, "symfritz", &mut script);
    print!("{}", String::from_utf8_lossy(&script));
    Ok(())
}
fn strip_command_descriptions(command: &mut clap::Command) {
    *command = std::mem::take(command)
        .about(Option::<&str>::None)
        .long_about(Option::<&str>::None);
    for child in command.get_subcommands_mut() {
        strip_command_descriptions(child);
    }
}

#[cfg(test)]
mod mcp_output_tests {
    use super::*;

    fn render(value: serde_json::Value) -> String {
        symfritz_mcp::to_json(&value).unwrap()
    }

    #[test]
    fn production_backend_models_keep_go_json_names_as_compact_text() {
        let status = Status {
            model_name: "FRITZ!Box 7590".to_owned(),
            firmware_version: "7.57".to_owned(),
            external_ip: "203.0.113.1".to_owned(),
            connection_state: "Connected".to_owned(),
            uptime: "3600".to_owned(),
            update_available: String::new(),
            partial: false,
            errors: Vec::new(),
        };
        assert_eq!(
            render(mcp_status_value(&status)),
            "{\"ModelName\":\"FRITZ!Box 7590\",\"FirmwareVersion\":\"7.57\",\"ExternalIP\":\"203.0.113.1\",\"ConnectionState\":\"Connected\",\"Uptime\":\"3600\",\"UpdateAvailable\":\"\",\"Partial\":false,\"Errors\":null}"
        );

        let host = Host {
            name: "my-host".to_owned(),
            ip: "192.168.178.20".to_owned(),
            mac: "00:11:22:33:44:55".to_owned(),
            active: true,
            interface_type: "Ethernet".to_owned(),
            address_source: "DHCP".to_owned(),
            lease_time_remaining: 120,
        };
        assert_eq!(
            render(mcp_serialized(&host)),
            "{\"name\":\"my-host\",\"ip\":\"192.168.178.20\",\"mac\":\"00:11:22:33:44:55\",\"active\":true,\"interface_type\":\"Ethernet\",\"address_source\":\"DHCP\",\"lease_time_remaining\":120}"
        );

        let diagnosis = Diagnosis {
            reference: "my-host".to_owned(),
            host: Some(host),
            target: "192.168.178.20".to_owned(),
            checks: vec![symfritz_tr064::Check {
                name: "Host active".to_owned(),
                status: symfritz_tr064::CheckStatus::Ok,
                detail: String::new(),
            }],
            ok: true,
        };
        assert_eq!(
            render(mcp_serialized(&diagnosis)),
            "{\"ref\":\"my-host\",\"host\":{\"name\":\"my-host\",\"ip\":\"192.168.178.20\",\"mac\":\"00:11:22:33:44:55\",\"active\":true,\"interface_type\":\"Ethernet\",\"address_source\":\"DHCP\",\"lease_time_remaining\":120},\"target\":\"192.168.178.20\",\"checks\":[{\"name\":\"Host active\",\"status\":\"ok\"}],\"ok\":true}"
        );

        let mesh = symfritz_tr064::MeshTopology {
            schema_version: "1".to_owned(),
            nodes: Vec::new(),
        };
        assert_eq!(
            render(mcp_serialized(&mesh)),
            "{\"schema_version\":\"1\",\"nodes\":[]}"
        );
        let wlan = symfritz_tr064::WlanClient {
            radio_index: 1,
            mac: "00:11:22:33:44:55".to_owned(),
            ip: "192.168.178.20".to_owned(),
            signal: "80".to_owned(),
            speed: "866".to_owned(),
            authorized: true,
        };
        assert_eq!(
            render(mcp_serialized(&vec![wlan])),
            "[{\"radio_index\":1,\"mac\":\"00:11:22:33:44:55\",\"ip\":\"192.168.178.20\",\"signal_strength\":\"80\",\"speed\":\"866\",\"authorized\":true}]"
        );

        assert_eq!(
            render(serde_json::json!({"woke": "00:11:22:33:44:55"})),
            "{\"woke\":\"00:11:22:33:44:55\"}"
        );
        assert_eq!(
            render(serde_json::json!({"ain": "123", "on": true})),
            "{\"ain\":\"123\",\"on\":true}"
        );
    }

    #[test]
    fn aha_device_output_uses_exported_go_field_names_recursively() {
        let device = AhaDevice {
            identifier: "123".to_owned(),
            id: "dev-1".to_owned(),
            name: "Switch 1".to_owned(),
            present: 1,
            switch: symfritz_aha::Switch {
                state: "1".to_owned(),
            },
            temperature: symfritz_aha::Temperature {
                celsius: "215".to_owned(),
            },
            hkr: symfritz_aha::Hkr {
                tist: "42".to_owned(),
                tsoll: "44".to_owned(),
                batterylow: "0".to_owned(),
                battery: "90".to_owned(),
                windowopenactiv: "0".to_owned(),
                errorcode: "0".to_owned(),
                nextchange: symfritz_aha::NextChange {
                    end: "0".to_owned(),
                    start: "0".to_owned(),
                    tchange: 0,
                },
            },
            powermeter: symfritz_aha::PowerMeter {
                power: "1500".to_owned(),
                energy: "100".to_owned(),
            },
        };
        let rendered = render(serde_json::to_value(AhaDeviceOutput::from(&device)).unwrap());
        assert!(rendered.contains("\"Identifier\":\"123\""));
        assert!(rendered.contains("\"PowerMeter\":{"));
        assert!(rendered.contains("\"NextChange\":{"));
        assert!(!rendered.contains("identifier"));
        assert!(!rendered.contains("power_meter"));
    }
}

#[cfg(test)]
mod signal_tests {
    use super::{
        AuthStoreArgs, BoxConfig, CANCEL_REQUESTED, Duration, Ordering, store_credential,
        wait_for_interval,
    };
    use std::sync::Mutex;

    /// These tests share the one process-wide cancellation flag; serialize
    /// their set/assert/reset windows so they cannot observe each other.
    static CANCEL_FLAG_LOCK: Mutex<()> = Mutex::new(());

    fn lock_cancellation() -> std::sync::MutexGuard<'static, ()> {
        CANCEL_FLAG_LOCK
            .lock()
            .unwrap_or_else(|error| error.into_inner())
    }

    #[test]
    fn cancellation_cooperatively_interrupts_watch_interval() {
        let _guard = lock_cancellation();
        CANCEL_REQUESTED.store(true, Ordering::SeqCst);
        assert!(wait_for_interval(Duration::from_secs(5)));
        CANCEL_REQUESTED.store(false, Ordering::SeqCst);
    }

    /// Deterministic proof that a cancellation requested before the store
    /// refuses the operation at its boundary: the guard error appears before
    /// any Keychain/symvault backend can run (a backend failure would instead
    /// surface as `store failed: ...` or an unguarded success).
    #[test]
    fn credential_store_is_refused_when_cancellation_preceded_it() {
        let _guard = lock_cancellation();
        let args = AuthStoreArgs {
            keychain: false,
            symvault: Some("cancelled.probe.entry".to_owned()),
        };
        CANCEL_REQUESTED.store(true, Ordering::SeqCst);
        let result = store_credential(&BoxConfig::default(), "test-password", &args);
        CANCEL_REQUESTED.store(false, Ordering::SeqCst);
        let error = result.expect_err(
            "a cancellation requested before the store must refuse the credential-store operation",
        );
        assert_eq!(error.message, "operation cancelled");
        assert_eq!(error.exit_code, 130);
    }
}
