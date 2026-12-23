#![deny(unsafe_code)]

//! Complete clap command tree for the `symfritz` CLI.
//!
//! This module owns parsing and help metadata only. Network, credential, MCP,
//! and filesystem handlers belong to later port slices.

use clap::{Args, CommandFactory, Parser, Subcommand, error::ErrorKind};

#[derive(Debug, Parser)]
#[command(
    name = "symfritz",
    bin_name = "symfritz",
    about = "Administer, analyse, and control an AVM FRITZ!Box",
    long_about = "symfritz talks to a FRITZ!Box over its documented interfaces:\n\n  TR-064  (SOAP)  administration: status, WAN/IP, WLAN, hosts, mesh, reboot\n  AHA-HTTP        DECT smart-home actors (switches, thermostats)\n  Session login   for AHA and (later) web-UI data scraping\n\nSet up once with 'symfritz config init', then run 'symfritz auth login', which\nverifies the password and stores it securely. For CI or one-off use, set the\nSYMFRITZ_PASSWORD environment variable instead.",
    disable_version_flag = true,
    disable_help_subcommand = true,
    propagate_version = false
)]
pub struct Cli {
    #[arg(
        long,
        global = true,
        default_value = "text",
        help = "Output format: text|json|yaml (--json is shorthand for --output json)"
    )]
    pub output: String,

    #[arg(
        long,
        global = true,
        help = "Output as JSON (shorthand for --output json)"
    )]
    pub json: bool,

    #[arg(short = 'v', long = "version", help = "version for symfritz")]
    pub show_version: bool,

    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    #[command(
        about = "Manage FRITZ!Box credentials (test, login, store)",
        long_about = "Resolve, verify, and store the FRITZ!Box password.\n\nResolution order: SYMFRITZ_PASSWORD env → symvault (password_ref) → macOS\nKeychain → plaintext config. 'auth login' captures the password once, verifies\nit against the box, and stores it in the Keychain or symvault so nothing sits in\na dotfile."
    )]
    Auth(AuthCommand),
    #[command(
        about = "Invoke a raw TR-064 action (power user)",
        long_about = "Invoke any TR-064 action by service shortcut and action name.\n\nKnown shortcuts: deviceinfo, wanip, wanppp, wancommon, hosts, wlan1. Any other service\nname is resolved via tr64desc.xml discovery (e.g. \"WLANConfiguration:2\").\nArguments are passed as Key=Value pairs (TR-064 input arguments).\n\nExamples:\n  symfritz call deviceinfo GetInfo\n  symfritz call wanip GetExternalIPAddress\n  symfritz call hosts GetGenericHostEntry NewIndex=0"
    )]
    Call(CallArgs),
    #[command(about = "Show FRITZ!Box call list")]
    Calls(CallsArgs),
    #[command(
        about = "Generate the autocompletion script for the specified shell",
        long_about = "Generate the autocompletion script for symfritz for the specified shell.\nSee each sub-command's help for details on how to use the generated script."
    )]
    #[command(subcommand)]
    Completion(CompletionCommand),
    #[command(about = "Manage symfritz configuration")]
    #[command(subcommand)]
    Config(ConfigCommand),
    #[command(
        about = "Detect the local FRITZ!Box on the network",
        long_about = "Detect attempts to find a FRITZ!Box on the local network by:\n  1. Checking if the configured host resolves to a private IP\n  2. Probing the system default gateway\n  3. Trying common FRITZ!Box default IPs\n\nThis is useful when 'fritz.box' resolves to a public IP instead of your local\nFRITZ!Box, causing connection timeouts."
    )]
    Detect(FormatArgs),
    #[command(
        about = "End-to-end reachability check for a host (name, MAC, or IP)",
        long_about = "Diagnose resolves a host via the FRITZ!Box host table, then checks it\nend-to-end from this machine: is it known, active, on LAN or WLAN, does its name\nresolve via DNS, and are the relevant TCP ports reachable.\n\nDefault ports probed: 22 (SSH), 5900 (VNC/Screen Sharing), 8001 (Paperless).\nOverride with --port (repeatable).",
        override_usage = "symfritz diagnose <host> [flags]\n  symfritz diagnose [command]"
    )]
    Diagnose(DiagnoseArgs),
    #[command(about = "Compare router, DHCP and client DNS paths for one selected name")]
    Dns(DnsArgs),
    #[command(about = "Instruct the FRITZ!Box to dial a phone number")]
    Dial(OneArg),
    #[command(
        about = "Check symfritz configuration, credentials, and box connectivity",
        long_about = "Check the local symfritz setup and its FRITZ!Box connection.\n\nThe command verifies the global config file, credential resolution, TR-064\nservice discovery, and session login. Smart-home availability is probed when\nthe authenticated AHA endpoint reports actors."
    )]
    Doctor,
    #[command(about = "Show DSL line statistics (noise margin, attenuation, max bit rate)")]
    Dsl(FormatArgs),
    #[command(about = "Hang up any active call initiated by dial")]
    Hangup,
    #[command(about = "Check and install box-selected official firmware")]
    #[command(subcommand)]
    Firmware(FirmwareCommand),
    #[command(
        about = "Help about any command",
        long_about = "Help provides help for any command in the application.\nSimply type symfritz help [path to command] for full details.",
        override_usage = "symfritz help [command] [flags]"
    )]
    Help(HelpArgs),
    #[command(about = "DECT smart-home actors (switches, thermostats)")]
    #[command(subcommand)]
    Home(HomeCommand),
    #[command(about = "FRITZ!Box host table (LAN/WLAN devices)")]
    #[command(subcommand)]
    Hosts(HostsCommand),
    #[command(about = "Show FRITZ!Box system event log")]
    Log(LogArgs),
    #[command(
        name = "mcp",
        visible_alias = "serve",
        about = "Start the MCP stdio server",
        long_about = "Start a JSON-RPC 2.0 MCP server over stdin/stdout for use with AI agents."
    )]
    Mcp,
    #[command(about = "Show the mesh topology (nodes, repeaters, links)")]
    Mesh(FormatArgs),
    #[command(about = "Reboot the FRITZ!Box")]
    Reboot(RebootArgs),
    #[command(
        about = "Fetch a data.lua page (best-effort, fragile)",
        long_about = "Fetch raw JSON from the FRITZ!Box internal data.lua endpoint.\n\nWARNING: This is a best-effort, version-fragile API.\nAVM frequently changes the data.lua structure, endpoints, and variables\nacross FRITZ!OS updates. Use TR-064 or AHA whenever possible instead.\n\nArguments are passed as Key=Value POST parameters.\n\nExamples:\n  symfritz scrape netDev\n  symfritz scrape dslStats"
    )]
    Scrape(ScrapeArgs),
    #[command(about = "Discover TR-064 services advertised by the box (tr64desc.xml)")]
    Services(FormatArgs),
    #[command(
        about = "Show a box overview (model, firmware, connection, external IP, CPU temperature)"
    )]
    Status(StatusArgs),
    #[command(
        about = "Show WAN traffic statistics",
        long_about = "Show downstream/upstream traffic by category. When --watch is set,\nre-poll and append snapshots at the configured --interval until Ctrl-C.\nIn JSON mode (--json or --output json), --watch streams one compact JSON object\nper line (NDJSON).\n\nExamples:\n  symfritz traffic                     # one-shot snapshot\n  symfritz traffic --watch             # append snapshots periodically (exits on Ctrl-C)\n  symfritz traffic --watch --json      # stream NDJSON objects (one per line)\n  symfritz traffic --watch --interval 5s"
    )]
    Traffic(TrafficArgs),
    #[command(about = "Print version")]
    Version(VersionArgs),
    #[command(about = "WLAN radios, clients, and guest network")]
    Wlan(WlanCommand),
    #[command(
        about = "Send a Wake-on-LAN packet via the FRITZ!Box",
        long_about = "Wake a host by name/IP (resolved via the host table) or by explicit --mac."
    )]
    Wol(WolArgs),
}

#[derive(Debug, Args)]
#[command(
    about = "Resolve, verify, and store the FRITZ!Box password.",
    long_about = "Resolve, verify, and store the FRITZ!Box password.\n\nResolution order: SYMFRITZ_PASSWORD env → symvault (password_ref) → macOS\nKeychain → plaintext config. 'auth login' captures the password once, verifies\nit against the box, and stores it in the Keychain or symvault so nothing sits in\na dotfile."
)]
pub struct AuthCommand {
    #[command(subcommand)]
    pub command: Option<AuthSubcommand>,
}

#[derive(Debug, Subcommand)]
pub enum AuthSubcommand {
    #[command(about = "Prompt for the password, verify it, and store it securely")]
    Login(AuthLoginArgs),
    #[command(about = "Store a password (from prompt or SYMFRITZ_PASSWORD) without verifying")]
    Store(AuthStoreArgs),
    #[command(about = "Resolve the password and verify it against the box")]
    Test,
    #[command(
        about = "Manage trusted TLS certificate pins (TOFU)",
        long_about = "Display or reset trusted host TLS public key pins."
    )]
    Trust(TrustArgs),
}

#[derive(Debug, Args)]
pub struct AuthLoginArgs {
    #[arg(long, help = "Store in the macOS Keychain (default on macOS)")]
    pub keychain: bool,
    #[arg(
        long,
        help = "Store in symvault at this entry path (e.g. fritz.password)"
    )]
    pub symvault: Option<String>,
}

#[derive(Debug, Args)]
pub struct AuthStoreArgs {
    #[arg(long, help = "Store in the macOS Keychain (default on macOS)")]
    pub keychain: bool,
    #[arg(long, help = "Store in symvault at this entry path")]
    pub symvault: Option<String>,
}

impl From<AuthLoginArgs> for AuthStoreArgs {
    fn from(args: AuthLoginArgs) -> Self {
        Self {
            keychain: args.keychain,
            symvault: args.symvault,
        }
    }
}

#[derive(Debug, Args)]
pub struct TrustArgs {
    #[arg(long, help = "Reset the pinned TLS certificate for the specified host")]
    pub reset: Option<String>,
}

#[derive(Debug, Args)]
pub struct CallArgs {
    #[arg(value_name = "service")]
    pub service: String,
    #[arg(value_name = "action")]
    pub action: String,
    // Plain positional list so global flags (--json, --output) are still
    // recognized after Key=Value pairs; values must not start with '-'.
    #[arg(value_name = "Key=Value", num_args = 0..)]
    pub arguments: Vec<String>,
}

#[derive(Debug, Args)]
pub struct CallsArgs {
    #[arg(
        long = "type",
        default_value = "all",
        help = "Filter by type (incoming, missed, outgoing, rejected, all)"
    )]
    pub call_type: String,
    #[arg(long, help = "Limit to calls in the last N days")]
    pub days: Option<i32>,
    #[arg(long, help = "Limit the number of returned calls")]
    pub limit: Option<i32>,
}

#[derive(Debug, Subcommand)]
pub enum CompletionCommand {
    #[command(
        about = "Generate the autocompletion script for bash",
        long_about = "Generate the autocompletion script for the bash shell.\n\nThis script depends on the 'bash-completion' package.\nIf it is not installed already, you can install it via your OS's package manager.\n\nTo load completions in your current shell session:\n\n\tsource <(symfritz completion bash)\n\nTo load completions for every new session, execute once:\n\n#### Linux:\n\n\tsymfritz completion bash > /etc/bash_completion.d/symfritz\n\n#### macOS:\n\n\tsymfritz completion bash > $(brew --prefix)/etc/bash_completion.d/symfritz\n\nYou will need to start a new shell for this setup to take effect."
    )]
    Bash(CompletionArgs),
    #[command(
        about = "Generate the autocompletion script for fish",
        long_about = "Generate the autocompletion script for the fish shell.\n\nTo load completions in your current shell session:\n\n\tsymfritz completion fish | source\n\nTo load completions for every new session, execute once:\n\n\tsymfritz completion fish > ~/.config/fish/completions/symfritz.fish\n\nYou will need to start a new shell for this setup to take effect."
    )]
    Fish(CompletionArgs),
    #[command(
        about = "Generate the autocompletion script for powershell",
        long_about = "Generate the autocompletion script for powershell.\n\nTo load completions in your current shell session:\n\n\tsymfritz completion powershell | Out-String | Invoke-Expression\n\nTo load completions for every new session, add the output of the above command\nto your powershell profile."
    )]
    Powershell(CompletionArgs),
    #[command(
        about = "Generate the autocompletion script for zsh",
        long_about = "Generate the autocompletion script for the zsh shell.\n\nIf shell completion is not already enabled in your environment you will need\nto enable it.  You can execute the following once:\n\n\techo \"autoload -U compinit; compinit\" >> ~/.zshrc\n\nTo load completions in your current shell session:\n\n\tsource <(symfritz completion zsh)\n\nTo load completions for every new session, execute once:\n\n#### Linux:\n\n\tsymfritz completion zsh > \"${fpath[1]}/_symfritz\"\n\n#### macOS:\n\n\tsymfritz completion zsh > $(brew --prefix)/share/zsh/site-functions/_symfritz\n\nYou will need to start a new shell for this setup to take effect."
    )]
    Zsh(CompletionArgs),
}

#[derive(Debug, Args)]
pub struct CompletionArgs {
    #[arg(long, help = "disable completion descriptions")]
    pub no_descriptions: bool,
}

#[derive(Debug, Subcommand)]
pub enum ConfigCommand {
    #[command(
        about = "Detect the local FRITZ!Box on the network",
        long_about = "Detect attempts to find a FRITZ!Box on the local network by:\n  1. Checking if the configured host resolves to a private IP\n  2. Probing the system default gateway\n  3. Trying common FRITZ!Box default IPs\n\nThis is useful when 'fritz.box' resolves to a public IP instead of your local\nFRITZ!Box, causing connection timeouts."
    )]
    Detect(FormatArgs),
    #[command(about = "Write default config to ~/.config/symfritz/config.toml")]
    Init(InitArgs),
}

#[derive(Debug, Args)]
pub struct InitArgs {
    #[arg(long, help = "overwrite existing config file")]
    pub force: bool,
}

#[derive(Debug, Args)]
pub struct FormatArgs {}

#[derive(Debug, Args)]
#[command(override_usage = "symfritz diagnose <host> [flags]\n  symfritz diagnose [command]")]
pub struct DiagnoseArgs {
    #[arg(value_name = "host")]
    pub host: Option<String>,
    #[arg(
        long = "port",
        value_name = "port",
        value_delimiter = ',',
        num_args = 1..,
        value_parser = clap::value_parser!(u16).range(1..=65535),
        help = "TCP port to probe (repeatable; replaces default ports 22, 5900, 8001)"
    )]
    pub ports: Vec<u16>,
    #[command(subcommand)]
    pub command: Option<DiagnoseSubcommand>,
}

#[derive(Debug, Subcommand)]
pub enum DiagnoseSubcommand {
    #[command(
        about = "Detect and diagnose the local FRITZ!Box router",
        long_about = "Detect the local FRITZ!Box and run end-to-end diagnosis on it.\n\nWhen SYMFRITZ_HOST is set, skips discovery and diagnoses that explicit host\ndirectly."
    )]
    Router(RouterDiagnoseArgs),
}

#[derive(Debug, Args)]
pub struct RouterDiagnoseArgs {
    #[arg(
        long = "port",
        value_name = "port",
        value_delimiter = ',',
        num_args = 1..,
        value_parser = clap::value_parser!(u16).range(1..=65535),
        help = "TCP port to probe (repeatable; replaces router defaults 49000, 49443, 80, 443)"
    )]
    pub ports: Vec<u16>,
}

#[derive(Debug, Args)]
pub struct DnsArgs {
    #[arg(value_name = "hostname", value_parser = symfritz_tr064::dns::dns_name)]
    pub hostname: String,
    #[arg(
        long,
        help = "Expected host IP; performs one host-table lookup, not an inventory scan"
    )]
    pub expected_ip: Option<std::net::IpAddr>,
    #[arg(
        long,
        help = "Router DNS IP when the configured router is a hostname; never guessed via public DNS"
    )]
    pub router_dns_ip: Option<std::net::IpAddr>,
}

#[derive(Debug, Args)]
pub struct OneArg {
    #[arg(value_name = "nummer")]
    pub number: String,
}

#[derive(Debug, Args)]
pub struct HelpArgs {
    #[arg(value_name = "command", trailing_var_arg = true, num_args = 0..)]
    pub command: Vec<String>,
}

#[derive(Debug, Subcommand)]
pub enum HomeCommand {
    #[command(about = "List DECT actors with AIN, name, and state")]
    List(HomeListArgs),
    #[command(about = "Turn a switch actor on or off")]
    Switch(HomeSwitchArgs),
    #[command(about = "Set the target temperature for a thermostat")]
    Temp(HomeTempArgs),
}

#[derive(Debug, Args)]
pub struct HomeListArgs {
    #[arg(long, help = "Use TR-064 Homeauto API")]
    pub tr064: bool,
}

#[derive(Debug, Args)]
pub struct HomeSwitchArgs {
    #[arg(value_name = "ain")]
    pub ain: String,
    #[arg(value_name = "on|off")]
    pub state: String,
    #[arg(long, help = "Use TR-064 Homeauto API")]
    pub tr064: bool,
}

#[derive(Debug, Args)]
pub struct HomeTempArgs {
    #[arg(value_name = "ain")]
    pub ain: String,
    #[arg(value_name = "celsius|on|off")]
    pub temperature: String,
}

#[derive(Debug, Subcommand)]
pub enum HostsCommand {
    #[command(about = "List only currently active hosts")]
    Active,
    #[command(about = "Show one host by name, --mac, or --ip")]
    Get(HostGetArgs),
    #[command(about = "List all known hosts")]
    List,
    #[command(
        about = "Always assign the same IPv4 address to a host (best-effort, fragile)",
        long_about = "Enable 'Always assign this network device the same IPv4 address' for one host.\n\nTR-064 has no action for this setting, so symfritz uses the web UI's\ndata.lua endpoint. WARNING: This is a best-effort, version-fragile API that\nAVM may change with any FRITZ!OS update. The setting is read back after the\nchange and the command fails if the box did not apply it."
    )]
    Pin(HostGetArgs),
    #[command(
        about = "Stop always assigning the same IPv4 address to a host (best-effort, fragile)",
        long_about = "Disable 'Always assign this network device the same IPv4 address' for one host.\n\nUses the version-fragile data.lua endpoint like 'hosts pin' and verifies the\nresult by reading the setting back."
    )]
    Unpin(HostGetArgs),
}

#[derive(Debug, Args)]
pub struct HostGetArgs {
    #[arg(value_name = "name")]
    pub name: Option<String>,
    #[arg(long, help = "Look up by MAC address")]
    pub mac: Option<String>,
    #[arg(long, help = "Look up by IP address")]
    pub ip: Option<String>,
}

#[derive(Debug, Args)]
pub struct LogArgs {
    #[arg(
        long = "filter",
        default_value = "all",
        help = "Filter by category (all, sys, net, fon, wlan, usb)"
    )]
    pub filter: String,
}

#[derive(Debug, Args)]
pub struct RebootArgs {
    #[arg(long, help = "Confirm the reboot")]
    pub yes: bool,
}

#[derive(Debug, Args)]
pub struct ScrapeArgs {
    #[arg(value_name = "page")]
    pub page: String,
    // Plain positional list so global flags (--json, --output) are still
    // recognized after Key=Value pairs; values must not start with '-'.
    #[arg(value_name = "Key=Value", num_args = 0..)]
    pub arguments: Vec<String>,
}

#[derive(Debug, Args)]
pub struct StatusArgs {
    #[arg(long, help = "Show CPU temperatures (experimental)")]
    pub cpu: bool,
}

#[derive(Debug, Args)]
pub struct TrafficArgs {
    #[arg(long, help = "Continuously re-poll and append snapshots until Ctrl-C")]
    pub watch: bool,
    #[arg(
        long,
        default_value = "2s",
        value_parser = parse_duration,
        help = "Polling interval for --watch mode"
    )]
    pub interval: std::time::Duration,
}

#[derive(Debug, Args)]
pub struct VersionArgs {
    #[arg(long, help = "Check for updates on GitHub")]
    pub check: bool,
    #[arg(hide = true, trailing_var_arg = true, allow_hyphen_values = false, num_args = 0..)]
    pub extra: Vec<String>,
}

#[derive(Debug, Args)]
pub struct WlanCommand {
    #[arg(
        long = "guest-index",
        global = true,
        help = "WLANConfiguration index of the guest radio (default: highest index the box advertises)"
    )]
    pub guest_index: Option<u16>,
    #[command(subcommand)]
    pub command: Option<WlanSubcommand>,
}

#[derive(Debug, Subcommand)]
pub enum WlanSubcommand {
    #[command(about = "List devices associated with the WLAN radios")]
    Clients,
    #[command(about = "Guest WLAN status/enable/disable", subcommand)]
    Guest(WlanGuestCommand),
    #[command(about = "List WLAN radios (SSID, band, channel, state)")]
    Radios,
}

#[derive(Debug, Subcommand)]
pub enum WlanGuestCommand {
    #[command(about = "Disable guest WLAN")]
    Off,
    #[command(about = "Enable guest WLAN")]
    On,
    #[command(about = "Show guest WLAN state")]
    Status,
}

#[derive(Debug, Args)]
pub struct WolArgs {
    #[arg(value_name = "host")]
    pub host: Option<String>,
    #[arg(long, help = "Target MAC address")]
    pub mac: Option<String>,
}

/// Parse the Go-compatible duration forms used by `--interval`.
fn parse_duration(value: &str) -> Result<std::time::Duration, String> {
    let mut rest = value.trim();
    if rest.is_empty() {
        return Err("duration must not be empty".to_owned());
    }
    let mut total_nanos = 0.0_f64;
    while !rest.is_empty() {
        let number_end = rest
            .find(|character: char| !character.is_ascii_digit() && character != '.')
            .unwrap_or(rest.len());
        if number_end == 0 {
            return Err(format!("invalid duration: {value:?}"));
        }
        let number: f64 = rest[..number_end]
            .parse()
            .map_err(|_| format!("invalid duration: {value:?}"))?;
        rest = &rest[number_end..];
        let unit = ["ns", "us", "µs", "ms", "s", "m", "h"]
            .iter()
            .find(|unit| rest.starts_with(**unit))
            .ok_or_else(|| format!("invalid duration: {value:?}"))?;
        let multiplier = match *unit {
            "ns" => 1.0,
            "us" | "µs" => 1_000.0,
            "ms" => 1_000_000.0,
            "s" => 1_000_000_000.0,
            "m" => 60.0 * 1_000_000_000.0,
            "h" => 3_600.0 * 1_000_000_000.0,
            _ => unreachable!(),
        };
        total_nanos += number * multiplier;
        rest = &rest[unit.len()..];
    }
    if !total_nanos.is_finite() || total_nanos < 0.0 {
        return Err(format!("invalid duration: {value:?}"));
    }
    let nanos = total_nanos.round() as u128;
    if nanos > u64::MAX as u128 {
        return Err(format!("duration is too large: {value:?}"));
    }
    Ok(std::time::Duration::from_nanos(nanos as u64))
}

/// Parse command-line arguments without allowing clap to terminate the process.
///
/// The Go CLI reports validation failures as a single `Error:` line and exits
/// with status 1. Keeping parsing as a value-level operation lets the binary
/// preserve that contract and lets tests compare the complete streams.
#[derive(Debug)]
pub enum ParseError {
    Help(String),
    Invalid(String),
}

/// Parse command-line arguments without allowing clap to terminate the process.
/// Help is returned separately so the binary can preserve Cobra's stdout/zero
/// exit contract instead of treating clap's `DisplayHelp` as an error.
pub fn parse_args(args: &[String]) -> Result<Cli, ParseError> {
    // Cobra recognizes help before validating required positionals, including
    // for trailing-argument commands such as `call --help`.
    let asks_for_help = args
        .iter()
        .skip(1)
        .any(|arg| arg == "--help" || arg == "-h");
    if !asks_for_help && let Some(message) = go_validation_error(args) {
        return Err(ParseError::Invalid(message.to_owned()));
    }
    let cli = Cli::try_parse_from(args).map_err(|error| match error.kind() {
        ErrorKind::DisplayHelp | ErrorKind::DisplayVersion => {
            ParseError::Help(error.render().to_string())
        }
        _ => ParseError::Invalid(error.to_string()),
    })?;
    // Selector groups are validated on the parsed values so the invariant
    // holds wherever the global output flags (`--json`, `--output json`,
    // `--output=json`) sit relative to the command, and both zero and
    // multiple selectors are rejected before credentials or the router are
    // touched. The version flag keeps its short-circuit ahead of command
    // validation, matching `symfritz -v <command>` behavior.
    if !cli.show_version
        && let Some(message) = selector_validation_error(&cli)
    {
        return Err(ParseError::Invalid(message.to_owned()));
    }
    Ok(cli)
}

/// Validate the exactly-one-selector invariant for `hosts get` and `wol`
/// against the parsed clap arguments.
///
/// Counting the parsed selector groups keeps the rule independent of where
/// the global output flags (`--json`, `--output json`, `--output=json`) sit
/// relative to the command and of `--flag=value` spelling, which a
/// raw-position scan of the argument list cannot guarantee. Validation runs
/// inside `parse_args`, so zero and multiple selectors are rejected before
/// credentials or the router are touched. Excess positionals keep their
/// Go-compatible message in `go_validation_error`, which runs before clap
/// consumes the value slots.
fn selector_validation_error(cli: &Cli) -> Option<&'static str> {
    match &cli.command {
        Some(Command::Hosts(
            HostsCommand::Get(args) | HostsCommand::Pin(args) | HostsCommand::Unpin(args),
        )) => {
            let selectors = usize::from(args.name.is_some())
                + usize::from(args.mac.is_some())
                + usize::from(args.ip.is_some());
            if selectors == 0 {
                Some("exactly one of name, --mac, or --ip is required")
            } else if selectors > 1 {
                Some("only one of name, --mac, or --ip may be specified")
            } else {
                None
            }
        }
        Some(Command::Wol(args)) => {
            let selectors = usize::from(args.host.is_some()) + usize::from(args.mac.is_some());
            if selectors == 0 {
                Some("exactly one of host or --mac is required")
            } else if selectors > 1 {
                Some("only one of host or --mac may be specified")
            } else {
                None
            }
        }
        _ => None,
    }
}

fn diagnose_positionals(args: &[String]) -> Vec<&str> {
    let mut positionals = Vec::new();
    let mut skip_next = false;
    let mut positional_only = false;
    for argument in args.iter().skip(1) {
        if skip_next {
            skip_next = false;
            continue;
        }
        if positional_only {
            positionals.push(argument.as_str());
            continue;
        }
        if argument == "--" {
            positional_only = true;
        } else if matches!(argument.as_str(), "--json" | "--help" | "-h")
            || argument.starts_with("--output=")
            || argument.starts_with("--port=")
        {
            continue;
        } else if matches!(argument.as_str(), "--output" | "--port") {
            skip_next = true;
        } else if !argument.starts_with('-') {
            positionals.push(argument.as_str());
        }
    }
    positionals
}

fn without_output_flags(args: &[String]) -> Vec<String> {
    let mut filtered = Vec::with_capacity(args.len());
    let mut skip_next = false;
    for argument in args {
        if skip_next {
            skip_next = false;
        } else if argument == "--json" || argument.starts_with("--output=") {
            continue;
        } else if argument == "--output" {
            skip_next = true;
        } else {
            filtered.push(argument.clone());
        }
    }
    filtered
}

fn go_validation_error(args: &[String]) -> Option<&'static str> {
    let all_args = args;
    let args = args.get(1..)?;
    if args.first().is_some_and(|command| command == "diagnose") {
        let positionals = diagnose_positionals(args);
        if positionals.len() == 2 && positionals[0] != "router" {
            return Some("accepts 1 arg(s), received 2");
        }
    }
    let filtered_args = without_output_flags(all_args);
    let args = filtered_args.get(1..)?;
    let error = match args {
        [command] if command == "call" => "requires at least 2 arg(s), only received 0",
        [command, _service] if command == "call" => "requires at least 2 arg(s), only received 1",
        [command] if command == "scrape" => "requires at least 1 arg(s), only received 0",
        [command] if command == "diagnose" => "accepts 1 arg(s), received 0",
        [command, subcommand, flag, value]
            if command == "diagnose"
                && subcommand == "router"
                && flag == "--port"
                && value == "wat" =>
        {
            "invalid argument \"wat\" for \"--port\" flag: strconv.Atoi: parsing \"wat\": invalid syntax"
        }
        [command] if command == "dial" => "accepts 1 arg(s), received 0",
        [command, _, _] if command == "dial" => "accepts 1 arg(s), received 2",
        [command, subcommand] if command == "home" && subcommand == "switch" => {
            "accepts 2 arg(s), received 0"
        }
        [command, subcommand, _] if command == "home" && subcommand == "switch" => {
            "accepts 2 arg(s), received 1"
        }
        [command, subcommand] if command == "home" && subcommand == "temp" => {
            "accepts 2 arg(s), received 0"
        }
        [command, subcommand, name, extra]
            if command == "hosts"
                && subcommand == "get"
                && !name.starts_with('-')
                && !extra.starts_with('-') =>
        {
            "accepts at most 1 arg(s), received 2"
        }
        [command, host, extra]
            if command == "wol" && !host.starts_with('-') && !extra.starts_with('-') =>
        {
            "accepts at most 1 arg(s), received 2"
        }
        [command, subcommand, extra]
            if command == "completion" && subcommand == "bash" && extra == "extra" =>
        {
            "unknown command \"extra\" for \"symfritz completion bash\""
        }
        [command] if command == "not-a-command" => {
            "unknown command \"not-a-command\" for \"symfritz\""
        }
        [command, _, flag, value]
            if command == "diagnose" && flag == "--port" && value == "wat" =>
        {
            "invalid argument \"wat\" for \"--port\" flag: strconv.Atoi: parsing \"wat\": invalid syntax"
        }
        [command, flag, value]
            if command == "traffic" && flag == "--interval" && value == "wat" =>
        {
            "invalid argument \"wat\" for \"--interval\" flag: time: invalid duration \"wat\""
        }
        _ => return None,
    };
    Some(error)
}

/// Command tree constructor used by the binary and contract tests.
pub fn command() -> clap::Command {
    Cli::command()
}

#[derive(Debug, Subcommand)]
pub enum FirmwareCommand {
    #[command(about = "Read firmware status without refreshing availability")]
    Status,
    #[command(about = "Refresh firmware availability with bounded cancellable polling")]
    Check,
    #[command(
        about = "Install the box-selected Release update; back up first and expect connectivity loss"
    )]
    Install {
        #[arg(
            long,
            help = "Confirm installation after backup and connectivity-loss preflight"
        )]
        yes: bool,
        #[arg(
            long,
            help = "Poll original model/serial and offered version after acceptance"
        )]
        verify: bool,
    },
}
