<!-- Frozen at the v0.7 Rust cutover and checked by the Rust CLI contract suite. -->

# symfritz CLI Reference

`symfritz` is a CLI to administer, analyse, and control an AVM FRITZ!Box.

Update this reference together with the clap command tree and its contract fixture.

## Command List

- [symfritz](#symfritz) — Administer, analyse, and control an AVM FRITZ!Box
- [symfritz auth](#symfritz-auth) — Manage FRITZ!Box credentials (test, login, store)
- [symfritz auth login](#symfritz-auth-login) — Prompt for the password, verify it, and store it securely
- [symfritz auth store](#symfritz-auth-store) — Store a password (from prompt or SYMFRITZ_PASSWORD) without verifying
- [symfritz auth test](#symfritz-auth-test) — Resolve the password and verify it against the box
- [symfritz auth trust](#symfritz-auth-trust) — Manage trusted TLS certificate pins (TOFU)
- [symfritz call](#symfritz-call) — Invoke a raw TR-064 action (power user)
- [symfritz calls](#symfritz-calls) — Show FRITZ!Box call list
- [symfritz completion](#symfritz-completion) — Generate the autocompletion script for the specified shell
- [symfritz completion bash](#symfritz-completion-bash) — Generate the autocompletion script for bash
- [symfritz completion fish](#symfritz-completion-fish) — Generate the autocompletion script for fish
- [symfritz completion powershell](#symfritz-completion-powershell) — Generate the autocompletion script for powershell
- [symfritz completion zsh](#symfritz-completion-zsh) — Generate the autocompletion script for zsh
- [symfritz config](#symfritz-config) — Manage symfritz configuration
- [symfritz config detect](#symfritz-config-detect) — Detect the local FRITZ!Box on the network
- [symfritz config init](#symfritz-config-init) — Write default config to ~/.config/symfritz/config.toml
- [symfritz detect](#symfritz-detect) — Detect the local FRITZ!Box on the network
- [symfritz diagnose](#symfritz-diagnose) — End-to-end reachability check for a host (name, MAC, or IP)
- [symfritz diagnose router](#symfritz-diagnose-router) — Detect and diagnose the local FRITZ!Box router
- [symfritz dial](#symfritz-dial) — Instruct the FRITZ!Box to dial a phone number
- [symfritz dns](#symfritz-dns) — Compare router, DHCP and client DNS paths for one selected name
- [symfritz doctor](#symfritz-doctor) — Check symfritz configuration, credentials, and box connectivity
- [symfritz dsl](#symfritz-dsl) — Show DSL line statistics (noise margin, attenuation, max bit rate)
- [symfritz firmware](#symfritz-firmware) — Check and install box-selected official firmware
- [symfritz firmware check](#symfritz-firmware-check) — Refresh firmware availability with bounded cancellable polling
- [symfritz firmware install](#symfritz-firmware-install) — Install the box-selected Release update; back up first and expect connectivity loss
- [symfritz firmware status](#symfritz-firmware-status) — Read firmware status without refreshing availability
- [symfritz hangup](#symfritz-hangup) — Hang up any active call initiated by dial
- [symfritz help](#symfritz-help) — Help about any command
- [symfritz home](#symfritz-home) — DECT smart-home actors (switches, thermostats)
- [symfritz home list](#symfritz-home-list) — List DECT actors with AIN, name, and state
- [symfritz home switch](#symfritz-home-switch) — Turn a switch actor on or off
- [symfritz home temp](#symfritz-home-temp) — Set the target temperature for a thermostat
- [symfritz hosts](#symfritz-hosts) — FRITZ!Box host table (LAN/WLAN devices)
- [symfritz hosts active](#symfritz-hosts-active) — List only currently active hosts
- [symfritz hosts get](#symfritz-hosts-get) — Show one host by name, --mac, or --ip
- [symfritz hosts list](#symfritz-hosts-list) — List all known hosts
- [symfritz hosts pin](#symfritz-hosts-pin) — Always assign the same IPv4 address to a host (best-effort, fragile)
- [symfritz hosts unpin](#symfritz-hosts-unpin) — Stop always assigning the same IPv4 address to a host (best-effort, fragile)
- [symfritz log](#symfritz-log) — Show FRITZ!Box system event log
- [symfritz mcp](#symfritz-mcp) — Start the MCP stdio server
- [symfritz mesh](#symfritz-mesh) — Show the mesh topology (nodes, repeaters, links)
- [symfritz ports](#symfritz-ports) — List the IPv4 port forwardings of the box
- [symfritz reboot](#symfritz-reboot) — Reboot the FRITZ!Box
- [symfritz scrape](#symfritz-scrape) — Fetch a data.lua page (best-effort, fragile)
- [symfritz services](#symfritz-services) — Discover TR-064 services advertised by the box (tr64desc.xml)
- [symfritz status](#symfritz-status) — Show a box overview (model, firmware, connection, external IP, CPU temperature)
- [symfritz traffic](#symfritz-traffic) — Show WAN traffic statistics
- [symfritz version](#symfritz-version) — Print version
- [symfritz wlan](#symfritz-wlan) — WLAN radios, clients, and guest network
- [symfritz wlan clients](#symfritz-wlan-clients) — List devices associated with the WLAN radios
- [symfritz wlan guest](#symfritz-wlan-guest) — Guest WLAN status/enable/disable
- [symfritz wlan guest off](#symfritz-wlan-guest-off) — Disable guest WLAN
- [symfritz wlan guest on](#symfritz-wlan-guest-on) — Enable guest WLAN
- [symfritz wlan guest status](#symfritz-wlan-guest-status) — Show guest WLAN state
- [symfritz wlan radios](#symfritz-wlan-radios) — List WLAN radios (SSID, band, channel, state)
- [symfritz wol](#symfritz-wol) — Send a Wake-on-LAN packet via the FRITZ!Box

---

## symfritz

Administer, analyse, and control an AVM FRITZ!Box

### Synopsis

symfritz talks to a FRITZ!Box over its documented interfaces:

  TR-064  (SOAP)  administration: status, WAN/IP, WLAN, hosts, mesh, reboot
  AHA-HTTP        DECT smart-home actors (switches, thermostats)
  Session login   for AHA and data the box only shows in its web UI

Set up once with 'symfritz config init', then run 'symfritz auth login', which
verifies the password and stores it securely. For CI or one-off use, set the
SYMFRITZ_PASSWORD environment variable instead.

### Options

```
  -h, --help            help for symfritz
      --json            Output as JSON (shorthand for --output json)
      --output string   Output format: text|json|yaml (--json is shorthand for --output json) (default "text")
```

### SEE ALSO

* [symfritz auth](#symfritz-auth)	 - Manage FRITZ!Box credentials (test, login, store)
* [symfritz call](#symfritz-call)	 - Invoke a raw TR-064 action (power user)
* [symfritz calls](#symfritz-calls)	 - Show FRITZ!Box call list
* [symfritz completion](#symfritz-completion)	 - Generate the autocompletion script for the specified shell
* [symfritz config](#symfritz-config)	 - Manage symfritz configuration
* [symfritz detect](#symfritz-detect)	 - Detect the local FRITZ!Box on the network
* [symfritz diagnose](#symfritz-diagnose)	 - End-to-end reachability check for a host (name, MAC, or IP)
* [symfritz dial](#symfritz-dial)	 - Instruct the FRITZ!Box to dial a phone number
* [symfritz dns](#symfritz-dns)	 - Compare router, DHCP and client DNS paths for one selected name
* [symfritz doctor](#symfritz-doctor)	 - Check symfritz configuration, credentials, and box connectivity
* [symfritz dsl](#symfritz-dsl)	 - Show DSL line statistics (noise margin, attenuation, max bit rate)
* [symfritz firmware](#symfritz-firmware)	 - Check and install box-selected official firmware
* [symfritz hangup](#symfritz-hangup)	 - Hang up any active call initiated by dial
* [symfritz home](#symfritz-home)	 - DECT smart-home actors (switches, thermostats)
* [symfritz hosts](#symfritz-hosts)	 - FRITZ!Box host table (LAN/WLAN devices)
* [symfritz log](#symfritz-log)	 - Show FRITZ!Box system event log
* [symfritz mcp](#symfritz-mcp)	 - Start the MCP stdio server
* [symfritz mesh](#symfritz-mesh)	 - Show the mesh topology (nodes, repeaters, links)
* [symfritz ports](#symfritz-ports)	 - List the IPv4 port forwardings of the box
* [symfritz reboot](#symfritz-reboot)	 - Reboot the FRITZ!Box
* [symfritz scrape](#symfritz-scrape)	 - Fetch a data.lua page (best-effort, fragile)
* [symfritz services](#symfritz-services)	 - Discover TR-064 services advertised by the box (tr64desc.xml)
* [symfritz status](#symfritz-status)	 - Show a box overview (model, firmware, connection, external IP, CPU temperature)
* [symfritz traffic](#symfritz-traffic)	 - Show WAN traffic statistics
* [symfritz version](#symfritz-version)	 - Print version
* [symfritz wlan](#symfritz-wlan)	 - WLAN radios, clients, and guest network
* [symfritz wol](#symfritz-wol)	 - Send a Wake-on-LAN packet via the FRITZ!Box


---

## symfritz auth

Manage FRITZ!Box credentials (test, login, store)

### Synopsis

Resolve, verify, and store the FRITZ!Box password.

Resolution order: SYMFRITZ_PASSWORD env → symvault (password_ref) → macOS
Keychain → plaintext config. 'auth login' captures the password once, verifies
it against the box, and stores it in the Keychain or symvault so nothing sits in
a dotfile.

### Options

```
  -h, --help   help for auth
```

### Options inherited from parent commands

```
      --json            Output as JSON (shorthand for --output json)
      --output string   Output format: text|json|yaml (--json is shorthand for --output json) (default "text")
```

### SEE ALSO

* [symfritz](#symfritz)	 - Administer, analyse, and control an AVM FRITZ!Box
* [symfritz auth login](#symfritz-auth-login)	 - Prompt for the password, verify it, and store it securely
* [symfritz auth store](#symfritz-auth-store)	 - Store a password (from prompt or SYMFRITZ_PASSWORD) without verifying
* [symfritz auth test](#symfritz-auth-test)	 - Resolve the password and verify it against the box
* [symfritz auth trust](#symfritz-auth-trust)	 - Manage trusted TLS certificate pins (TOFU)


---

## symfritz auth login

Prompt for the password, verify it, and store it securely

```
symfritz auth login [flags]
```

### Options

```
  -h, --help              help for login
      --keychain          Store in the macOS Keychain (default on macOS)
      --symvault string   Store in symvault at this entry path (e.g. fritz.password)
```

### Options inherited from parent commands

```
      --json            Output as JSON (shorthand for --output json)
      --output string   Output format: text|json|yaml (--json is shorthand for --output json) (default "text")
```

### SEE ALSO

* [symfritz auth](#symfritz-auth)	 - Manage FRITZ!Box credentials (test, login, store)


---

## symfritz auth store

Store a password (from prompt or SYMFRITZ_PASSWORD) without verifying

```
symfritz auth store [flags]
```

### Options

```
  -h, --help              help for store
      --keychain          Store in the macOS Keychain (default on macOS)
      --symvault string   Store in symvault at this entry path
```

### Options inherited from parent commands

```
      --json            Output as JSON (shorthand for --output json)
      --output string   Output format: text|json|yaml (--json is shorthand for --output json) (default "text")
```

### SEE ALSO

* [symfritz auth](#symfritz-auth)	 - Manage FRITZ!Box credentials (test, login, store)


---

## symfritz auth test

Resolve the password and verify it against the box

```
symfritz auth test [flags]
```

### Options

```
  -h, --help   help for test
```

### Options inherited from parent commands

```
      --json            Output as JSON (shorthand for --output json)
      --output string   Output format: text|json|yaml (--json is shorthand for --output json) (default "text")
```

### SEE ALSO

* [symfritz auth](#symfritz-auth)	 - Manage FRITZ!Box credentials (test, login, store)


---

## symfritz auth trust

Manage trusted TLS certificate pins (TOFU)

### Synopsis

Display or reset trusted host TLS public key pins. Without `--reset`, list the
recorded pins.

```
symfritz auth trust [flags]
```

### Options

```
  -h, --help           help for trust
      --reset string   Reset the pinned TLS certificate for the specified host
```

### Options inherited from parent commands

```
      --json            Output as JSON (shorthand for --output json)
      --output string   Output format: text|json|yaml (--json is shorthand for --output json) (default "text")
```

### SEE ALSO

* [symfritz auth](#symfritz-auth)	 - Manage FRITZ!Box credentials (test, login, store)


---

## symfritz call

Invoke a raw TR-064 action (power user)

### Synopsis

Invoke any TR-064 action by service shortcut and action name.

Known shortcuts: deviceinfo, wanip, wanppp, wancommon, hosts, wlan1. Any other service
name is resolved via tr64desc.xml discovery (e.g. "WLANConfiguration:2").
Arguments are passed as Key=Value pairs (TR-064 input arguments).
`symfritz services` lists the services, `symfritz services <service>` their actions
and arguments.

Examples:
  symfritz call deviceinfo GetInfo
  symfritz call wanip GetExternalIPAddress
  symfritz call hosts GetGenericHostEntry NewIndex=0

```
symfritz call <service> <action> [Key=Value ...] [flags]
```

### Options

```
  -h, --help   help for call
```

### Options inherited from parent commands

```
      --json            Output as JSON (shorthand for --output json)
      --output string   Output format: text|json|yaml (--json is shorthand for --output json) (default "text")
```

### SEE ALSO

* [symfritz](#symfritz)	 - Administer, analyse, and control an AVM FRITZ!Box


---

## symfritz calls

Show FRITZ!Box call list

```
symfritz calls [flags]
```

### Options

```
      --days int      Limit to calls in the last N days
  -h, --help          help for calls
      --json          Output as JSON
      --limit int     Limit the number of returned calls
      --type string   Filter by type (incoming, missed, outgoing, rejected, all) (default "all")
```

### Options inherited from parent commands

```
      --output string   Output format: text|json|yaml (--json is shorthand for --output json) (default "text")
```

### SEE ALSO

* [symfritz](#symfritz)	 - Administer, analyse, and control an AVM FRITZ!Box


---

## symfritz completion

Generate the autocompletion script for the specified shell

### Synopsis

Generate the autocompletion script for symfritz for the specified shell.
See each sub-command's help for details on how to use the generated script.


### Options

```
  -h, --help   help for completion
```

### Options inherited from parent commands

```
      --json            Output as JSON (shorthand for --output json)
      --output string   Output format: text|json|yaml (--json is shorthand for --output json) (default "text")
```

### SEE ALSO

* [symfritz](#symfritz)	 - Administer, analyse, and control an AVM FRITZ!Box
* [symfritz completion bash](#symfritz-completion-bash)	 - Generate the autocompletion script for bash
* [symfritz completion fish](#symfritz-completion-fish)	 - Generate the autocompletion script for fish
* [symfritz completion powershell](#symfritz-completion-powershell)	 - Generate the autocompletion script for powershell
* [symfritz completion zsh](#symfritz-completion-zsh)	 - Generate the autocompletion script for zsh


---

## symfritz completion bash

Generate the autocompletion script for bash

### Synopsis

Generate the autocompletion script for the bash shell.

This script depends on the 'bash-completion' package.
If it is not installed already, you can install it via your OS's package manager.

To load completions in your current shell session:

	source <(symfritz completion bash)

To load completions for every new session, execute once:

#### Linux:

	symfritz completion bash > /etc/bash_completion.d/symfritz

#### macOS:

	symfritz completion bash > $(brew --prefix)/etc/bash_completion.d/symfritz

You will need to start a new shell for this setup to take effect.


```
symfritz completion bash
```

### Options

```
  -h, --help              help for bash
      --no-descriptions   disable completion descriptions
```

### Options inherited from parent commands

```
      --json            Output as JSON (shorthand for --output json)
      --output string   Output format: text|json|yaml (--json is shorthand for --output json) (default "text")
```

### SEE ALSO

* [symfritz completion](#symfritz-completion)	 - Generate the autocompletion script for the specified shell


---

## symfritz completion fish

Generate the autocompletion script for fish

### Synopsis

Generate the autocompletion script for the fish shell.

To load completions in your current shell session:

	symfritz completion fish | source

To load completions for every new session, execute once:

	symfritz completion fish > ~/.config/fish/completions/symfritz.fish

You will need to start a new shell for this setup to take effect.


```
symfritz completion fish [flags]
```

### Options

```
  -h, --help              help for fish
      --no-descriptions   disable completion descriptions
```

### Options inherited from parent commands

```
      --json            Output as JSON (shorthand for --output json)
      --output string   Output format: text|json|yaml (--json is shorthand for --output json) (default "text")
```

### SEE ALSO

* [symfritz completion](#symfritz-completion)	 - Generate the autocompletion script for the specified shell


---

## symfritz completion powershell

Generate the autocompletion script for powershell

### Synopsis

Generate the autocompletion script for powershell.

To load completions in your current shell session:

	symfritz completion powershell | Out-String | Invoke-Expression

To load completions for every new session, add the output of the above command
to your powershell profile.


```
symfritz completion powershell [flags]
```

### Options

```
  -h, --help              help for powershell
      --no-descriptions   disable completion descriptions
```

### Options inherited from parent commands

```
      --json            Output as JSON (shorthand for --output json)
      --output string   Output format: text|json|yaml (--json is shorthand for --output json) (default "text")
```

### SEE ALSO

* [symfritz completion](#symfritz-completion)	 - Generate the autocompletion script for the specified shell


---

## symfritz completion zsh

Generate the autocompletion script for zsh

### Synopsis

Generate the autocompletion script for the zsh shell.

If shell completion is not already enabled in your environment you will need
to enable it.  You can execute the following once:

	echo "autoload -U compinit; compinit" >> ~/.zshrc

To load completions in your current shell session:

	source <(symfritz completion zsh)

To load completions for every new session, execute once:

#### Linux:

	symfritz completion zsh > "${fpath[1]}/_symfritz"

#### macOS:

	symfritz completion zsh > $(brew --prefix)/share/zsh/site-functions/_symfritz

You will need to start a new shell for this setup to take effect.


```
symfritz completion zsh [flags]
```

### Options

```
  -h, --help              help for zsh
      --no-descriptions   disable completion descriptions
```

### Options inherited from parent commands

```
      --json            Output as JSON (shorthand for --output json)
      --output string   Output format: text|json|yaml (--json is shorthand for --output json) (default "text")
```

### SEE ALSO

* [symfritz completion](#symfritz-completion)	 - Generate the autocompletion script for the specified shell


---

## symfritz config

Manage symfritz configuration

### Options

```
  -h, --help   help for config
```

### Options inherited from parent commands

```
      --json            Output as JSON (shorthand for --output json)
      --output string   Output format: text|json|yaml (--json is shorthand for --output json) (default "text")
```

### SEE ALSO

* [symfritz](#symfritz)	 - Administer, analyse, and control an AVM FRITZ!Box
* [symfritz config detect](#symfritz-config-detect)	 - Detect the local FRITZ!Box on the network
* [symfritz config init](#symfritz-config-init)	 - Write default config to ~/.config/symfritz/config.toml


---

## symfritz config detect

Detect the local FRITZ!Box on the network

### Synopsis

Detect attempts to find a FRITZ!Box on the local network by:
  1. Checking if the configured host resolves to a private IP
  2. Probing the system default gateway
  3. Trying common FRITZ!Box default IPs

This is useful when 'fritz.box' resolves to a public IP instead of your local
FRITZ!Box, causing connection timeouts.

```
symfritz config detect [flags]
```

### Options

```
  -h, --help   help for detect
      --json   Output as JSON
```

### Options inherited from parent commands

```
      --output string   Output format: text|json|yaml (--json is shorthand for --output json) (default "text")
```

### SEE ALSO

* [symfritz config](#symfritz-config)	 - Manage symfritz configuration


---

## symfritz config init

Write default config to ~/.config/symfritz/config.toml

```
symfritz config init [flags]
```

### Options

```
      --force   overwrite existing config file
  -h, --help    help for init
```

### Options inherited from parent commands

```
      --json            Output as JSON (shorthand for --output json)
      --output string   Output format: text|json|yaml (--json is shorthand for --output json) (default "text")
```

### SEE ALSO

* [symfritz config](#symfritz-config)	 - Manage symfritz configuration


---

## symfritz detect

Detect the local FRITZ!Box on the network

### Synopsis

Detect attempts to find a FRITZ!Box on the local network by:
  1. Checking if the configured host resolves to a private IP
  2. Probing the system default gateway
  3. Trying common FRITZ!Box default IPs

This is useful when 'fritz.box' resolves to a public IP instead of your local
FRITZ!Box, causing connection timeouts.

```
symfritz detect [flags]
```

### Options

```
  -h, --help   help for detect
      --json   Output as JSON
```

### Options inherited from parent commands

```
      --output string   Output format: text|json|yaml (--json is shorthand for --output json) (default "text")
```

### SEE ALSO

* [symfritz](#symfritz)	 - Administer, analyse, and control an AVM FRITZ!Box


---

## symfritz diagnose

End-to-end reachability check for a host (name, MAC, or IP)

### Synopsis

Diagnose resolves a host via the FRITZ!Box host table, then checks it
end-to-end from this machine: is it known, active, on LAN or WLAN, does its name
resolve via DNS, and are the relevant TCP ports reachable.

Default ports probed: 22 (SSH), 5900 (VNC/Screen Sharing), 8001 (Paperless).
Override with --port (repeatable). A closed default port is only a warning; a
port named with --port must be open.

```
symfritz diagnose <host> [flags]
```

### Options

```
  -h, --help        help for diagnose
      --json        Output as JSON
      --port ints   TCP port to probe (repeatable; replaces default ports 22, 5900, 8001)
```

### Options inherited from parent commands

```
      --output string   Output format: text|json|yaml (--json is shorthand for --output json) (default "text")
```

### SEE ALSO

* [symfritz](#symfritz)	 - Administer, analyse, and control an AVM FRITZ!Box
* [symfritz diagnose router](#symfritz-diagnose-router)	 - Detect and diagnose the local FRITZ!Box router


---

## symfritz diagnose router

Detect and diagnose the local FRITZ!Box router

### Synopsis

Detect the local FRITZ!Box and run end-to-end diagnosis on it.

When SYMFRITZ_HOST is set, skips discovery and diagnoses that explicit host
directly.

```
symfritz diagnose router [flags]
```

### Options

```
  -h, --help        help for router
      --json        Output as JSON
      --port ints   TCP port to probe (repeatable; replaces router defaults 49000, 49443, 80, 443)
```

### Options inherited from parent commands

```
      --output string   Output format: text|json|yaml (--json is shorthand for --output json) (default "text")
```

### SEE ALSO

* [symfritz diagnose](#symfritz-diagnose)	 - End-to-end reachability check for a host (name, MAC, or IP)


---

## symfritz dial

Instruct the FRITZ!Box to dial a phone number

```
symfritz dial <number> [flags]
```

### Options

```
  -h, --help   help for dial
```

### Options inherited from parent commands

```
      --json            Output as JSON (shorthand for --output json)
      --output string   Output format: text|json|yaml (--json is shorthand for --output json) (default "text")
```

### SEE ALSO

* [symfritz](#symfritz)	 - Administer, analyse, and control an AVM FRITZ!Box


---

## symfritz dns

Compare router, DHCP and client DNS paths for one selected name

```
symfritz dns <hostname> [flags]
```

### Options

```
      --expected-ip string     Expected host IP; performs one host-table lookup, not an inventory scan
  -h, --help                   help for dns
      --router-dns-ip string   Router DNS IP when the configured router is a hostname; never guessed via public DNS
```

### Options inherited from parent commands

```
      --json            Output as JSON (shorthand for --output json)
      --output string   Output format: text|json|yaml (--json is shorthand for --output json) (default "text")
```

### SEE ALSO

* [symfritz](#symfritz)	 - Administer, analyse, and control an AVM FRITZ!Box


---

## symfritz doctor

Check symfritz configuration, credentials, and box connectivity

### Synopsis

Check the local symfritz setup and its FRITZ!Box connection.

The command verifies the global config file, credential resolution, TR-064
service discovery, and session login. Smart-home availability is probed when
the authenticated AHA endpoint reports actors.

```
symfritz doctor [flags]
```

### Options

```
  -h, --help   help for doctor
```

### Options inherited from parent commands

```
      --json            Output as JSON (shorthand for --output json)
      --output string   Output format: text|json|yaml (--json is shorthand for --output json) (default "text")
```

### SEE ALSO

* [symfritz](#symfritz)	 - Administer, analyse, and control an AVM FRITZ!Box


---

## symfritz dsl

Show DSL line statistics (noise margin, attenuation, max bit rate)

```
symfritz dsl [flags]
```

### Options

```
  -h, --help   help for dsl
      --json   Output as JSON
```

### Options inherited from parent commands

```
      --output string   Output format: text|json|yaml (--json is shorthand for --output json) (default "text")
```

### SEE ALSO

* [symfritz](#symfritz)	 - Administer, analyse, and control an AVM FRITZ!Box


---

## symfritz firmware

Check and install box-selected official firmware

### Options

```
  -h, --help   help for firmware
```

### Options inherited from parent commands

```
      --json            Output as JSON (shorthand for --output json)
      --output string   Output format: text|json|yaml (--json is shorthand for --output json) (default "text")
```

### SEE ALSO

* [symfritz](#symfritz)	 - Administer, analyse, and control an AVM FRITZ!Box
* [symfritz firmware check](#symfritz-firmware-check)	 - Refresh firmware availability with bounded cancellable polling
* [symfritz firmware install](#symfritz-firmware-install)	 - Install the box-selected Release update; back up first and expect connectivity loss
* [symfritz firmware status](#symfritz-firmware-status)	 - Read firmware status without refreshing availability


---

## symfritz firmware check

Refresh firmware availability with bounded cancellable polling

```
symfritz firmware check [flags]
```

### Options

```
  -h, --help   help for check
```

### Options inherited from parent commands

```
      --json            Output as JSON (shorthand for --output json)
      --output string   Output format: text|json|yaml (--json is shorthand for --output json) (default "text")
```

### SEE ALSO

* [symfritz firmware](#symfritz-firmware)	 - Check and install box-selected official firmware


---

## symfritz firmware install

Install the box-selected Release update; back up first and expect connectivity loss

```
symfritz firmware install [flags]
```

### Options

```
  -h, --help     help for install
      --verify   Poll original model/serial and offered version after acceptance
      --yes      Confirm installation after backup and connectivity-loss preflight
```

### Options inherited from parent commands

```
      --json            Output as JSON (shorthand for --output json)
      --output string   Output format: text|json|yaml (--json is shorthand for --output json) (default "text")
```

### SEE ALSO

* [symfritz firmware](#symfritz-firmware)	 - Check and install box-selected official firmware


---

## symfritz firmware status

Read firmware status without refreshing availability

```
symfritz firmware status [flags]
```

### Options

```
  -h, --help   help for status
```

### Options inherited from parent commands

```
      --json            Output as JSON (shorthand for --output json)
      --output string   Output format: text|json|yaml (--json is shorthand for --output json) (default "text")
```

### SEE ALSO

* [symfritz firmware](#symfritz-firmware)	 - Check and install box-selected official firmware


---

## symfritz hangup

Hang up any active call initiated by dial

```
symfritz hangup [flags]
```

### Options

```
  -h, --help   help for hangup
```

### Options inherited from parent commands

```
      --json            Output as JSON (shorthand for --output json)
      --output string   Output format: text|json|yaml (--json is shorthand for --output json) (default "text")
```

### SEE ALSO

* [symfritz](#symfritz)	 - Administer, analyse, and control an AVM FRITZ!Box


---

## symfritz help

Help about any command

### Synopsis

Help provides help for any command in the application.
Simply type symfritz help [path to command] for full details.

```
symfritz help [command] [flags]
```

### Options

```
  -h, --help   help for help
```

### Options inherited from parent commands

```
      --json            Output as JSON (shorthand for --output json)
      --output string   Output format: text|json|yaml (--json is shorthand for --output json) (default "text")
```

### SEE ALSO

* [symfritz](#symfritz)	 - Administer, analyse, and control an AVM FRITZ!Box


---

## symfritz home

DECT smart-home actors (switches, thermostats)

### Options

```
  -h, --help   help for home
```

### Options inherited from parent commands

```
      --json            Output as JSON (shorthand for --output json)
      --output string   Output format: text|json|yaml (--json is shorthand for --output json) (default "text")
```

### SEE ALSO

* [symfritz](#symfritz)	 - Administer, analyse, and control an AVM FRITZ!Box
* [symfritz home list](#symfritz-home-list)	 - List DECT actors with AIN, name, and state
* [symfritz home switch](#symfritz-home-switch)	 - Turn a switch actor on or off
* [symfritz home temp](#symfritz-home-temp)	 - Set the target temperature for a thermostat


---

## symfritz home list

List DECT actors with AIN, name, and state

```
symfritz home list [flags]
```

### Options

```
  -h, --help    help for list
      --json    Output as JSON
      --tr064   Use TR-064 Homeauto API
```

### Options inherited from parent commands

```
      --output string   Output format: text|json|yaml (--json is shorthand for --output json) (default "text")
```

### SEE ALSO

* [symfritz home](#symfritz-home)	 - DECT smart-home actors (switches, thermostats)


---

## symfritz home switch

Turn a switch actor on or off

```
symfritz home switch <ain> <on|off> [flags]
```

### Options

```
  -h, --help    help for switch
      --tr064   Use TR-064 Homeauto API
```

### Options inherited from parent commands

```
      --json            Output as JSON (shorthand for --output json)
      --output string   Output format: text|json|yaml (--json is shorthand for --output json) (default "text")
```

### SEE ALSO

* [symfritz home](#symfritz-home)	 - DECT smart-home actors (switches, thermostats)


---

## symfritz home temp

Set the target temperature for a thermostat

```
symfritz home temp <ain> <celsius|on|off> [flags]
```

### Options

```
  -h, --help   help for temp
```

### Options inherited from parent commands

```
      --json            Output as JSON (shorthand for --output json)
      --output string   Output format: text|json|yaml (--json is shorthand for --output json) (default "text")
```

### SEE ALSO

* [symfritz home](#symfritz-home)	 - DECT smart-home actors (switches, thermostats)


---

## symfritz hosts

FRITZ!Box host table (LAN/WLAN devices)

### Options

```
  -h, --help   help for hosts
      --json   Output as JSON
```

### Options inherited from parent commands

```
      --output string   Output format: text|json|yaml (--json is shorthand for --output json) (default "text")
```

### SEE ALSO

* [symfritz](#symfritz)	 - Administer, analyse, and control an AVM FRITZ!Box
* [symfritz hosts active](#symfritz-hosts-active)	 - List only currently active hosts
* [symfritz hosts get](#symfritz-hosts-get)	 - Show one host by name, --mac, or --ip
* [symfritz hosts list](#symfritz-hosts-list)	 - List all known hosts
* [symfritz hosts pin](#symfritz-hosts-pin)	 - Always assign the same IPv4 address to a host (best-effort, fragile)
* [symfritz hosts unpin](#symfritz-hosts-unpin)	 - Stop always assigning the same IPv4 address to a host (best-effort, fragile)


---

## symfritz hosts active

List only currently active hosts

```
symfritz hosts active [flags]
```

### Options

```
  -h, --help   help for active
```

### Options inherited from parent commands

```
      --json            Output as JSON
      --output string   Output format: text|json|yaml (--json is shorthand for --output json) (default "text")
```

### SEE ALSO

* [symfritz hosts](#symfritz-hosts)	 - FRITZ!Box host table (LAN/WLAN devices)


---

## symfritz hosts get

Show one host by name, --mac, or --ip

```
symfritz hosts get [name] [flags]
```

### Options

```
  -h, --help         help for get
      --ip string    Look up by IP address
      --mac string   Look up by MAC address
```

### Options inherited from parent commands

```
      --json            Output as JSON
      --output string   Output format: text|json|yaml (--json is shorthand for --output json) (default "text")
```

### SEE ALSO

* [symfritz hosts](#symfritz-hosts)	 - FRITZ!Box host table (LAN/WLAN devices)


---

## symfritz hosts list

List all known hosts

```
symfritz hosts list [flags]
```

### Options

```
  -h, --help   help for list
```

### Options inherited from parent commands

```
      --json            Output as JSON
      --output string   Output format: text|json|yaml (--json is shorthand for --output json) (default "text")
```

### SEE ALSO

* [symfritz hosts](#symfritz-hosts)	 - FRITZ!Box host table (LAN/WLAN devices)


---

## symfritz hosts pin

Always assign the same IPv4 address to a host (best-effort, fragile)

### Synopsis

Enable 'Always assign this network device the same IPv4 address' for one host.

TR-064 has no action for this setting, so symfritz uses the web UI's
data.lua endpoint. WARNING: This is a best-effort, version-fragile API that
AVM may change with any FRITZ!OS update. The setting is read back after the
change and the command fails if the box did not apply it.

```
symfritz hosts pin [name] [flags]
```

### Options

```
  -h, --help         help for pin
      --ip string    Look up by IP address
      --mac string   Look up by MAC address
```

### Options inherited from parent commands

```
      --json            Output as JSON (shorthand for --output json)
      --output string   Output format: text|json|yaml (--json is shorthand for --output json) (default "text")
```

### SEE ALSO

* [symfritz hosts](#symfritz-hosts)	 - FRITZ!Box host table (LAN/WLAN devices)


---

## symfritz hosts unpin

Stop always assigning the same IPv4 address to a host (best-effort, fragile)

### Synopsis

Disable 'Always assign this network device the same IPv4 address' for one host.

Uses the version-fragile data.lua endpoint like 'hosts pin' and verifies the
result by reading the setting back.

```
symfritz hosts unpin [name] [flags]
```

### Options

```
  -h, --help         help for unpin
      --ip string    Look up by IP address
      --mac string   Look up by MAC address
```

### Options inherited from parent commands

```
      --json            Output as JSON (shorthand for --output json)
      --output string   Output format: text|json|yaml (--json is shorthand for --output json) (default "text")
```

### SEE ALSO

* [symfritz hosts](#symfritz-hosts)	 - FRITZ!Box host table (LAN/WLAN devices)


---

## symfritz log

Show FRITZ!Box system event log

```
symfritz log [flags]
```

### Options

```
      --filter string   Filter by category (all, sys, net, fon, wlan, usb) (default "all")
  -h, --help            help for log
      --json            Output as JSON
```

### Options inherited from parent commands

```
      --output string   Output format: text|json|yaml (--json is shorthand for --output json) (default "text")
```

### SEE ALSO

* [symfritz](#symfritz)	 - Administer, analyse, and control an AVM FRITZ!Box


---

## symfritz mcp

Start the MCP stdio server

### Synopsis

Start a JSON-RPC 2.0 MCP server over stdin/stdout for use with AI agents.

```
symfritz mcp [flags]
```

### Options

```
  -h, --help   help for mcp
```

### Options inherited from parent commands

```
      --json            Output as JSON (shorthand for --output json)
      --output string   Output format: text|json|yaml (--json is shorthand for --output json) (default "text")
```

### SEE ALSO

* [symfritz](#symfritz)	 - Administer, analyse, and control an AVM FRITZ!Box


---

## symfritz mesh

Show the mesh topology (nodes, repeaters, links)

```
symfritz mesh [flags]
```

### Options

```
  -h, --help   help for mesh
      --json   Output as JSON
```

### Options inherited from parent commands

```
      --output string   Output format: text|json|yaml (--json is shorthand for --output json) (default "text")
```

### SEE ALSO

* [symfritz](#symfritz)	 - Administer, analyse, and control an AVM FRITZ!Box


---

## symfritz ports

List the IPv4 port forwardings of the box

### Synopsis

List the ports the box forwards from the internet to a device in the home
network. The table joins consecutive ports of a device to a range; JSON and
YAML list every port.

Read-only: the box lets a device add forwardings only for itself.

```
symfritz ports [flags]
```

### Options

```
  -h, --help   help for ports
      --json   Output as JSON
```

### Options inherited from parent commands

```
      --output string   Output format: text|json|yaml (--json is shorthand for --output json) (default "text")
```

### SEE ALSO

* [symfritz](#symfritz)	 - Administer, analyse, and control an AVM FRITZ!Box


---

## symfritz reboot

Reboot the FRITZ!Box

```
symfritz reboot [flags]
```

### Options

```
  -h, --help   help for reboot
      --yes    Confirm the reboot
```

### Options inherited from parent commands

```
      --json            Output as JSON (shorthand for --output json)
      --output string   Output format: text|json|yaml (--json is shorthand for --output json) (default "text")
```

### SEE ALSO

* [symfritz](#symfritz)	 - Administer, analyse, and control an AVM FRITZ!Box


---

## symfritz scrape

Fetch a data.lua page (best-effort, fragile)

### Synopsis

Fetch raw JSON from the FRITZ!Box internal data.lua endpoint.

WARNING: This is a best-effort, version-fragile API.
AVM frequently changes the data.lua structure, endpoints, and variables
across FRITZ!OS updates. Use TR-064 or AHA whenever possible instead.

Arguments are passed as Key=Value POST parameters.

Examples:
  symfritz scrape netDev
  symfritz scrape dslStats

```
symfritz scrape <page> [Key=Value ...] [flags]
```

### Options

```
  -h, --help   help for scrape
```

### Options inherited from parent commands

```
      --json            Output as JSON (shorthand for --output json)
      --output string   Output format: text|json|yaml (--json is shorthand for --output json) (default "text")
```

### SEE ALSO

* [symfritz](#symfritz)	 - Administer, analyse, and control an AVM FRITZ!Box


---

## symfritz services

Discover TR-064 services advertised by the box (tr64desc.xml)

With the name of a service, list its actions and their arguments for
`symfritz call`. The box describes them itself; neither form needs a password.

```
symfritz services [service] [flags]
```

### Options

```
  -h, --help   help for services
      --json   Output as JSON
```

### Options inherited from parent commands

```
      --output string   Output format: text|json|yaml (--json is shorthand for --output json) (default "text")
```

### SEE ALSO

* [symfritz](#symfritz)	 - Administer, analyse, and control an AVM FRITZ!Box


---

## symfritz status

Show a box overview (model, firmware, connection, external IP, CPU temperature)

```
symfritz status [flags]
```

### Options

```
      --cpu    Show CPU temperatures (experimental)
  -h, --help   help for status
      --json   Output as JSON
```

### Options inherited from parent commands

```
      --output string   Output format: text|json|yaml (--json is shorthand for --output json) (default "text")
```

### SEE ALSO

* [symfritz](#symfritz)	 - Administer, analyse, and control an AVM FRITZ!Box


---

## symfritz traffic

Show WAN traffic statistics

### Synopsis

Show downstream/upstream traffic by category. When --watch is set,
re-poll and append snapshots at the configured --interval until Ctrl-C.
In JSON mode (--json or --output json), --watch streams one compact JSON object
per line (NDJSON).

Examples:
  symfritz traffic                     # one-shot snapshot
  symfritz traffic --watch             # append snapshots periodically (exits on Ctrl-C)
  symfritz traffic --watch --json      # stream NDJSON objects (one per line)
  symfritz traffic --watch --interval 5s

```
symfritz traffic [flags]
```

### Options

```
  -h, --help                help for traffic
      --interval duration   Polling interval for --watch mode (default 2s)
      --json                Output as JSON
      --watch               Continuously re-poll and append snapshots until Ctrl-C
```

### Options inherited from parent commands

```
      --output string   Output format: text|json|yaml (--json is shorthand for --output json) (default "text")
```

### SEE ALSO

* [symfritz](#symfritz)	 - Administer, analyse, and control an AVM FRITZ!Box


---

## symfritz version

Print version

With `--check`, JSON and YAML contain the result as `update`: `available`, and
`version` and `url` if there is a newer release, or `error` if the check failed.

```
symfritz version [flags]
```

### Options

```
      --check   Check for updates on GitHub
  -h, --help    help for version
      --json    Emit version as machine-readable JSON
```

### Options inherited from parent commands

```
      --output string   Output format: text|json|yaml (--json is shorthand for --output json) (default "text")
```

### SEE ALSO

* [symfritz](#symfritz)	 - Administer, analyse, and control an AVM FRITZ!Box


---

## symfritz wlan

WLAN radios, clients, and guest network

### Options

```
      --guest-index int   WLANConfiguration index of the guest radio (default 3)
  -h, --help              help for wlan
      --json              Output as JSON
```

### Options inherited from parent commands

```
      --output string   Output format: text|json|yaml (--json is shorthand for --output json) (default "text")
```

### SEE ALSO

* [symfritz](#symfritz)	 - Administer, analyse, and control an AVM FRITZ!Box
* [symfritz wlan clients](#symfritz-wlan-clients)	 - List devices associated with the WLAN radios
* [symfritz wlan guest](#symfritz-wlan-guest)	 - Guest WLAN status/enable/disable
* [symfritz wlan radios](#symfritz-wlan-radios)	 - List WLAN radios (SSID, band, channel, state)


---

## symfritz wlan clients

List devices associated with the WLAN radios

```
symfritz wlan clients [flags]
```

### Options

```
  -h, --help   help for clients
```

### Options inherited from parent commands

```
      --guest-index int   WLANConfiguration index of the guest radio (default 3)
      --json              Output as JSON
      --output string     Output format: text|json|yaml (--json is shorthand for --output json) (default "text")
```

### SEE ALSO

* [symfritz wlan](#symfritz-wlan)	 - WLAN radios, clients, and guest network


---

## symfritz wlan guest

Guest WLAN status/enable/disable

### Options

```
  -h, --help   help for guest
```

### Options inherited from parent commands

```
      --guest-index int   WLANConfiguration index of the guest radio (default 3)
      --json              Output as JSON
      --output string     Output format: text|json|yaml (--json is shorthand for --output json) (default "text")
```

### SEE ALSO

* [symfritz wlan](#symfritz-wlan)	 - WLAN radios, clients, and guest network
* [symfritz wlan guest off](#symfritz-wlan-guest-off)	 - Disable guest WLAN
* [symfritz wlan guest on](#symfritz-wlan-guest-on)	 - Enable guest WLAN
* [symfritz wlan guest status](#symfritz-wlan-guest-status)	 - Show guest WLAN state


---

## symfritz wlan guest off

Disable guest WLAN

```
symfritz wlan guest off [flags]
```

### Options

```
  -h, --help   help for off
```

### Options inherited from parent commands

```
      --guest-index int   WLANConfiguration index of the guest radio (default 3)
      --json              Output as JSON
      --output string     Output format: text|json|yaml (--json is shorthand for --output json) (default "text")
```

### SEE ALSO

* [symfritz wlan guest](#symfritz-wlan-guest)	 - Guest WLAN status/enable/disable


---

## symfritz wlan guest on

Enable guest WLAN

```
symfritz wlan guest on [flags]
```

### Options

```
  -h, --help   help for on
```

### Options inherited from parent commands

```
      --guest-index int   WLANConfiguration index of the guest radio (default 3)
      --json              Output as JSON
      --output string     Output format: text|json|yaml (--json is shorthand for --output json) (default "text")
```

### SEE ALSO

* [symfritz wlan guest](#symfritz-wlan-guest)	 - Guest WLAN status/enable/disable


---

## symfritz wlan guest status

Show guest WLAN state

```
symfritz wlan guest status [flags]
```

### Options

```
  -h, --help   help for status
```

### Options inherited from parent commands

```
      --guest-index int   WLANConfiguration index of the guest radio (default 3)
      --json              Output as JSON
      --output string     Output format: text|json|yaml (--json is shorthand for --output json) (default "text")
```

### SEE ALSO

* [symfritz wlan guest](#symfritz-wlan-guest)	 - Guest WLAN status/enable/disable


---

## symfritz wlan radios

List WLAN radios (SSID, band, channel, state)

```
symfritz wlan radios [flags]
```

### Options

```
  -h, --help   help for radios
```

### Options inherited from parent commands

```
      --guest-index int   WLANConfiguration index of the guest radio (default 3)
      --json              Output as JSON
      --output string     Output format: text|json|yaml (--json is shorthand for --output json) (default "text")
```

### SEE ALSO

* [symfritz wlan](#symfritz-wlan)	 - WLAN radios, clients, and guest network


---

## symfritz wol

Send a Wake-on-LAN packet via the FRITZ!Box

### Synopsis

Wake a host by name/IP (resolved via the host table) or by explicit --mac.

```
symfritz wol [host] [flags]
```

### Options

```
  -h, --help         help for wol
      --mac string   Target MAC address
```

### Options inherited from parent commands

```
      --json            Output as JSON (shorthand for --output json)
      --output string   Output format: text|json|yaml (--json is shorthand for --output json) (default "text")
```

### SEE ALSO

* [symfritz](#symfritz)	 - Administer, analyse, and control an AVM FRITZ!Box


---

