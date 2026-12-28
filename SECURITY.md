# Security Policy

## Reporting a vulnerability

Please report security issues privately to **justus@premium-bnb.de** rather than
opening a public issue. You will get an acknowledgement within a few days.

## Scope & handling notes

`symfritz` holds FRITZ!Box credentials and can change router and smart-home state.

- **Credentials**: store the password with `symfritz auth login`, which keeps it
  in the macOS Keychain or symvault and verifies it before saving. The
  resolution order is `SYMFRITZ_PASSWORD` env → symvault (`password_ref`) →
  Keychain (`keychain = true`) → plaintext `password` in config. The plaintext
  option is the least secure and only for convenience; `config init` leaves the
  config file `0600`, also when `--force` replaces an existing one. symvault and
  the Keychain are accessed via their CLIs, and secrets are passed to them over
  stdin (not argv) where possible.
- **Untrusted directories**: `.symfritz.toml` in the working directory is ignored
  unless `SYMFRITZ_PROJECT_CONFIG=true` is set.
- **Router discovery**: `diagnose router` sends the login only to the configured
  box. Any other router it finds is checked without credentials.
- **Least privilege**: use a dedicated FRITZ!Box user limited to the permissions
  you need, not the admin account.
- **TLS**: `use_tls = true` is enabled by default, securing TR-064 (port 49443)
  and web sessions (port 443) using Trust-On-First-Use (TOFU) SHA-256 SPKI
  public key pinning stored in `~/.config/symfritz/pins.json`. If the TLS
  endpoints (443/49443) do not answer, symfritz stops. Only with
  `allow_http_fallback = true` does it continue over HTTP, with a warning.
  `insecure_tls = true` can be set to disable certificate pinning for legacy
  setups, and `use_tls = false` disables TLS entirely.
- **No telemetry**: the tool talks only to the configured box (and, for
  `version --check`, the GitHub releases API).
