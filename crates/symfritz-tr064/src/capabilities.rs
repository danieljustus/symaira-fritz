use std::{
    collections::BTreeMap,
    io::Read,
    net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs},
    str, thread,
    time::Duration,
};

use crate::{Client, ClientError, CnonceSource, Method, Request, Response, Service, Transport};
use roxmltree::Document;
use serde::{Deserialize, Serialize};

const MAX_DIAGNOSIS_WORKERS: usize = 8;
pub const MESH_RESPONSE_LIMIT: usize = 8 << 20;

/// Upper bound accepted for router-supplied table counts.
///
/// `GetHostNumberOfEntries` (`NewHostNumberOfEntries`) and
/// `GetTotalAssociations` (`NewTotalAssociations`) are parsed straight from
/// the box's SOAP response, and the value drives both a vector reservation
/// and a loop that issues one indexed request per entry. Without a bound, a
/// box — or an on-path attacker on the LAN — answering `usize::MAX` aborts
/// the process inside `Vec::with_capacity`, while a large allocatable value
/// turns the index loop into an unbounded request storm.
///
/// The bound is validated before any allocation or indexed request. It is
/// deliberately generous: real FRITZ!Box host tables and per-radio WLAN
/// association lists stay in the low hundreds even on busy networks, so
/// 4096 rejects every implausible count while keeping the worst-case
/// reservation under a mebibyte and the worst-case index loop at 4096
/// sequential, individually bounded SOAP calls. Missing counts, non-numeric
/// counts, and counts above the bound are rejected with a controlled
/// [`ClientError::TableEnumeration`], classified as a transport error.
pub const MAX_TABLE_ENTRIES: usize = 4096;

/// Error categories shared by typed capability reports.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorKind {
    Unauthorized,
    ServiceUnavailable,
    UnsupportedAction,
    Timeout,
    Transport,
    Internal,
    #[default]
    Unknown,
}

/// Classify a protocol error without exposing transport implementation details.
#[must_use]
pub fn error_kind(error: &ClientError) -> ErrorKind {
    match error {
        ClientError::UnauthorizedChallenge => ErrorKind::Unauthorized,
        ClientError::Call { source, .. } => error_kind(source),
        ClientError::SoapFault { status: 401, .. } => ErrorKind::Unauthorized,
        ClientError::SoapFault {
            code, description, ..
        } => match code {
            401 | 402 => ErrorKind::UnsupportedAction,
            606 => ErrorKind::Unauthorized,
            713 | 714 => ErrorKind::ServiceUnavailable,
            501 | 603 | 820 => ErrorKind::Internal,
            _ if description.to_ascii_lowercase().contains("invalid action") => {
                ErrorKind::UnsupportedAction
            }
            _ if description.to_ascii_lowercase().contains("no such entry") => {
                ErrorKind::ServiceUnavailable
            }
            _ => ErrorKind::Unknown,
        },
        ClientError::Transport(message) => {
            let message = message.to_ascii_lowercase();
            if message.contains("http 401") {
                ErrorKind::Unauthorized
            } else if message.contains("timeout") || message.contains("timed out") {
                ErrorKind::Timeout
            } else {
                ErrorKind::Transport
            }
        }
        ClientError::TableEnumeration(_) => ErrorKind::Transport,
        ClientError::Cnonce(_) => ErrorKind::Internal,
        ClientError::DiscoveryHttpStatus(_) | ClientError::Discovery(_) => {
            ErrorKind::ServiceUnavailable
        }
        ClientError::SoapParse(_) => ErrorKind::Internal,
    }
}

fn is_unauthorized(error: &ClientError) -> bool {
    error_kind(error) == ErrorKind::Unauthorized
}

fn is_unsupported(error: &ClientError) -> bool {
    error_kind(error) == ErrorKind::UnsupportedAction
}

/// High-level overview assembled from four independent TR-064 queries.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct Status {
    pub model_name: String,
    pub firmware_version: String,
    pub external_ip: String,
    pub connection_state: String,
    pub uptime: String,
    pub update_available: String,
    pub partial: bool,
    pub errors: Vec<StatusError>,
}

/// One failed sub-query in a [`Status`] report.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct StatusError {
    pub service: String,
    pub action: String,
    pub message: String,
    pub kind: ErrorKind,
}

impl std::fmt::Display for StatusError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "{}/{}: {}",
            self.service, self.action, self.message
        )
    }
}

/// Failure returned when a status report has no useful primary data.
///
/// The best-effort report is retained alongside the original prioritized
/// protocol error so callers can inspect both the partial data and its cause.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StatusFailure {
    pub status: Status,
    pub source: ClientError,
}

impl std::fmt::Display for StatusFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.source.fmt(formatter)
    }
}

impl std::error::Error for StatusFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}

/// Firmware update availability from the UserInterface service.
impl<T: Transport, C: CnonceSource> Client<T, C> {
    /// Fetch the box overview. Partial failures are retained in `Status`; an
    /// error is returned only when no useful primary data was obtained.
    ///
    /// The error is intentionally report-carrying so callers do not lose the
    /// data collected before a total failure.
    #[allow(clippy::result_large_err)]
    pub fn status(&mut self) -> Result<Status, StatusFailure> {
        let mut failures = Vec::new();
        let device = self.overview_part(&mut failures, "DeviceInfo", "GetInfo", |client| {
            client.call(&Service::device_info(), "GetInfo", &BTreeMap::new())
        });
        let connection = self.overview_part(&mut failures, "WANConnection", "GetInfo", |client| {
            client.wan_connection_call("GetInfo")
        });
        let address = self.overview_part(
            &mut failures,
            "WANConnection",
            "GetExternalIPAddress",
            |client| client.wan_connection_call("GetExternalIPAddress"),
        );
        let update_available = self.overview_part(
            &mut failures,
            "UserInterface",
            "GetInfo",
            Self::update_available,
        );
        let (errors, original_errors): (Vec<_>, Vec<_>) = failures.into_iter().unzip();
        let value = |values: &BTreeMap<String, String>, name: &str| {
            values.get(name).cloned().unwrap_or_default()
        };
        let status = Status {
            model_name: value(&device, "NewModelName"),
            firmware_version: value(&device, "NewSoftwareVersion"),
            external_ip: value(&address, "NewExternalIPAddress"),
            connection_state: value(&connection, "NewConnectionStatus"),
            uptime: value(&device, "NewUpTime"),
            update_available,
            partial: !errors.is_empty(),
            errors,
        };
        let no_primary_data = status.model_name.is_empty()
            && status.firmware_version.is_empty()
            && status.external_ip.is_empty()
            && status.connection_state.is_empty()
            && status.uptime.is_empty();
        if status.errors.len() == 4 || (no_primary_data && status.partial) {
            let source = original_errors
                .iter()
                .find(|error| is_unauthorized(error))
                .or_else(|| original_errors.first())
                .cloned()
                .unwrap_or_else(|| {
                    ClientError::Transport("all status sub-queries failed".to_owned())
                });
            return Err(StatusFailure { status, source });
        }
        Ok(status)
    }

    /// Runs one part of the overview. Once the box stays silent or rejects the
    /// login, the remaining parts report that too, without another request.
    fn overview_part<V: Default>(
        &mut self,
        failures: &mut Vec<(StatusError, ClientError)>,
        service: &str,
        action: &str,
        query: impl FnOnce(&mut Self) -> Result<V, ClientError>,
    ) -> V {
        let result = match failures.last() {
            Some((_, error)) if is_final(error) => Err(error.clone()),
            _ => query(self),
        };
        result.unwrap_or_else(|error| {
            failures.push((StatusError::from_error(service, action, &error), error));
            V::default()
        })
    }

    /// Check whether a firmware upgrade is available.
    pub fn update_available(&mut self) -> Result<String, ClientError> {
        let response = self.call(&Service::user_interface(), "GetInfo", &BTreeMap::new())?;
        if response
            .get("NewUpgradeAvailable")
            .is_some_and(|value| value == "1")
        {
            Ok(response
                .get("NewX_AVM-DE_Version")
                .cloned()
                .unwrap_or_default())
        } else {
            Ok(String::new())
        }
    }

    fn wan_connection_call(
        &mut self,
        action: &str,
    ) -> Result<BTreeMap<String, String>, ClientError> {
        self.wan_connection(action).map(|(_, response)| response)
    }

    /// Ask the service of the internet connection in use, and name it.
    pub(crate) fn wan_connection(
        &mut self,
        action: &str,
    ) -> Result<(Service, BTreeMap<String, String>), ClientError> {
        let (ip, ppp) = (Service::wan_ip_connection(), Service::wan_ppp_connection());
        match self.call(&ip, action, &BTreeMap::new()) {
            Ok(response) => Ok((ip, response)),
            Err(error) if is_unsupported(&error) => {
                match self.call(&ppp, action, &BTreeMap::new()) {
                    Ok(response) => Ok((ppp, response)),
                    Err(fallback) => Err(ClientError::Transport(format!(
                        "WANIPConnection.{action} failed: {error}; WANPPPConnection.{action} fallback failed: {fallback}"
                    ))),
                }
            }
            Err(error) => Err(error),
        }
    }

    /// Return the full host table, using the bulk endpoint before indexed SOAP.
    ///
    /// When the bulk endpoint fails, the indexed fallback validates the
    /// router-supplied count against [`MAX_TABLE_ENTRIES`]; a rejected count
    /// propagates here as a controlled error instead of an allocation or an
    /// unbounded index loop.
    pub fn hosts(&mut self) -> Result<Vec<Host>, ClientError> {
        match self.bulk_hosts() {
            // The index can still answer if only the list file takes too long.
            Err(error)
                if is_final(&error)
                    && (matches!(error, ClientError::Call { .. }) || is_unauthorized(&error)) =>
            {
                Err(error)
            }
            Err(_) => self.hosts_from_index(),
            hosts => hosts,
        }
    }

    fn bulk_hosts(&mut self) -> Result<Vec<Host>, ClientError> {
        let response = self.call(
            &Service::hosts(),
            "X_AVM-DE_GetHostListPath",
            &BTreeMap::new(),
        )?;
        let path = response
            .get("NewX_AVM-DE_HostListPath")
            .or_else(|| response.get("NewHostListPath"))
            .filter(|path| !path.is_empty())
            .ok_or_else(|| {
                ClientError::Transport("tr064: GetHostListPath returned empty path".to_owned())
            })?;
        let url = absolute_path(self.base_url(), path)?;
        let response = self.authenticated_get(&url)?;
        parse_host_list(&response.body)
            .map_err(|error| ClientError::Transport(format!("parsing host list: {error}")))
    }

    fn hosts_from_index(&mut self) -> Result<Vec<Host>, ClientError> {
        let count = self.call(
            &Service::hosts(),
            "GetHostNumberOfEntries",
            &BTreeMap::new(),
        )?;
        let count = checked_table_count(
            count.get("NewHostNumberOfEntries"),
            "NewHostNumberOfEntries",
        )?;
        let mut hosts = Vec::new();
        hosts.try_reserve(count).map_err(|error| {
            ClientError::TableEnumeration(format!(
                "tr064: reserving {count} host entries failed: {error}"
            ))
        })?;
        for index in 0..count {
            let args = BTreeMap::from([(String::from("NewIndex"), index.to_string())]);
            let entry = self.call(&Service::hosts(), "GetGenericHostEntry", &args);
            if let Some(entry) = optional_row(entry)? {
                hosts.push(Host::from_entry(&entry));
            }
        }
        Ok(hosts)
    }

    /// Return only active entries, preserving table order.
    pub fn active_hosts(&mut self) -> Result<Vec<Host>, ClientError> {
        Ok(self
            .hosts()?
            .into_iter()
            .filter(|host| host.active)
            .collect())
    }

    /// Look up one host through the Hosts service's MAC index.
    pub fn host_by_mac(&mut self, mac: &str) -> Result<Host, ClientError> {
        let mac = box_mac(mac);
        let args = BTreeMap::from([(String::from("NewMACAddress"), mac.clone())]);
        let mut host =
            Host::from_entry(&self.call(&Service::hosts(), "GetSpecificHostEntry", &args)?);
        host.mac = mac;
        Ok(host)
    }

    /// Look up one host through AVM's IP extension.
    pub fn host_by_ip(&mut self, ip: &str) -> Result<Host, ClientError> {
        let args = BTreeMap::from([(String::from("NewIPAddress"), ip.to_owned())]);
        let mut host = Host::from_entry(&self.call(
            &Service::hosts(),
            "X_AVM-DE_GetSpecificHostEntryByIP",
            &args,
        )?);
        host.ip = ip.to_owned();
        Ok(host)
    }

    /// Resolve a case-insensitive host-table name; duplicate names are rejected.
    pub fn host_by_name(&mut self, name: &str) -> Result<Host, ClientError> {
        let matches: Vec<_> = self
            .hosts()?
            .into_iter()
            .filter(|host| host.name.eq_ignore_ascii_case(name))
            .collect();
        match matches.as_slice() {
            [] => Err(ClientError::Transport(format!(
                "no host named {name:?} in the FRITZ!Box host table"
            ))),
            [host] => Ok(host.clone()),
            many => Err(ClientError::Transport(format!(
                "{} hosts named {name:?}; use --mac or --ip to disambiguate",
                many.len()
            ))),
        }
    }

    /// Resolve a name, MAC, or IP according to the Go client's detection rules.
    pub fn resolve_host(&mut self, reference: &str) -> Result<Host, ClientError> {
        if looks_like_ip(reference) {
            self.host_by_ip(reference)
        } else if looks_like_mac(reference) {
            self.host_by_mac(reference)
        } else {
            self.host_by_name(reference)
        }
    }

    /// Send a Wake-on-LAN magic-packet request through the box.
    pub fn wake_on_lan(&mut self, mac: &str) -> Result<(), ClientError> {
        let args = BTreeMap::from([(String::from("NewMACAddress"), box_mac(mac))]);
        self.call(&Service::hosts(), "X_AVM-DE_WakeOnLANByMACAddress", &args)
            .map(|_| ())
    }

    /// Probe WLAN configuration services in ascending index order.
    ///
    /// `max_n` caps the probed range; pass 0 to use the indices the box
    /// advertises in `tr64desc.xml`.
    pub fn radios(&mut self, max_n: usize) -> Result<Vec<Radio>, ClientError> {
        // `max_n == 0` means "whatever the box advertises" — tri-band models
        // expose a fourth WLANConfiguration that the old fixed 1..=3 window hid.
        let indices: Vec<usize> = if max_n == 0 {
            match self.wlan_config_indices() {
                Ok(indices) if !indices.is_empty() => indices,
                Err(error) if is_final(&error) => return Err(error),
                _ => (1..=3).collect(),
            }
        } else {
            (1..=max_n).collect()
        };
        let mut radios = Vec::new();
        for index in indices {
            match self.call(&wlan_service(index), "GetInfo", &BTreeMap::new()) {
                Ok(info) => radios.push(Radio::from_info(index, &info)),
                Err(error) if index == 1 || is_unauthorized(&error) || is_transport(&error) => {
                    return Err(error);
                }
                Err(_) => break,
            }
        }
        if radios.is_empty() {
            return Err(ClientError::Transport(
                "wlan: no WLANConfiguration service responded".to_owned(),
            ));
        }
        Ok(radios)
    }

    /// Return associated clients for one radio, preserving association index order.
    ///
    /// The router-supplied association count is validated against
    /// [`MAX_TABLE_ENTRIES`] before any allocation or indexed request.
    pub fn wlan_clients(&mut self, index: usize) -> Result<Vec<WlanClient>, ClientError> {
        let service = wlan_service(index);
        let total = self.call(&service, "GetTotalAssociations", &BTreeMap::new())?;
        let total = checked_table_count(total.get("NewTotalAssociations"), "NewTotalAssociations")?;
        let mut clients = Vec::new();
        clients.try_reserve(total).map_err(|error| {
            ClientError::TableEnumeration(format!(
                "tr064: reserving {total} WLAN clients failed: {error}"
            ))
        })?;
        for associated_index in 0..total {
            let args = BTreeMap::from([(
                String::from("NewAssociatedDeviceIndex"),
                associated_index.to_string(),
            )]);
            let info = self.call(&service, "GetGenericAssociatedDeviceInfo", &args);
            if let Some(info) = optional_row(info)? {
                clients.push(WlanClient {
                    radio_index: index,
                    mac: info
                        .get("NewAssociatedDeviceMACAddress")
                        .cloned()
                        .unwrap_or_default(),
                    ip: info
                        .get("NewAssociatedDeviceIPAddress")
                        .cloned()
                        .unwrap_or_default(),
                    signal: info
                        .get("NewX_AVM-DE_SignalStrength")
                        .cloned()
                        .unwrap_or_default(),
                    speed: info.get("NewX_AVM-DE_Speed").cloned().unwrap_or_default(),
                    authorized: info
                        .get("NewAssociatedDeviceAuthState")
                        .is_some_and(|value| value == "1"),
                });
            }
        }
        Ok(clients)
    }

    /// Aggregate clients in radio order. A radio that reports a fault is skipped,
    /// but a lost connection, a rejected login, or an unenumerable table fails
    /// rather than appear complete.
    pub fn all_wlan_clients(&mut self, max_n: usize) -> Result<Vec<WlanClient>, ClientError> {
        let radios = self.radios(max_n)?;
        let mut clients = Vec::new();
        for radio in radios {
            let radio_clients = self.wlan_clients(radio.index);
            clients.extend(optional_row(radio_clients)?.unwrap_or_default());
        }
        Ok(clients)
    }

    /// Read the explicitly selected guest WLAN configuration.
    pub fn guest_wlan_status(&mut self, guest_index: usize) -> Result<Radio, ClientError> {
        let info = self.call(&wlan_service(guest_index), "GetInfo", &BTreeMap::new())?;
        Ok(Radio::from_info(guest_index, &info))
    }

    /// Highest `WLANConfiguration` index the box advertises in `tr64desc.xml`.
    ///
    /// The list is sorted ascending and deduplicated; it is empty when the box
    /// advertises no WLAN service.
    pub fn wlan_config_indices(&mut self) -> Result<Vec<usize>, ClientError> {
        const PREFIX: &str = ":service:WLANConfiguration:";
        let mut indices: Vec<usize> = self
            .discover()?
            .iter()
            .filter_map(|service| {
                service
                    .service_type
                    .split_once(PREFIX)
                    .and_then(|(_, index)| index.parse().ok())
            })
            .collect();
        indices.sort_unstable();
        indices.dedup();
        Ok(indices)
    }

    /// Resolve the guest WLAN index from `tr64desc.xml`.
    ///
    /// AVM exposes the guest access point as the *last* `WLANConfiguration`
    /// service. Dual-band boxes therefore report 3, while tri-band models
    /// (FRITZ!Box 4060/7690 and the tri-band repeaters) report 4 — assuming 3
    /// there targets a production radio instead of the guest network.
    pub fn guest_wlan_index(&mut self) -> Result<usize, ClientError> {
        self.wlan_config_indices()?.last().copied().ok_or_else(|| {
            ClientError::Transport(
                "wlan: box advertises no WLANConfiguration service to use as guest radio"
                    .to_owned(),
            )
        })
    }

    /// Enable or disable the explicitly selected guest WLAN configuration.
    pub fn set_guest_wlan(&mut self, guest_index: usize, enable: bool) -> Result<(), ClientError> {
        let args = BTreeMap::from([(
            String::from("NewEnable"),
            if enable { "1" } else { "0" }.to_owned(),
        )]);
        self.call(&wlan_service(guest_index), "SetEnable", &args)
            .map(|_| ())
    }

    /// Return the path advertised by the Hosts mesh extension.
    pub fn mesh_list_path(&mut self) -> Result<String, ClientError> {
        let response = self.call(
            &Service::hosts(),
            "X_AVM-DE_GetMeshListPath",
            &BTreeMap::new(),
        )?;
        response
            .get("NewX_AVM-DE_MeshListPath")
            .filter(|path| !path.is_empty())
            .cloned()
            .ok_or_else(|| {
                ClientError::Transport(
                    "box returned no mesh list path (unsupported firmware?)".to_owned(),
                )
            })
    }

    /// Build the same-origin URL used for one mesh-list candidate.
    pub fn mesh_candidate_url(&self, path: &str) -> Result<String, ClientError> {
        absolute_path(self.base_url(), path)
    }

    /// Fetch one mesh-list candidate with a plain bounded GET.
    ///
    /// Mesh JSON uses the session id in its query string, not TR-064 Digest
    /// authentication. The concrete transport still enforces its configured
    /// same-origin policy.
    pub fn fetch_mesh_candidate(&mut self, url: &str) -> Result<Response, ClientError> {
        self.plain_get_with_limit(url, MESH_RESPONSE_LIMIT)
    }
}

/// DSL line statistics returned by the authenticated and legacy IGD services.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct DslLineStats {
    #[serde(skip_serializing_if = "is_zero_i64")]
    pub upstream_noise_margin: i64,
    #[serde(skip_serializing_if = "is_zero_i64")]
    pub downstream_noise_margin: i64,
    #[serde(skip_serializing_if = "is_zero_i64")]
    pub upstream_attenuation: i64,
    #[serde(skip_serializing_if = "is_zero_i64")]
    pub downstream_attenuation: i64,
    #[serde(skip_serializing_if = "is_zero_i64")]
    pub upstream_max_bit_rate: i64,
    #[serde(skip_serializing_if = "is_zero_i64")]
    pub downstream_max_bit_rate: i64,
    #[serde(skip_serializing_if = "is_false")]
    pub is_reduced_dataset: bool,
}

/// One FRITZ!Box call-list entry. `duration` is Go's `time.Duration` JSON
/// representation (nanoseconds), while `date` retains the parsed local date
/// in the router's wire format for callers that want to format it.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct Call {
    #[serde(rename = "type")]
    pub call_type: i32,
    /// Call time as reported by the box, in the box's own local time.
    /// ISO 8601 without an offset — the call list carries no zone information.
    pub date: String,
    pub caller: String,
    pub caller_number: String,
    pub called_number: String,
    pub name: String,
    pub duration: i64,
}

pub const CALL_ALL: i32 = 0;
pub const CALL_INCOMING: i32 = 1;
pub const CALL_MISSED: i32 = 2;
pub const CALL_OUTGOING: i32 = 3;
/// An incoming call that is still active.
pub const CALL_ACTIVE_INCOMING: i32 = 9;
pub const CALL_REJECTED: i32 = 10;
/// An outgoing call that is still active.
pub const CALL_ACTIVE_OUTGOING: i32 = 11;

/// WAN online-monitor data in bits per second. Legacy IGD responses
/// intentionally populate only the receive and default-priority transmit series.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
pub struct TrafficData {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub downstream_internet: Vec<f64>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub downstream_media: Vec<f64>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub downstream_guest: Vec<f64>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub upstream_realtime: Vec<f64>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub upstream_high_priority: Vec<f64>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub upstream_default_priority: Vec<f64>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub upstream_low_priority: Vec<f64>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub upstream_guest: Vec<f64>,
    #[serde(skip_serializing_if = "is_false")]
    pub is_reduced_dataset: bool,
}

/// One event from the FRITZ!Box system log.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct LogEvent {
    pub id: String,
    pub group: String,
    /// Event time as reported by the box, in the box's own local time.
    /// ISO 8601 without an offset — the device log carries no zone information.
    pub time: String,
    pub msg: String,
}

fn is_zero_i64(value: &i64) -> bool {
    *value == 0
}
fn is_false(value: &bool) -> bool {
    !*value
}

impl<T: Transport, C: CnonceSource> Client<T, C> {
    /// Fetch DSL statistics, falling back to the unauthenticated IGD service
    /// only for an authentication failure.
    pub fn dsl_line_stats(&mut self) -> Result<DslLineStats, ClientError> {
        let dsl = self.call(
            &Service::dsl_interface_config(),
            "GetInfo",
            &BTreeMap::new(),
        );
        let error = match &dsl {
            Ok(dsl_info) => match self.call(
                &Service::wan_common_interface(),
                "GetCommonLinkProperties",
                &BTreeMap::new(),
            ) {
                Ok(common_info) => {
                    return Ok(DslLineStats {
                        upstream_noise_margin: parse_i64(dsl_info.get("NewUpstreamNoiseMargin")),
                        downstream_noise_margin: parse_i64(
                            dsl_info.get("NewDownstreamNoiseMargin"),
                        ),
                        upstream_attenuation: parse_i64(dsl_info.get("NewUpstreamAttenuation")),
                        downstream_attenuation: parse_i64(dsl_info.get("NewDownstreamAttenuation")),
                        upstream_max_bit_rate: parse_i64(
                            common_info.get("NewLayer1UpstreamMaxBitRate"),
                        ),
                        downstream_max_bit_rate: parse_i64(
                            common_info.get("NewLayer1DownstreamMaxBitRate"),
                        ),
                        ..DslLineStats::default()
                    });
                }
                Err(error) => error,
            },
            Err(error) => error.clone(),
        };
        if is_unauthorized(&error) {
            let common = self.call(
                &Service::igd_wan_common_interface(),
                "GetCommonLinkProperties",
                &BTreeMap::new(),
            )?;
            return Ok(DslLineStats {
                upstream_max_bit_rate: parse_i64(common.get("NewLayer1UpstreamMaxBitRate")),
                downstream_max_bit_rate: parse_i64(common.get("NewLayer1DownstreamMaxBitRate")),
                is_reduced_dataset: true,
                ..DslLineStats::default()
            });
        }
        Err(error)
    }

    /// Query WAN traffic with the legacy IGD reduced-data fallback.
    pub fn online_monitor(&mut self) -> Result<TrafficData, ClientError> {
        let result = self.call(
            &Service::wan_common_interface(),
            "X_AVM-DE_GetOnlineMonitor",
            &BTreeMap::from([(String::from("NewSyncGroupIndex"), String::from("0"))]),
        );
        match result {
            Ok(values) => Ok(TrafficData {
                downstream_internet: parse_bit_rates(values.get("Newds_current_bps")),
                downstream_media: parse_bit_rates(values.get("Newmc_current_bps")),
                downstream_guest: parse_bit_rates(values.get("Newds_guest_bps")),
                upstream_realtime: parse_bit_rates(values.get("Newprio_realtime_bps")),
                upstream_high_priority: parse_bit_rates(values.get("Newprio_high_bps")),
                upstream_default_priority: parse_bit_rates(values.get("Newprio_default_bps")),
                upstream_low_priority: parse_bit_rates(values.get("Newprio_low_bps")),
                upstream_guest: parse_bit_rates(values.get("Newus_guest_bps")),
                ..TrafficData::default()
            }),
            Err(error) if is_unauthorized(&error) => {
                let values = self.call(
                    &Service::igd_wan_common_interface(),
                    "GetAddonInfos",
                    &BTreeMap::new(),
                )?;
                Ok(TrafficData {
                    downstream_internet: vec![parse_f64(values.get("NewByteReceiveRate")) * 8.0],
                    upstream_default_priority: vec![parse_f64(values.get("NewByteSendRate")) * 8.0],
                    is_reduced_dataset: true,
                    ..TrafficData::default()
                })
            }
            Err(error) => Err(error),
        }
    }

    /// Fetch and filter the call list, preserving router order.
    pub fn calls(
        &mut self,
        call_type: i32,
        max: usize,
        days: usize,
    ) -> Result<Vec<Call>, ClientError> {
        let response = self.call(&Service::ontel(), "GetCallList", &BTreeMap::new())?;
        let raw_url = response
            .get("NewCallListURL")
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                ClientError::Transport(
                    "tr064: GetCallList returned empty NewCallListURL".to_owned(),
                )
            })?;
        let mut parsed = url::Url::parse(&absolute_path(self.base_url(), raw_url)?)
            .map_err(|error| ClientError::Transport(error.to_string()))?;
        let mut updates = Vec::new();
        if days > 0 {
            updates.push(("days", days.to_string()));
        }
        // The router applies `max` to the unfiltered list, so it may only cap
        // the request when no type filter narrows the result afterwards.
        if max > 0 && call_type == CALL_ALL {
            updates.push(("max", max.to_string()));
        }
        replace_query_params(&mut parsed, &updates);
        let response = self.authenticated_get(parsed.as_ref())?;
        let mut calls = parse_calls(&response.body, call_type)?;
        if max > 0 {
            calls.truncate(max);
        }
        Ok(calls)
    }

    /// Ask the VoIP service to dial a number.
    pub fn dial(&mut self, number: &str) -> Result<(), ClientError> {
        self.call(
            &Service::voip(),
            "X_AVM-DE_DialNumber",
            &BTreeMap::from([(String::from("NewX_AVM-DE_PhoneNumber"), number.to_owned())]),
        )
        .map(|_| ())
    }

    /// Hang up the active call initiated by [`Self::dial`].
    pub fn hangup(&mut self) -> Result<(), ClientError> {
        self.call(&Service::voip(), "X_AVM-DE_DialHangup", &BTreeMap::new())
            .map(|_| ())
    }

    /// Retrieve the device log and apply the router-side category filter.
    pub fn device_log(&mut self, filter: &str) -> Result<Vec<LogEvent>, ClientError> {
        let response = self.call(
            &Service::device_info(),
            "X_AVM-DE_GetDeviceLogPath",
            &BTreeMap::new(),
        )?;
        let path = response
            .get("NewDeviceLogPath")
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                ClientError::Transport("tr064: GetDeviceLogPath returned empty path".to_owned())
            })?;
        let mut parsed = url::Url::parse(&absolute_path(self.base_url(), path)?)
            .map_err(|error| ClientError::Transport(error.to_string()))?;
        if !filter.is_empty() && filter != "all" {
            replace_query_params(&mut parsed, &[("filter", filter.to_owned())]);
        }
        let response = self.authenticated_get(parsed.as_ref())?;
        parse_device_log(&response.body)
    }

    /// Reboot through the DeviceConfig service. The confirmation policy belongs
    /// to the CLI; this method only performs the raw side effect.
    pub fn reboot(&mut self) -> Result<(), ClientError> {
        self.call(&Service::device_config(), "Reboot", &BTreeMap::new())
            .map(|_| ())
    }
}

fn parse_i64(value: Option<&String>) -> i64 {
    value
        .and_then(|value| value.parse().ok())
        .unwrap_or_default()
}
fn parse_f64(value: Option<&String>) -> f64 {
    value
        .and_then(|value| value.split_whitespace().next())
        .and_then(|value| value.parse().ok())
        .unwrap_or_default()
}
/// Converts an online-monitor series, which AVM documents in bytes per second.
fn parse_bit_rates(value: Option<&String>) -> Vec<f64> {
    value
        .map(|value| {
            value
                .split(',')
                .filter_map(|item| item.trim().parse::<f64>().ok())
                .map(|bytes| bytes * 8.0)
                .collect()
        })
        .unwrap_or_default()
}

fn parse_calls(body: &[u8], wanted_type: i32) -> Result<Vec<Call>, ClientError> {
    let input = str::from_utf8(body).map_err(|error| ClientError::Transport(error.to_string()))?;
    let document =
        Document::parse(input).map_err(|error| ClientError::Transport(error.to_string()))?;
    let root = document.root_element();
    let mut nodes: Vec<_> = root
        .children()
        .filter(|node| node.is_element() && node.has_tag_name("Call"))
        .collect();
    if nodes.is_empty() {
        nodes = root
            .children()
            .filter(|node| node.is_element() && node.has_tag_name("CallList"))
            .flat_map(|list| {
                list.children()
                    .filter(|node| node.is_element() && node.has_tag_name("Call"))
            })
            .collect();
    }
    Ok(nodes
        .into_iter()
        .filter_map(|node| {
            let text = |name: &str| {
                node.children()
                    .find(|child| child.is_element() && child.has_tag_name(name))
                    .and_then(|child| child.text())
                    .unwrap_or_default()
                    .to_owned()
            };
            let call_type = text("Type").parse().unwrap_or_default();
            if wanted_type != CALL_ALL && wanted_type != call_type {
                return None;
            }
            let caller_number = text("Caller");
            let name = text("Name");
            Some(Call {
                call_type,
                date: valid_call_date(&text("Date")),
                caller: if name.is_empty() {
                    caller_number.clone()
                } else {
                    name.clone()
                },
                caller_number,
                called_number: text("Called"),
                name,
                duration: parse_duration_nanos(&text("Duration")),
            })
        })
        .collect())
}

fn valid_call_date(value: &str) -> String {
    let (date, clock) = value.split_once(' ').unwrap_or(("", ""));
    let date_fields: Vec<_> = date.split('.').collect();
    let clock_fields: Vec<_> = clock.split(':').collect();
    if date_fields.len() == 3
        && (clock_fields.len() == 2 || clock_fields.len() == 3)
        && date_fields
            .iter()
            .all(|field| field.chars().all(|c| c.is_ascii_digit()))
        && clock_fields
            .iter()
            .all(|field| field.chars().all(|c| c.is_ascii_digit()))
    {
        let day: u32 = date_fields[0].parse().ok().unwrap_or_default();
        let month: u32 = date_fields[1].parse().ok().unwrap_or_default();
        let year_raw: u32 = date_fields[2].parse().ok().unwrap_or_default();
        let year = if date_fields[2].len() == 2 {
            if year_raw <= 68 {
                2000 + year_raw
            } else {
                1900 + year_raw
            }
        } else {
            year_raw
        };
        let hour: u32 = clock_fields[0].parse().ok().unwrap_or_default();
        let minute: u32 = clock_fields[1].parse().ok().unwrap_or_default();
        let second: u32 = clock_fields
            .get(2)
            .and_then(|field| field.parse().ok())
            .unwrap_or_default();
        if valid_calendar(day, month, year) && hour <= 23 && minute <= 59 && second <= 59 {
            return format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}");
        }
    }
    let (date, clock) = value.split_once(' ').unwrap_or(("", ""));
    let date_fields: Vec<_> = date.split('-').collect();
    let clock_fields: Vec<_> = clock.split(':').collect();
    if date_fields.len() == 3
        && clock_fields.len() == 3
        && date_fields
            .iter()
            .all(|field| field.chars().all(|c| c.is_ascii_digit()))
        && clock_fields
            .iter()
            .all(|field| field.chars().all(|c| c.is_ascii_digit()))
    {
        let year: u32 = date_fields[0].parse().ok().unwrap_or_default();
        let month: u32 = date_fields[1].parse().ok().unwrap_or_default();
        let day: u32 = date_fields[2].parse().ok().unwrap_or_default();
        let hour: u32 = clock_fields[0].parse().ok().unwrap_or_default();
        let minute: u32 = clock_fields[1].parse().ok().unwrap_or_default();
        let second: u32 = clock_fields[2].parse().ok().unwrap_or_default();
        if valid_calendar(day, month, year) && hour <= 23 && minute <= 59 && second <= 59 {
            return format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}");
        }
    }
    String::new()
}

fn replace_query_params(url: &mut url::Url, updates: &[(&str, String)]) {
    let mut values: BTreeMap<String, Vec<String>> =
        url.query_pairs()
            .into_owned()
            .fold(BTreeMap::new(), |mut values, (key, value)| {
                values.entry(key).or_default().push(value);
                values
            });
    for (key, value) in updates {
        values.insert((*key).to_owned(), vec![value.clone()]);
    }
    let mut query = url.query_pairs_mut();
    query.clear();
    for (key, entries) in values {
        for value in entries {
            query.append_pair(&key, &value);
        }
    }
}

fn parse_duration_nanos(value: &str) -> i64 {
    let parts: Vec<_> = value.split(':').collect();
    let seconds = match parts.as_slice() {
        [minutes, seconds] => {
            minutes.parse::<i64>().unwrap_or_default() * 60
                + seconds.parse::<i64>().unwrap_or_default()
        }
        [hours, minutes, seconds] => {
            hours.parse::<i64>().unwrap_or_default() * 3600
                + minutes.parse::<i64>().unwrap_or_default() * 60
                + seconds.parse::<i64>().unwrap_or_default()
        }
        _ => value.parse::<i64>().unwrap_or_default(),
    };
    seconds.saturating_mul(1_000_000_000)
}

fn parse_device_log(body: &[u8]) -> Result<Vec<LogEvent>, ClientError> {
    let input = str::from_utf8(body).map_err(|error| ClientError::Transport(error.to_string()))?;
    let document =
        Document::parse(input).map_err(|error| ClientError::Transport(error.to_string()))?;
    Ok(document
        .root_element()
        .children()
        .filter(|node| node.is_element() && node.has_tag_name("Event"))
        .map(|node| {
            let text = |name: &str| {
                node.children()
                    .find(|child| child.is_element() && child.has_tag_name(name))
                    .and_then(|child| child.text())
                    .unwrap_or_default()
                    .to_owned()
            };
            let date = text("date");
            let time = text("time");
            LogEvent {
                id: text("id"),
                group: text("group"),
                time: valid_log_time(&date, &time),
                msg: text("msg"),
            }
        })
        .collect())
}
fn valid_log_time(date: &str, time: &str) -> String {
    let fields: Vec<_> = date.split('.').collect();
    let clock: Vec<_> = time.split(':').collect();
    if fields.len() != 3
        || clock.len() != 3
        || !fields
            .iter()
            .chain(clock.iter())
            .all(|field| field.chars().all(|c| c.is_ascii_digit()))
    {
        return String::new();
    }
    let day: u32 = fields[0].parse().ok().unwrap_or_default();
    let month: u32 = fields[1].parse().ok().unwrap_or_default();
    let year_raw: u32 = fields[2].parse().ok().unwrap_or_default();
    let year = if fields[2].len() == 2 {
        if year_raw <= 68 {
            2000 + year_raw
        } else {
            1900 + year_raw
        }
    } else {
        year_raw
    };
    let hour: u32 = clock[0].parse().ok().unwrap_or_default();
    let minute: u32 = clock[1].parse().ok().unwrap_or_default();
    let second: u32 = clock[2].parse().ok().unwrap_or_default();
    if !valid_calendar(day, month, year) || hour > 23 || minute > 59 || second > 59 {
        return String::new();
    }
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}")
}

fn valid_calendar(day: u32, month: u32, year: u32) -> bool {
    if !(1..=12).contains(&month) || day == 0 {
        return false;
    }
    let leap = year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
    let days = match month {
        2 if leap => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    day <= days
}

/// Validate a router-supplied table count before it drives a reservation or a
/// loop of indexed requests. See [`MAX_TABLE_ENTRIES`] for the bound and its
/// justification.
pub(crate) fn checked_table_count(
    value: Option<&String>,
    field: &str,
) -> Result<usize, ClientError> {
    let raw = value.ok_or_else(|| {
        ClientError::TableEnumeration(format!("tr064: {field} missing from the response"))
    })?;
    let count = raw.parse::<usize>().map_err(|_| {
        ClientError::TableEnumeration(format!("tr064: invalid {field} value {raw:?}"))
    })?;
    if count > MAX_TABLE_ENTRIES {
        return Err(ClientError::TableEnumeration(format!(
            "tr064: {field} count {count} exceeds the accepted limit of {MAX_TABLE_ENTRIES} entries"
        )));
    }
    Ok(count)
}

fn is_transport(error: &ClientError) -> bool {
    matches!(error_kind(error), ErrorKind::Transport | ErrorKind::Timeout)
}

/// Reports whether another request would only repeat the failure: the box did
/// not answer in time, or it rejected the login and blocks further ones. A
/// single action that needs more rights is not final, and neither is a broken
/// connection: a partial status still shows what the next one delivers.
fn is_final(error: &ClientError) -> bool {
    match error {
        ClientError::Call { source, .. } => is_final(source),
        ClientError::SoapFault { status, .. } => *status == 401,
        _ => matches!(
            error_kind(error),
            ErrorKind::Unauthorized | ErrorKind::Timeout
        ),
    }
}

/// Reports whether the box answered, but refused this one request.
pub(crate) fn is_refused(error: &ClientError) -> bool {
    match error {
        ClientError::Call { source, .. } => is_refused(source),
        ClientError::SoapFault { .. } => !is_unauthorized(error),
        _ => false,
    }
}

/// Skips a row the box refuses, because tables change while they are read. A
/// lost connection or a rejected login must not end in a shorter list.
fn optional_row<T>(row: Result<T, ClientError>) -> Result<Option<T>, ClientError> {
    match row {
        Ok(row) => Ok(Some(row)),
        Err(error) if is_unauthorized(&error) || is_transport(&error) => Err(error),
        Err(_) => Ok(None),
    }
}

impl StatusError {
    fn from_error(service: &str, action: &str, error: &ClientError) -> Self {
        Self {
            service: service.to_owned(),
            action: action.to_owned(),
            message: error.to_string(),
            kind: error_kind(error),
        }
    }
}

/// Host table entry returned by the Hosts service.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct Host {
    pub name: String,
    pub ip: String,
    pub mac: String,
    pub active: bool,
    pub interface_type: String,
    pub address_source: String,
    pub lease_time_remaining: i64,
}

impl Host {
    fn from_entry(entry: &BTreeMap<String, String>) -> Self {
        Self {
            name: entry.get("NewHostName").cloned().unwrap_or_default(),
            ip: entry.get("NewIPAddress").cloned().unwrap_or_default(),
            mac: entry
                .get("NewMACAddress")
                .map_or_else(String::new, |mac| mac.to_ascii_uppercase()),
            active: entry.get("NewActive").is_some_and(|value| value == "1"),
            interface_type: entry.get("NewInterfaceType").cloned().unwrap_or_default(),
            address_source: entry.get("NewAddressSource").cloned().unwrap_or_default(),
            lease_time_remaining: entry
                .get("NewLeaseTimeRemaining")
                .and_then(|value| value.parse().ok())
                .unwrap_or(0),
        }
    }

    /// Human-readable connection medium.
    #[must_use]
    pub fn link(&self) -> &str {
        if self.interface_type.starts_with("802.11") {
            "WLAN"
        } else if self.interface_type == "Ethernet" {
            "LAN"
        } else if self.interface_type.is_empty() {
            "—"
        } else {
            &self.interface_type
        }
    }
}

fn parse_host_list(xml: &[u8]) -> Result<Vec<Host>, String> {
    let input = str::from_utf8(xml).map_err(|error| error.to_string())?;
    let document = Document::parse(input).map_err(|error| error.to_string())?;
    let mut hosts = Vec::new();
    for item in document
        .descendants()
        .filter(|node| node.has_tag_name("Item"))
    {
        let text = |name: &str| {
            item.children()
                .find(|child| child.has_tag_name(name))
                .and_then(|child| child.text())
                .unwrap_or_default()
                .to_owned()
        };
        let entry = BTreeMap::from([
            (String::from("NewHostName"), text("HostName")),
            (String::from("NewIPAddress"), text("IPAddress")),
            (String::from("NewMACAddress"), text("MACAddress")),
            (String::from("NewActive"), text("Active")),
            (String::from("NewInterfaceType"), text("InterfaceType")),
            (String::from("NewAddressSource"), text("AddressSource")),
            (
                String::from("NewLeaseTimeRemaining"),
                text("LeaseTimeRemaining"),
            ),
        ]);
        hosts.push(Host::from_entry(&entry));
    }
    Ok(hosts)
}

/// State of one WLAN radio.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct Radio {
    pub index: usize,
    pub ssid: String,
    pub enabled: bool,
    pub channel: String,
    pub standard: String,
    pub bssid: String,
    pub status: String,
}

impl Radio {
    fn from_info(index: usize, info: &BTreeMap<String, String>) -> Self {
        Self {
            index,
            ssid: info.get("NewSSID").cloned().unwrap_or_default(),
            enabled: info.get("NewEnable").is_some_and(|value| value == "1"),
            channel: info.get("NewChannel").cloned().unwrap_or_default(),
            standard: info.get("NewStandard").cloned().unwrap_or_default(),
            bssid: info.get("NewBSSID").cloned().unwrap_or_default(),
            status: info.get("NewStatus").cloned().unwrap_or_default(),
        }
    }
}

/// A device associated with a WLAN radio.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct WlanClient {
    pub radio_index: usize,
    pub mac: String,
    pub ip: String,
    #[serde(rename = "signal_strength", skip_serializing_if = "String::is_empty")]
    pub signal: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub speed: String,
    pub authorized: bool,
}

/// Parsed mesh topology.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default)]
pub struct MeshTopology {
    pub schema_version: String,
    pub nodes: Vec<MeshNode>,
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default)]
pub struct MeshNode {
    pub uid: String,
    pub device_name: String,
    pub device_model: String,
    pub is_meshed: bool,
    pub mesh_role: String,
    pub node_interfaces: Vec<MeshInterface>,
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default)]
pub struct MeshInterface {
    pub uid: String,
    pub name: String,
    #[serde(rename = "type")]
    pub interface_type: String,
    pub node_links: Vec<MeshLink>,
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default)]
pub struct MeshLink {
    pub state: String,
    /// UID of the link's first endpoint. FRITZ!OS names this key `node_1_uid`;
    /// the alias keeps the older `node_1` spelling readable too.
    #[serde(alias = "node_1_uid")]
    pub node_1: String,
    /// UID of the link's second endpoint (FRITZ!OS: `node_2_uid`).
    #[serde(alias = "node_2_uid")]
    pub node_2: String,
    pub max_data_rate_rx: i64,
    pub max_data_rate_tx: i64,
    pub cur_data_rate_rx: i64,
    pub cur_data_rate_tx: i64,
}

/// Parse a mesh topology body returned by a bounded mesh candidate fetch.
pub fn parse_mesh_topology(body: &[u8]) -> Result<MeshTopology, serde_json::Error> {
    serde_json::from_slice(&body[..body.len().min(MESH_RESPONSE_LIMIT)])
}

impl MeshTopology {
    /// Resolve a node or interface UID to its parent device name.
    #[must_use]
    pub fn node_name(&self, uid: &str) -> String {
        self.nodes
            .iter()
            .find(|node| {
                node.uid == uid
                    || node
                        .node_interfaces
                        .iter()
                        .any(|interface| interface.uid == uid)
            })
            .map_or_else(|| uid.to_owned(), |node| node.device_name.clone())
    }
}

fn wlan_service(index: usize) -> Service {
    Service {
        service_type: format!("urn:dslforum-org:service:WLANConfiguration:{index}"),
        control_url: format!("/upnp/control/wlanconfig{index}"),
    }
}

pub(crate) fn absolute_path(base: &str, path: &str) -> Result<String, ClientError> {
    if url::Url::parse(path).is_ok_and(|url| url.scheme() == "http" || url.scheme() == "https") {
        return Ok(path.to_owned());
    }
    let path = if path.starts_with('/') {
        path.to_owned()
    } else {
        format!("/{path}")
    };
    Ok(format!("{}{}", base.trim_end_matches('/'), path))
}

fn looks_like_ip(value: &str) -> bool {
    value.parse::<IpAddr>().is_ok()
}

/// The box only knows MAC addresses in the notation `AA:BB:CC:DD:EE:FF`.
fn box_mac(mac: &str) -> String {
    mac.to_ascii_uppercase().replace('-', ":")
}

fn looks_like_mac(value: &str) -> bool {
    let mac = box_mac(value);
    // A device name such as "Galaxy-S21-Ultra-5G-von-Anna" has six parts too.
    mac.split(':').count() == 6
        && mac
            .split(':')
            .all(|part| part.len() == 2 && part.bytes().all(|digit| digit.is_ascii_hexdigit()))
}

impl Service {
    /// The fixed DeviceInfo service used by the typed capabilities.
    pub fn device_info() -> Self {
        Self {
            service_type: String::from("urn:dslforum-org:service:DeviceInfo:1"),
            control_url: String::from("/upnp/control/deviceinfo"),
        }
    }
    /// The fixed UserInterface service used by status queries.
    pub fn user_interface() -> Self {
        Self {
            service_type: String::from("urn:dslforum-org:service:UserInterface:1"),
            control_url: String::from("/upnp/control/userif"),
        }
    }
    /// The primary WAN IP connection service.
    pub fn wan_ip_connection() -> Self {
        Self {
            service_type: String::from("urn:dslforum-org:service:WANIPConnection:1"),
            control_url: String::from("/upnp/control/wanipconnection1"),
        }
    }
    /// The PPP WAN fallback service.
    pub fn wan_ppp_connection() -> Self {
        Self {
            service_type: String::from("urn:dslforum-org:service:WANPPPConnection:1"),
            control_url: String::from("/upnp/control/wanpppconn1"),
        }
    }
    /// The Hosts service.
    pub fn hosts() -> Self {
        Self {
            service_type: String::from("urn:dslforum-org:service:Hosts:1"),
            control_url: String::from("/upnp/control/hosts"),
        }
    }
    /// The DSL interface configuration service.
    pub fn dsl_interface_config() -> Self {
        Self {
            service_type: String::from("urn:dslforum-org:service:WANDSLInterfaceConfig:1"),
            control_url: String::from("/upnp/control/wandslifconfig1"),
        }
    }
    /// The authenticated WAN common-interface service.
    pub fn wan_common_interface() -> Self {
        Self {
            service_type: String::from("urn:dslforum-org:service:WANCommonInterfaceConfig:1"),
            control_url: String::from("/upnp/control/wancommonifconfig1"),
        }
    }
    /// The unauthenticated IGD WAN common-interface service.
    pub fn igd_wan_common_interface() -> Self {
        Self {
            service_type: String::from("urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1"),
            control_url: String::from("/igdupnp/control/WANCommonIFC1"),
        }
    }
    /// The FRITZ!Box VoIP service.
    pub fn voip() -> Self {
        Self {
            service_type: String::from("urn:dslforum-org:service:X_VoIP:1"),
            control_url: String::from("/upnp/control/x_voip"),
        }
    }
    /// The FRITZ!Box OnTel call-list service.
    pub fn ontel() -> Self {
        Self {
            service_type: String::from("urn:dslforum-org:service:X_AVM-DE_OnTel:1"),
            control_url: String::from("/upnp/control/x_contact"),
        }
    }
    /// The DeviceConfig service used for reboot.
    pub fn device_config() -> Self {
        Self {
            service_type: String::from("urn:dslforum-org:service:DeviceConfig:1"),
            control_url: String::from("/upnp/control/deviceconfig"),
        }
    }
}

/// Whether an IP is RFC1918/ULA or link-local, matching Go's `IsPrivateIP`.
#[must_use]
pub fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => ip.is_private() || ip.is_link_local(),
        IpAddr::V6(ip) => ip.is_unique_local() || ip.is_unicast_link_local(),
    }
}

#[must_use]
pub fn all_public(ips: &[String]) -> bool {
    ips.iter()
        .filter_map(|value| value.parse::<IpAddr>().ok())
        .all(|ip| !is_private_ip(ip))
}

/// Result of resolving a host and comparing it with the default gateway.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct ResolveHostInfo {
    pub ips: Vec<String>,
    pub is_public: bool,
    pub is_gateway: bool,
}

#[must_use]
pub fn classify_resolved_host(ips: &[String], gateway: Option<IpAddr>) -> ResolveHostInfo {
    ResolveHostInfo {
        ips: ips.to_vec(),
        is_public: all_public(ips),
        is_gateway: gateway.is_some_and(|gateway| {
            ips.iter()
                .any(|ip| ip.parse::<IpAddr>().is_ok_and(|ip| ip == gateway))
        }),
    }
}

/// Parse the first Linux `default via <ip>` route.
#[must_use]
pub fn parse_linux_default_gateway(output: &str) -> Option<IpAddr> {
    let fields: Vec<_> = output.split_whitespace().collect();
    fields
        .windows(2)
        .find(|pair| pair[0] == "via")
        .and_then(|pair| pair[1].parse().ok())
}

/// Probe a TR-064 description at `origin` through the injected transport.
pub fn probe_tr064<T: Transport>(transport: &mut T, origin: &url::Url) -> bool {
    let request = Request {
        method: Method::Get,
        url: format!("{origin}tr64desc.xml"),
        headers: BTreeMap::new(),
        body: Vec::new(),
        response_limit: 4096,
    };
    let Ok(response) = transport.send(request) else {
        return false;
    };
    response.status == 200
        && (response
            .body
            .windows(b"urn:schemas-upnp-org:device-1-0".len())
            .any(|window| window == b"urn:schemas-upnp-org:device-1-0")
            || response
                .body
                .windows(b"urn:dslforum-org:device-1-0".len())
                .any(|window| window == b"urn:dslforum-org:device-1-0"))
}

/// One diagnosis status.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CheckStatus {
    Ok,
    Fail,
    Warn,
    #[default]
    Skip,
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct Check {
    pub name: String,
    pub status: CheckStatus,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub detail: String,
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct Diagnosis {
    #[serde(rename = "ref")]
    pub reference: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host: Option<Host>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub target: String,
    pub checks: Vec<Check>,
    pub ok: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PortProbe {
    pub port: u16,
    pub label: String,
    #[serde(rename = "type")]
    pub probe_type: String,
    pub optional: bool,
}

impl Default for PortProbe {
    fn default() -> Self {
        Self {
            port: 0,
            label: String::new(),
            probe_type: String::from("tcp"),
            optional: false,
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct DiagnoseOptions {
    pub ports: Vec<PortProbe>,
    pub dial_timeout_ms: u64,
}

pub fn default_probes() -> Vec<PortProbe> {
    vec![
        PortProbe {
            port: 22,
            label: String::from("SSH"),
            probe_type: String::from("ssh"),
            optional: true,
        },
        PortProbe {
            port: 5900,
            label: String::from("VNC/Screen Sharing"),
            probe_type: String::from("tcp"),
            optional: true,
        },
        PortProbe {
            port: 8001,
            label: String::from("Paperless"),
            probe_type: String::from("tcp"),
            optional: true,
        },
    ]
}

impl<T: Transport, C: CnonceSource> Client<T, C> {
    /// Diagnose a name, MAC, or IP. Port worker count is capped and output stays
    /// in input order regardless of probe completion order.
    pub fn diagnose(&mut self, reference: &str, options: DiagnoseOptions) -> Diagnosis {
        let mut options = options;
        let default_ports = options.ports.is_empty();
        if default_ports {
            options.ports = default_probes();
        }
        let mut diagnosis = Diagnosis {
            reference: reference.to_owned(),
            ok: true,
            ..Diagnosis::default()
        };
        match self.resolve_host(reference) {
            Ok(host) => {
                diagnosis.target = host.ip.clone();
                diagnosis.host = Some(host.clone());
                diagnosis.add("FRITZ!Box knows host", CheckStatus::Ok, &host.name);
                diagnosis.add(
                    "Host active",
                    if host.active {
                        CheckStatus::Ok
                    } else {
                        CheckStatus::Warn
                    },
                    if host.active {
                        ""
                    } else {
                        "box reports host as inactive"
                    },
                );
                if host.ip.is_empty() {
                    diagnosis.add("IP address", CheckStatus::Warn, "no IP in host table");
                } else {
                    diagnosis.add("IP address", CheckStatus::Ok, &host.ip);
                }
                diagnosis.add(
                    "Link medium",
                    if host.link() == "—" {
                        CheckStatus::Warn
                    } else {
                        CheckStatus::Ok
                    },
                    host.link(),
                );
            }
            Err(error) => {
                diagnosis.add(
                    "FRITZ!Box knows host",
                    CheckStatus::Fail,
                    &error.to_string(),
                );
                if looks_like_ip(reference) {
                    diagnosis.target = reference.to_owned();
                }
            }
        }
        if !looks_like_ip(reference) && !looks_like_mac(reference) {
            let addresses: Vec<String> = (reference, 0)
                .to_socket_addrs()
                .map(|addresses| addresses.map(|address| address.ip().to_string()).collect())
                .unwrap_or_default();
            if addresses.is_empty() {
                diagnosis.add(
                    "DNS resolves",
                    CheckStatus::Warn,
                    "name does not resolve via system DNS",
                );
            } else {
                let mut addresses = addresses;
                addresses.sort();
                addresses.dedup();
                let detail = addresses
                    .iter()
                    .take(3)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ");
                diagnosis.add("DNS resolves", CheckStatus::Ok, &detail);
                if diagnosis.target.is_empty() {
                    diagnosis.target = addresses[0].clone();
                }
            }
        }
        if diagnosis.target.is_empty() {
            diagnosis.add(
                "TCP reachability",
                CheckStatus::Skip,
                "no target IP to probe",
            );
            diagnosis.finalize();
            return diagnosis;
        }
        let answered = diagnosis.probe(&options);
        // Few devices offer all default services. What counts is that the host
        // answers at all, even if only to refuse a connection.
        if default_ports && !answered {
            diagnosis.add(
                "Host answers",
                CheckStatus::Fail,
                "no reply on any default port; the host may be off or block them",
            );
        }
        diagnosis.finalize();
        diagnosis
    }
}

/// Check only the TCP ports of `target`, for a router that must not see the login.
#[must_use]
pub fn diagnose_without_login(target: &str, options: &DiagnoseOptions, reason: &str) -> Diagnosis {
    let mut diagnosis = Diagnosis {
        reference: target.to_owned(),
        target: target.to_owned(),
        ..Diagnosis::default()
    };
    diagnosis.add("FRITZ!Box knows host", CheckStatus::Skip, reason);
    diagnosis.probe(options);
    diagnosis.finalize();
    diagnosis
}

impl Diagnosis {
    /// Adds one check per port and reports whether the host answered at all.
    fn probe(&mut self, options: &DiagnoseOptions) -> bool {
        let timeout = match options.dial_timeout_ms {
            0 => Duration::from_secs(2),
            milliseconds => Duration::from_millis(milliseconds),
        };
        let mut answered = false;
        for result in probe_ports(&self.target, &options.ports, timeout) {
            answered |= result.answered;
            self.add(&result.name, result.status, &result.detail);
        }
        answered
    }
    fn add(&mut self, name: &str, status: CheckStatus, detail: &str) {
        self.checks.push(Check {
            name: name.to_owned(),
            status,
            detail: detail.to_owned(),
        });
    }
    fn finalize(&mut self) {
        self.ok = !self
            .checks
            .iter()
            .any(|check| check.status == CheckStatus::Fail);
    }
}

struct ProbeResult {
    name: String,
    status: CheckStatus,
    detail: String,
    /// The host accepted or refused the connection instead of staying silent.
    answered: bool,
}

fn probe_ports(target: &str, probes: &[PortProbe], timeout: Duration) -> Vec<ProbeResult> {
    let mut results = Vec::with_capacity(probes.len());
    for chunk in probes.chunks(MAX_DIAGNOSIS_WORKERS) {
        let joined: Vec<_> = thread::scope(|scope| {
            chunk
                .iter()
                .map(|probe| scope.spawn(|| probe_port(target, probe, timeout)))
                .collect::<Vec<_>>()
                .into_iter()
                .map(|handle| {
                    handle.join().unwrap_or_else(|_| ProbeResult {
                        name: String::new(),
                        status: CheckStatus::Fail,
                        detail: String::from("probe worker failed"),
                        answered: false,
                    })
                })
                .collect()
        });
        results.extend(joined);
    }
    results
}

fn probe_port(target: &str, probe: &PortProbe, timeout: Duration) -> ProbeResult {
    let probe_type = if probe.probe_type.is_empty() {
        "tcp"
    } else {
        &probe.probe_type
    };
    let name = format!(
        "{} {} ({})",
        probe_type.to_ascii_uppercase(),
        probe.port,
        probe.label
    );
    let failure = if probe.optional {
        CheckStatus::Warn
    } else {
        CheckStatus::Fail
    };
    let connection = connect_tcp(target, probe.port, timeout);
    let answered = match &connection {
        Ok(_) => true,
        Err(error) => error.kind() == std::io::ErrorKind::ConnectionRefused,
    };
    let (open, success, problem) = if probe_type == "ssh" {
        (
            connection.is_ok_and(|stream| has_ssh_banner(stream, timeout)),
            "ssh handshake ok",
            "closed or no ssh banner",
        )
    } else {
        (connection.is_ok(), "open", "closed or filtered")
    };
    let (status, detail) = if open {
        (CheckStatus::Ok, success)
    } else {
        (failure, problem)
    };
    ProbeResult {
        name,
        status,
        detail: detail.to_owned(),
        answered,
    }
}

fn connect_tcp(target: &str, port: u16, timeout: Duration) -> std::io::Result<TcpStream> {
    let ip: IpAddr = target.parse().map_err(std::io::Error::other)?;
    TcpStream::connect_timeout(&SocketAddr::new(ip, port), timeout)
}

fn has_ssh_banner(mut stream: TcpStream, timeout: Duration) -> bool {
    let mut buffer = [0_u8; 255];
    stream.set_read_timeout(Some(timeout)).is_ok()
        && stream
            .read(&mut buffer)
            .is_ok_and(|size| buffer[..size].starts_with(b"SSH-"))
}

/// Test a TCP port with a bounded connect timeout.
#[must_use]
pub fn dial_tcp(target: &str, port: u16, timeout: Duration) -> bool {
    connect_tcp(target, port, timeout).is_ok()
}

/// Test a TCP port and require an SSH protocol banner.
#[must_use]
pub fn dial_ssh(target: &str, port: u16, timeout: Duration) -> bool {
    connect_tcp(target, port, timeout).is_ok_and(|stream| has_ssh_banner(stream, timeout))
}

#[cfg(test)]
mod tests {
    use super::{
        CheckStatus, DiagnoseOptions, PortProbe, all_public, classify_resolved_host,
        diagnose_without_login, is_private_ip, parse_linux_default_gateway,
    };
    use std::{
        io::Read,
        net::{IpAddr, Ipv4Addr, TcpListener},
    };

    #[test]
    fn diagnosis_without_login_only_opens_tcp_connections() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let options = DiagnoseOptions {
            ports: vec![PortProbe {
                port: listener.local_addr().unwrap().port(),
                label: "web".to_owned(),
                probe_type: "tcp".to_owned(),
                optional: true,
            }],
            dial_timeout_ms: 500,
        };
        let diagnosis = diagnose_without_login("127.0.0.1", &options, "not yours");
        assert!(diagnosis.ok);
        let status: Vec<_> = diagnosis.checks.iter().map(|check| check.status).collect();
        assert_eq!(status, [CheckStatus::Skip, CheckStatus::Ok]);
        let mut received = Vec::new();
        let (mut peer, _) = listener.accept().unwrap();
        peer.read_to_end(&mut received).unwrap();
        assert!(received.is_empty());
    }

    #[test]
    fn router_classification_matches_go() {
        assert!(is_private_ip(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))));
        assert!(is_private_ip("169.254.1.1".parse().unwrap()));
        assert!(!is_private_ip("8.8.8.8".parse().unwrap()));
        assert!(all_public(&[String::from("127.0.0.1")]));
        assert!(
            classify_resolved_host(&[String::from("8.8.8.8")], Some("8.8.8.8".parse().unwrap()))
                .is_gateway
        );
    }

    #[test]
    fn gateway_parsers_accept_expected_routes() {
        assert_eq!(
            parse_linux_default_gateway("default via 192.168.178.1 dev en0"),
            Some("192.168.178.1".parse().unwrap())
        );
    }
}
