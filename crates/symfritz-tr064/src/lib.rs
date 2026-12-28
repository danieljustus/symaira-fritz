#![deny(unsafe_code)]

//! SOAP/TR-064 protocol engine for the staged Rust port.

mod capabilities;
mod client;
mod discovery;
pub mod dns;
pub mod firmware;
mod homeauto;
mod port_forwards;
mod safeurl;
mod soap;
mod transport;

pub use capabilities::{
    CALL_ACTIVE_INCOMING, CALL_ACTIVE_OUTGOING, CALL_ALL, CALL_INCOMING, CALL_MISSED,
    CALL_OUTGOING, CALL_REJECTED, Call, Check, CheckStatus, DiagnoseOptions, Diagnosis,
    DslLineStats, ErrorKind, Host, LogEvent, MAX_TABLE_ENTRIES, MESH_RESPONSE_LIMIT, MeshInterface,
    MeshLink, MeshNode, MeshTopology, PortProbe, Radio, ResolveHostInfo, Status, StatusError,
    StatusFailure, TrafficData, WlanClient, all_public, classify_resolved_host, default_probes,
    diagnose_without_login, dial_ssh, dial_tcp, error_kind, is_private_ip,
    parse_linux_default_gateway, parse_mesh_topology, probe_tr064,
};
pub use client::{
    Client, ClientError, CnonceSource, Method, Request, Response, Transport, TransportError,
};
pub use discovery::{
    Action, Argument, DiscoveryError, Service, find_service_by_name, parse_description,
};
pub use homeauto::{HomeautoDevice, homeauto_service};
pub use port_forwards::PortForward;
pub use safeurl::{
    SafeUrlError, redact_error_message, redact_raw_url, redact_url, validate_request_url,
};
pub use soap::{SoapParseError, build_request, parse_fault, parse_response};
pub use transport::{
    BlockingHttpTransport, DEFAULT_RESPONSE_LIMIT, HttpTransportConfig, HttpTransportError,
    crypto_provider, endpoint_unreachable_message,
};
