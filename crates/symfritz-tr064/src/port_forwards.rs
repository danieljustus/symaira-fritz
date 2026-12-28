use std::collections::BTreeMap;

use serde::Serialize;

use crate::{
    Client, ClientError, CnonceSource, ErrorKind, Transport, capabilities::checked_table_count,
    error_kind,
};

/// A port the box forwards from the internet to a device in the home network.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PortForward {
    pub name: String,
    pub enabled: bool,
    pub protocol: String,
    pub external_port: u16,
    pub internal_ip: String,
    pub internal_port: u16,
    /// The only address that may connect, if the box restricts it.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub remote_host: String,
}

impl PortForward {
    fn from_entry(entry: &BTreeMap<String, String>) -> Result<Self, ClientError> {
        let text = |name: &str| entry.get(name).cloned().unwrap_or_default();
        let invalid = |name: &str| {
            let value = text(name);
            ClientError::TableEnumeration(format!("tr064: invalid {name} value {value:?}"))
        };
        let port = |name: &str| text(name).parse().map_err(|_| invalid(name));
        Ok(Self {
            name: text("NewPortMappingDescription"),
            enabled: match text("NewEnabled").as_str() {
                "1" => true,
                "0" => false,
                _ => return Err(invalid("NewEnabled")),
            },
            protocol: text("NewProtocol"),
            external_port: port("NewExternalPort")?,
            internal_ip: text("NewInternalClient"),
            internal_port: port("NewInternalPort")?,
            // The box writes "any address" as 0.0.0.0.
            remote_host: Some(text("NewRemoteHost"))
                .filter(|host| host != "0.0.0.0")
                .unwrap_or_default(),
        })
    }
}

impl<T: Transport, C: CnonceSource> Client<T, C> {
    /// List the IPv4 port forwardings of the internet connection in use, in the
    /// order of the box. An entry that cannot be read is an error: whoever asks
    /// which ports are open must not get a shorter list.
    pub fn port_forwards(&mut self) -> Result<Vec<PortForward>, ClientError> {
        let field = "NewPortMappingNumberOfEntries";
        let (service, count) = self.wan_connection("GetPortMappingNumberOfEntries")?;
        let count = checked_table_count(count.get(field), field)?;
        let mut forwards = Vec::new();
        for index in 0..count {
            let args = BTreeMap::from([("NewPortMappingIndex".to_owned(), index.to_string())]);
            let entry = self
                .call(&service, "GetGenericPortMappingEntry", &args)
                .map_err(|error| match error_kind(&error) {
                    // The box no longer has an entry at this index.
                    ErrorKind::ServiceUnavailable => ClientError::TableEnumeration(
                        "the port forwardings changed while they were read; run the command again"
                            .to_owned(),
                    ),
                    _ => error,
                })?;
            forwards.push(PortForward::from_entry(&entry)?);
        }
        Ok(forwards)
    }
}
