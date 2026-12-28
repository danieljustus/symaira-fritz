//! `symfritz ports`: which ports the box forwards to which device.
use super::*;
use symfritz_tr064::PortForward;

pub(super) fn execute(format: OutputFormat) -> Result<(), HandlerError> {
    let forwards = connect_tr064()?
        .port_forwards()
        .map_err(|error| HandlerError::from_client("ports failed", &error))?;
    if format != OutputFormat::Text {
        return print_structured(&forwards, format);
    }
    if forwards.is_empty() {
        println!("No port forwardings found.");
        return Ok(());
    }
    println!(
        "{:<5} {:<11} {:<27} {:<5} NAME",
        "PROTO", "PORT", "TARGET", "STATE"
    );
    for (first, more) in ranges(&forwards) {
        let target = or_dash(&first.internal_ip);
        let target = format!("{target}:{}", span(first.internal_port, more));
        let only_from = if first.remote_host.is_empty() {
            String::new()
        } else {
            format!(" (only from {})", first.remote_host)
        };
        println!(
            "{:<5} {:<11} {:<27} {:<5} {}{}",
            or_dash(&first.protocol),
            span(first.external_port, more),
            target,
            if first.enabled { "on" } else { "off" },
            or_dash(&first.name),
            only_from
        );
    }
    Ok(())
}

/// Joins forwardings that differ only in consecutive ports: the first one of
/// each range and how many ports follow it.
fn ranges(forwards: &[PortForward]) -> Vec<(&PortForward, u16)> {
    let mut ranges: Vec<(&PortForward, u16)> = Vec::new();
    for forward in forwards {
        let continued = ranges.iter_mut().find(|(first, more)| {
            let next = |port: u16| port.checked_add(*more + 1);
            next(first.external_port) == Some(forward.external_port)
                && next(first.internal_port) == Some(forward.internal_port)
                && **first
                    == PortForward {
                        external_port: first.external_port,
                        internal_port: first.internal_port,
                        ..forward.clone()
                    }
        });
        match continued {
            Some((_, more)) => *more += 1,
            None => ranges.push((forward, 0)),
        }
    }
    ranges
}

fn span(port: u16, more: u16) -> String {
    match more {
        0 => port.to_string(),
        more => format!("{port}-{}", port + more),
    }
}

#[cfg(test)]
mod tests {
    use super::{PortForward, ranges, span};

    fn forward(external_port: u16, internal_port: u16, protocol: &str) -> PortForward {
        PortForward {
            name: "app".to_owned(),
            enabled: true,
            protocol: protocol.to_owned(),
            external_port,
            internal_ip: "192.168.178.65".to_owned(),
            internal_port,
            remote_host: String::new(),
        }
    }

    #[test]
    fn only_consecutive_ports_of_the_same_forwarding_are_joined() {
        let mut off = forward(5002, 5002, "UDP");
        off.enabled = false;
        let forwards = [
            forward(5000, 5000, "UDP"),
            forward(5000, 5000, "TCP"), // the box may mix protocols
            forward(5001, 5001, "UDP"),
            forward(5001, 5001, "TCP"),
            off,
            forward(5003, 5003, "UDP"), // 5002 is off, so this starts a new range
            forward(8443, 443, "TCP"),
            forward(8444, 443, "TCP"), // another port, but the same target
            forward(65535, 65535, "TCP"),
            forward(0, 0, "TCP"),
        ];
        let ranges: Vec<_> = ranges(&forwards)
            .into_iter()
            .map(|(first, more)| {
                let port = span(first.external_port, more);
                format!("{} {port} {}", first.protocol, first.enabled)
            })
            .collect();
        assert_eq!(
            ranges,
            [
                "UDP 5000-5001 true",
                "TCP 5000-5001 true",
                "UDP 5002 false",
                "UDP 5003 true",
                "TCP 8443 true",
                "TCP 8444 true",
                "TCP 65535 true",
                "TCP 0 true",
            ]
        );
    }
}
