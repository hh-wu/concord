//! The ports a config lets tailnet peers reach on the device's loopback. A core that owns its
//! profile takes them from the profile; one that a host drives takes them from the host's
//! request and from nothing else.

use concord_common::mesh::InboundPorts;
use concord_config::general::General;
use concord_config::{ConfigError, Profile};
use concord_inbound::{HeldPort, held_ports};

use crate::apply::{Applied, Built, listen_spec};
use crate::error::Failure;
use crate::views::WarningView;

#[cfg(test)]
#[path = "peer_ports_tests.rs"]
mod tests;

/// Resolves the external-controller address once a candidate config is in force.
pub type ControllerAddress = Box<dyn FnOnce(&General) -> String + Send>;

/// What an apply's request says about peer ports.
pub struct PeerAdmission {
    /// The whole table of a host that drives the core. A core that owns its profile ignores it.
    pub host_ports: InboundPorts,
    /// Where the external controller listens once the request's config is in force, asked once
    /// while the config guard is held.
    pub controller: ControllerAddress,
    /// Keeps the global ports and LAN settings in force, as mihomo's reload without `force`
    /// does (`hub/executor/executor.go:186-204`).
    pub keep_listener_settings: bool,
}

impl Default for PeerAdmission {
    fn default() -> Self {
        PeerAdmission {
            host_ports: InboundPorts::default(),
            controller: Box::new(|general| general.external_controller.clone()),
            keep_listener_settings: false,
        }
    }
}

pub(super) enum Source<'a> {
    Profile,
    Host(&'a InboundPorts),
}

impl Source<'_> {
    pub(super) fn of(standalone: bool, host: &InboundPorts) -> Source<'_> {
        if standalone {
            Source::Profile
        } else {
            Source::Host(host)
        }
    }

    pub(super) fn ports(&self, profile: &Profile) -> Result<InboundPorts, ConfigError> {
        match self {
            Source::Profile => profile.mesh.inbound_ports(),
            Source::Host(ports) => Ok((*ports).clone()),
        }
    }

    pub(super) fn ignored(&self, profile: &Profile) -> Option<WarningView> {
        let written = matches!(self, Source::Host(_)) && !profile.mesh.inbound.is_null();
        written.then(|| {
            WarningView::info(
                "host_owned_key",
                "mesh.tailscale.inbound",
                "the host sets this; the profile's value is ignored",
            )
        })
    }
}

/// Refuses a table that lists a port this core's own listeners hold: peers would reach the
/// core itself, as a client on loopback.
pub(super) fn refuse_own_ports(built: &Built, controller: &str) -> Result<(), Failure> {
    refuse_own_ports_for_general(&built.applied, &built.applied.general, controller)
}

pub(super) fn refuse_own_ports_for_general(
    applied: &Applied,
    general: &General,
    controller: &str,
) -> Result<(), Failure> {
    let listed = &applied.peer_ports;
    if listed.is_empty() || applied.mesh.is_none() {
        return Ok(());
    }
    let mut held = held_ports(&listen_spec(general), &applied.inbounds.listeners);
    let named = |label: &str, address: &str, udp: bool| {
        let port = address.rsplit_once(':')?.1.parse::<u16>().ok()?;
        (port != 0).then(|| HeldPort {
            label: label.to_owned(),
            port,
            tcp: true,
            udp,
        })
    };
    held.extend(named("dns.listen", &applied.dns_listen, true));
    held.extend(named("external-controller", controller, false));
    for holder in held {
        let protocol = if holder.tcp && listed.tcp.contains(&holder.port) {
            "tcp"
        } else if holder.udp && listed.udp.contains(&holder.port) {
            "udp"
        } else {
            continue;
        };
        return Err(Failure::config_kept(ConfigError::new(format!(
            "tailscale inbound {protocol} port {} is where this core's {} listens",
            holder.port, holder.label
        ))));
    }
    Ok(())
}
