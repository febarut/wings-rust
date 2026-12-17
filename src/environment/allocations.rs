//! Server port and network allocation mappings for Docker containers.

use std::collections::HashMap;

use bollard::secret::{PortBinding, PortMap};
use serde::{Deserialize, Serialize};

use super::settings::DockerNetworkConfig;

/// Default IP/port allocation for a server.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DefaultMapping {
    pub ip: String,
    pub port: u16,
}

/// Port and IP allocations assigned to a server.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Allocations {
    /// Whether to create a dedicated bridge network with SNAT to `default.ip`.
    #[serde(default)]
    pub force_outgoing_ip: bool,
    /// Default allocation used for `{SERVER_IP}` and `{SERVER_PORT}`.
    #[serde(default, rename = "default")]
    pub default_mapping: DefaultMapping,
    /// Map of host IP -> list of ports bound on that IP.
    #[serde(default)]
    pub mappings: HashMap<String, Vec<i32>>,
}

impl Allocations {
    /// Converts allocation mappings into Docker `PortMap` bindings (TCP + UDP for each valid port).
    pub fn bindings(&self) -> PortMap {
        let mut out: PortMap = HashMap::new();

        for (ip, ports) in &self.mappings {
            for &port in ports {
                if !(1..=65535).contains(&port) {
                    continue;
                }

                let binding = PortBinding {
                    host_ip: Some(ip.clone()),
                    host_port: Some(port.to_string()),
                };

                let tcp = format!("{port}/tcp");
                let udp = format!("{port}/udp");

                out.entry(tcp)
                    .or_insert_with(|| Some(Vec::new()))
                    .get_or_insert_with(Vec::new)
                    .push(binding.clone());
                out.entry(udp)
                    .or_insert_with(|| Some(Vec::new()))
                    .get_or_insert_with(Vec::new)
                    .push(binding);
            }
        }

        out
    }

    /// Returns Docker port bindings with `127.0.0.1` remapped to the Docker network interface,
    /// or stripped completely when `network.ispn` is enabled.
    pub fn docker_bindings(&self, network: &DockerNetworkConfig) -> PortMap {
        let mut out = self.bindings();

        for binds in out.values_mut().flatten() {
            binds.retain_mut(|alloc| {
                if alloc.host_ip.as_deref() == Some("127.0.0.1") {
                    if network.ispn {
                        return false;
                    }
                    alloc.host_ip = Some(network.interface.clone());
                }
                true
            });
        }

        out
    }

    /// Converts allocation mappings into an `ExposedPorts` map for Docker container creation.
    pub fn exposed_ports(&self, network: &DockerNetworkConfig) -> HashMap<String, HashMap<(), ()>> {
        self.docker_bindings(network)
            .into_keys()
            .map(|port| (port, HashMap::new()))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bindings_skips_invalid_ports_and_creates_tcp_udp() {
        let mut mappings = HashMap::new();
        mappings.insert("10.0.0.5".to_string(), vec![0, -1, 65536, 25565]);
        let allocs = Allocations {
            mappings,
            ..Default::default()
        };

        let out = allocs.bindings();
        assert_eq!(out.len(), 2);
        assert_eq!(out["25565/tcp"].as_ref().unwrap().len(), 1);
        assert_eq!(out["25565/udp"].as_ref().unwrap().len(), 1);
    }

    #[test]
    fn docker_bindings_ispn_handles_repeated_loopback_port() {
        let mut mappings = HashMap::new();
        mappings.insert("127.0.0.1".to_string(), vec![25565, 25565]);
        let allocs = Allocations {
            mappings,
            ..Default::default()
        };
        let net = DockerNetworkConfig {
            ispn: true,
            ..Default::default()
        };

        let out = allocs.docker_bindings(&net);
        assert!(out["25565/tcp"].as_ref().unwrap().is_empty());
        assert!(out["25565/udp"].as_ref().unwrap().is_empty());
    }

    #[test]
    fn docker_bindings_replaces_loopback_address() {
        let mut mappings = HashMap::new();
        mappings.insert("127.0.0.1".to_string(), vec![25565]);
        mappings.insert("10.0.0.5".to_string(), vec![25565]);
        let allocs = Allocations {
            mappings,
            ..Default::default()
        };
        let net = DockerNetworkConfig {
            interface: "172.18.0.1".to_string(),
            ispn: false,
            ..Default::default()
        };

        let out = allocs.docker_bindings(&net);
        let mut ips: Vec<String> = out["25565/tcp"]
            .as_ref()
            .unwrap()
            .iter()
            .filter_map(|b| b.host_ip.clone())
            .collect();
        ips.sort();
        assert_eq!(ips, vec!["10.0.0.5", "172.18.0.1"]);

        let exposed = allocs.exposed_ports(&net);
        assert!(exposed.contains_key("25565/tcp"));
        assert!(exposed.contains_key("25565/udp"));
    }
}
