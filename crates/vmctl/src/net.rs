//! Per-decoy plumbing (ADR 0003). Builds commands; `main` runs them.
//!
//! ```text
//! host namespace            namespace foiled-<id>
//! foil-<id> (.1/29) ─veth── up0 ─┐
//!                                br0 (no address)
//!                          tap0 ─┘──virtio-net── guest eth0 (.2/29)
//! ```
//!
//! The VMM sits in `foiled-<id>`, which has no address and no route, so a
//! process that escapes the guest still has no network of its own.

use std::net::Ipv4Addr;

use serde_json::Value;

use crate::policy::{Port, Proto};
use crate::state::VmState;
use crate::{Context, Error, Result};

pub type Argv = Vec<String>;

fn argv(s: &str) -> Argv {
    s.split_whitespace().map(str::to_string).collect()
}

pub fn iface(id: &str) -> String {
    format!("foil-{id}")
}

pub fn netns(id: &str) -> String {
    format!("foiled-{id}")
}

/// Where `ip netns add` mounts it.
pub fn netns_path(id: &str) -> String {
    format!("/run/netns/{}", netns(id))
}

/// Namespace, veth pair, bridge and tap, before the VM starts.
pub fn setup(id: &str, vm: &VmState) -> Vec<Argv> {
    let (ns, host) = (netns(id), iface(id));
    let (gw, uid) = (vm.gateway_v4, vm.uid);
    [
        format!("ip netns add {ns}"),
        // First, so no device in the namespace ever speaks IPv6.
        format!(
            "ip netns exec {ns} sysctl -qw net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.default.disable_ipv6=1"
        ),
        format!("ip link add {host} type veth peer name up0 netns {ns}"),
        format!(
            "sysctl -qw net.ipv6.conf.{host}.disable_ipv6=1 net.ipv4.conf.{host}.send_redirects=0 \
             net.ipv4.conf.{host}.proxy_arp=0 net.ipv4.conf.{host}.arp_ignore=1 net.ipv4.conf.{host}.arp_announce=2"
        ),
        format!("ip addr add {gw}/29 dev {host}"),
        format!("ip link set {host} up"),
        format!("ip -n {ns} link add br0 type bridge"),
        format!("ip -n {ns} tuntap add dev tap0 mode tap user {uid}"),
        format!("ip -n {ns} link set up0 master br0"),
        format!("ip -n {ns} link set tap0 master br0"),
        format!("ip -n {ns} link set up0 up"),
        format!("ip -n {ns} link set tap0 up"),
        format!("ip -n {ns} link set br0 up"),
    ]
    .iter()
    .map(|s| argv(s))
    .collect()
}

/// Remove the host side. Deleting one end of a veth pair deletes both.
pub fn teardown(id: &str) -> Argv {
    argv(&format!("ip link del {}", iface(id)))
}

fn element(frontend: Ipv4Addr, p: &Port) -> String {
    format!(
        "inet foiled published_{} {{ {frontend} . {}",
        p.protocol.as_str(),
        p.port
    )
}

/// One nftables transaction that publishes every port. `create` fails when
/// the port already belongs to a guest, so two decoys never share one.
pub fn publish(vm: &VmState) -> String {
    vm.ports
        .iter()
        .map(|p| {
            format!(
                "create element {} : {} }}\n",
                element(vm.frontend_v4, p),
                vm.guest_v4
            )
        })
        .collect()
}

pub fn unpublish(ports: &[(Ipv4Addr, Port)]) -> String {
    ports
        .iter()
        .map(|(frontend, p)| format!("delete element {} }}\n", element(*frontend, p)))
        .collect()
}

pub fn list_published(proto: Proto) -> Argv {
    argv(&format!(
        "nft -j list map inet foiled published_{}",
        proto.as_str()
    ))
}

/// Which frontend ports a map listing sends to `guest`. Works from what the
/// kernel has loaded, not from what the VM was meant to publish.
pub fn published_to(json: &str, proto: Proto, guest: Ipv4Addr) -> Result<Vec<(Ipv4Addr, Port)>> {
    let v: Value = serde_json::from_str(json).context("nft map listing")?;
    let map = v["nftables"]
        .as_array()
        .and_then(|a| a.iter().find_map(|i| i.get("map")))
        .ok_or_else(|| Error::new("nft map listing has no map"))?;
    let mut out = Vec::new();
    for pair in map["elem"].as_array().into_iter().flatten() {
        // An element with a counter or comment is wrapped in {"elem": {"val": ..}}.
        let key = pair[0].pointer("/elem/val").unwrap_or(&pair[0]);
        if pair[1].as_str().and_then(|s| s.parse().ok()) != Some(guest) {
            continue;
        }
        let frontend = key["concat"][0].as_str().and_then(|s| s.parse().ok());
        let port = key["concat"][1].as_u64().and_then(|p| p.try_into().ok());
        let (Some(frontend), Some(port)) = (frontend, port) else {
            return Err(Error::new("nft map listing has an unexpected element"));
        };
        out.push((
            frontend,
            Port {
                port,
                protocol: proto,
            },
        ));
    }
    Ok(out)
}

/// Cut live attacker sessions: removing DNAT only affects new ones.
pub fn flush_conntrack(vm: &VmState) -> [Argv; 2] {
    let g = vm.guest_v4;
    [
        argv(&format!("conntrack -D -s {g}")),
        argv(&format!("conntrack -D -r {g}")),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::slot_host;

    fn vm() -> VmState {
        VmState {
            decoy_id: "0a1b2c3d4e5f60718293a4b5c6d7e8f9".into(),
            generation: 1,
            artefact: "sha256:aa".into(),
            rootfs_sha256: "b".repeat(64),
            slot: 1,
            uid: 200_001,
            guest_v4: slot_host(1, 2),
            gateway_v4: slot_host(1, 1),
            frontend_v4: "203.0.113.20".parse().unwrap(),
            ports: vec![
                Port {
                    port: 8080,
                    protocol: Proto::Tcp,
                },
                Port {
                    port: 53,
                    protocol: Proto::Udp,
                },
            ],
            unpublished: false,
        }
    }

    #[test]
    fn the_vmm_namespace_gets_no_address() {
        let cmds: Vec<String> = setup("0a1b2c3d", &vm())
            .iter()
            .map(|a| a.join(" "))
            .collect();
        let addrs: Vec<&String> = cmds.iter().filter(|c| c.contains("addr add")).collect();
        assert_eq!(addrs, ["ip addr add 10.85.1.9/29 dev foil-0a1b2c3d"]);
        assert!(cmds.iter().any(|c| c.ends_with("mode tap user 200001")));
        let v6 = cmds.iter().position(|c| c.contains("default.disable_ipv6"));
        let link = cmds.iter().position(|c| c.contains("link add"));
        assert!(v6 < link, "IPv6 is off before any device exists");
    }

    #[test]
    fn publishing_maps_the_frontend_to_one_guest() {
        assert_eq!(
            publish(&vm()),
            "create element inet foiled published_tcp { 203.0.113.20 . 8080 : 10.85.1.10 }\n\
             create element inet foiled published_udp { 203.0.113.20 . 53 : 10.85.1.10 }\n"
        );
    }

    #[test]
    fn unpublishing_removes_exactly_this_guests_ports() {
        let json = r#"{"nftables": [{"metainfo": {}}, {"map": {"family": "inet", "name": "published_tcp",
            "table": "foiled", "map": "ipv4_addr", "elem": [
              [{"concat": ["203.0.113.20", 80]}, "10.85.1.2"],
              [{"concat": ["203.0.113.20", 8080]}, "10.85.1.10"],
              [{"elem": {"val": {"concat": ["203.0.113.21", 22]}, "comment": "x"}}, "10.85.1.10"]]}}]}"#;
        let mine = published_to(json, Proto::Tcp, vm().guest_v4).unwrap();
        assert_eq!(
            unpublish(&mine),
            "delete element inet foiled published_tcp { 203.0.113.20 . 8080 }\n\
             delete element inet foiled published_tcp { 203.0.113.21 . 22 }\n"
        );
        let empty = r#"{"nftables": [{"map": {"name": "published_tcp"}}]}"#;
        assert_eq!(published_to(empty, Proto::Tcp, vm().guest_v4), Ok(vec![]));
        assert!(published_to("{}", Proto::Tcp, vm().guest_v4).is_err());
        let odd = r#"{"nftables": [{"map": {"elem": [["any", "10.85.1.10"]]}}]}"#;
        assert!(
            published_to(odd, Proto::Tcp, vm().guest_v4).is_err(),
            "never report a port as closed because it was not understood"
        );
    }
}
