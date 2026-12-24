use anyhow::{ensure, Context, Result};
use serde::Serialize;
use std::{
    collections::HashSet,
    fs,
    io::{self, Write},
    path::Path,
};

#[derive(Debug, Serialize, PartialEq, Eq)]
struct Inventory {
    embedded_tc: bool,
    verbs_ingress: bool,
    interfaces: Vec<Interface>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub(crate) struct Interface {
    name: String,
    pub(crate) index: u32,
    state: String,
    pub(crate) mtu: u32,
    speed_mbps: Option<u32>,
    driver: Option<String>,
    device: Option<String>,
    numa_node: Option<u32>,
    netdev_rx_queues: Option<usize>,
    netdev_tx_queues: Option<usize>,
    pub(crate) rdma_port1: Option<String>,
    pub(crate) clock: Option<String>,
}

fn read(path: &Path) -> Option<String> {
    Some(fs::read_to_string(path).ok()?.trim().to_owned())
}

fn link_name(path: &Path) -> Option<String> {
    Some(
        fs::canonicalize(path)
            .ok()?
            .file_name()?
            .to_str()?
            .to_owned(),
    )
}

fn unique_entry(dir: &Path, matches: impl Fn(&Path) -> bool) -> Option<String> {
    let mut found = None;
    for entry in fs::read_dir(dir).ok()? {
        let entry = entry.ok()?;
        if matches(&entry.path()) {
            if found.is_some() {
                return None;
            }
            found = Some(entry.file_name().into_string().ok()?);
        }
    }
    found
}

fn describe(root: &Path, name: String) -> Result<Interface> {
    ensure!(
        !matches!(name.as_str(), "" | "." | "..") && !name.contains('/'),
        "invalid network interface {name:?}"
    );
    let net = root.join(&name);
    let number = |attr| read(&net.join(attr))?.parse::<u32>().ok();
    let index = number("ifindex").with_context(|| format!("unknown interface {name:?}"))?;
    let device = net.join("device");
    let queues = fs::read_dir(net.join("queues"))
        .ok()
        .and_then(|dir| dir.collect::<io::Result<Vec<_>>>().ok());
    let count = |prefix: &str| {
        queues.as_ref().map(|list| {
            list.iter()
                .filter(|q| {
                    q.file_name()
                        .as_encoded_bytes()
                        .starts_with(prefix.as_bytes())
                })
                .count()
        })
    };
    Ok(Interface {
        index,
        state: read(&net.join("operstate")).context("reading operstate")?,
        mtu: number("mtu").context("reading MTU")?,
        speed_mbps: number("speed").filter(|speed| *speed > 0),
        driver: link_name(&device.join("driver")),
        device: link_name(&device),
        numa_node: number("device/numa_node"),
        netdev_rx_queues: count("rx-"),
        netdev_tx_queues: count("tx-"),
        rdma_port1: unique_entry(&device.join("infiniband"), |node| {
            read(&node.join("ports/1/gid_attrs/ndevs/0")).as_ref() == Some(&name)
        }),
        clock: unique_entry(&device.join("ptp"), |_| true),
        name,
    })
}

pub(crate) fn lookup(name: &str) -> Result<Interface> {
    describe(Path::new("/sys/class/net"), name.to_owned())
}

fn discover(root: &Path, mut names: Vec<String>) -> Result<Inventory> {
    if names.is_empty() {
        for entry in fs::read_dir(root).context("listing network interfaces")? {
            names.push(
                entry?
                    .file_name()
                    .into_string()
                    .ok()
                    .context("non-UTF8 interface name")?,
            );
        }
        names.sort();
    }
    let mut seen = HashSet::new();
    let mut interfaces = Vec::with_capacity(names.len());
    for name in names {
        let iface = describe(root, name)?;
        ensure!(
            seen.insert(iface.index),
            "duplicate interface {:?}",
            iface.name
        );
        interfaces.push(iface);
    }
    Ok(Inventory {
        embedded_tc: cfg!(embedded_ebpf),
        verbs_ingress: cfg!(feature = "verbs-ingress"),
        interfaces,
    })
}

pub fn inspect(names: Vec<String>, json: bool) -> Result<()> {
    let inventory = discover(Path::new("/sys/class/net"), names)?;
    let mut out = io::stdout().lock();
    if json {
        serde_json::to_writer(&mut out, &inventory)?;
        writeln!(out)?;
    } else {
        writeln!(
            out,
            "Build   embedded TC={}   verbs={}",
            inventory.embedded_tc, inventory.verbs_ingress
        )?;
        writeln!(
            out,
            "Interface        State       MTU     Mb/s Driver       RX   TX RDMA port 1   Clock"
        )?;
        for i in inventory.interfaces {
            let speed = i.speed_mbps.map(|n| n.to_string());
            let number = |n: Option<usize>| n.map_or_else(|| "-".to_owned(), |v| v.to_string());
            writeln!(
                out,
                "{:<16} {:<9} {:>5} {:>8} {:<10} {:>4} {:>4} {:<13} {}",
                i.name,
                i.state,
                i.mtu,
                speed.as_deref().unwrap_or("-"),
                i.driver.as_deref().unwrap_or("-"),
                number(i.netdev_rx_queues),
                number(i.netdev_tx_queues),
                i.rdma_port1.as_deref().unwrap_or("-"),
                i.clock.as_deref().unwrap_or("-")
            )?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn stub(root: &Path, name: &str, index: u32) {
        let dir = root.join(name);
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("ifindex"), index.to_string()).unwrap();
        fs::write(dir.join("operstate"), "up\n").unwrap();
        fs::write(dir.join("mtu"), "1500\n").unwrap();
    }

    #[test]
    fn distinguishes_matched_port_from_kernel_queues_and_ambiguous_mappings() {
        let root = tempfile::tempdir().unwrap();
        stub(root.path(), "p1", 42);
        let net = root.path().join("p1");
        for name in ["rx-0", "rx-1", "tx-0"] {
            fs::create_dir_all(net.join("queues").join(name)).unwrap();
        }
        let device = net.join("0000:01:00.0");
        fs::create_dir_all(device.join("ptp/ptp3")).unwrap();
        fs::write(device.join("numa_node"), "-1\n").unwrap();
        symlink(&device, net.join("device")).unwrap();
        let add_port = |node: &str, iface| {
            let path = device
                .join("infiniband")
                .join(node)
                .join("ports/1/gid_attrs/ndevs");
            fs::create_dir_all(&path).unwrap();
            fs::write(path.join("0"), iface).unwrap();
        };
        add_port("rdma1", "p0");
        add_port("rdma2", "p1\n");
        fs::write(net.join("speed"), "-1\n").unwrap();
        let mut expected = Interface {
            name: "p1".into(),
            index: 42,
            state: "up".into(),
            mtu: 1500,
            speed_mbps: None,
            driver: None,
            device: Some("0000:01:00.0".into()),
            numa_node: None,
            netdev_rx_queues: Some(2),
            netdev_tx_queues: Some(1),
            rdma_port1: Some("rdma2".into()),
            clock: Some("ptp3".into()),
        };
        assert_eq!(describe(root.path(), "p1".into()).unwrap(), expected);
        add_port("rdma3", "p1");
        fs::create_dir(device.join("ptp/ptp4")).unwrap();
        expected.clock = None;
        expected.rdma_port1 = None;
        assert_eq!(describe(root.path(), "p1".into()).unwrap(), expected);
    }

    #[test]
    fn preserves_selection_order_and_rejects_aliases() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        stub(root, "b", 1);
        stub(root, "a", 2);
        let order = |names| {
            discover(root, names)
                .unwrap()
                .interfaces
                .into_iter()
                .map(|i| i.name)
                .collect::<Vec<_>>()
        };
        assert_eq!(order(vec![]), ["a", "b"]);
        assert_eq!(order(vec!["b".into(), "a".into()]), ["b", "a"]);
        stub(root, "alias", 2);
        for name in ["a", "alias", "missing", ".", "..", "../b", "", "/tmp"] {
            assert!(
                discover(root, vec!["a".into(), name.into()]).is_err(),
                "{name}"
            );
        }
    }
}
