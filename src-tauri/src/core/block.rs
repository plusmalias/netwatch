//! What blocking (see `block.rs`) needs to know from the rest of NetWatch.

use super::*;
use crate::block::{Kind, Plan};

impl Core {
    /// A plan to block a listed device by its current address.
    pub fn device_block_plan(&self, mac: &str) -> Result<Plan, String> {
        let network = self.net.read().unwrap().as_ref().and_then(|n| n.gateway_mac.clone());
        let store = self.store.lock().unwrap();
        let d = store.resolve(mac).and_then(|m| store.devices.get(&m)).ok_or("unknown device")?;
        device_plan(d, network.as_deref())
    }

    pub fn emit_blocked(&self, list: &crate::block::BlockList) {
        self.emit("blocked", list);
    }
}

fn device_plan(d: &Device, network: Option<&str>) -> Result<Plan, String> {
    if d.is_self {
        return Err("This is the computer you're using.".into());
    }
    if d.is_gateway {
        return Err("This is a router. Blocking it would cut this computer off from the internet.".into());
    }
    // Its address belongs to some other device on this network.
    if network.is_some() && d.network.is_some() && d.network.as_deref() != network {
        return Err("This device was last seen on another network. Connect to that network to block it.".into());
    }
    let ip: IpAddr = d.ip.parse().map_err(|_| "NetWatch doesn't know this device's address yet.")?;
    let label = [&d.label, &d.friendly_name, &d.hostname].into_iter().flatten().next().cloned();
    Ok(Plan { kind: Kind::Device, target: ip.to_string(), label, mac: Some(d.mac.clone()), ips: vec![ip] })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_other_devices_on_this_network_can_be_blocked() {
        let gw = Some("02:00:00:00:00:01".to_string());
        let mut d = Device { mac: "02:00:00:00:00:09".into(), ip: "192.168.0.20".into(), label: Some("TV".into()), network: gw.clone(), ..Default::default() };
        let p = device_plan(&d, gw.as_deref()).unwrap();
        assert_eq!((p.target.as_str(), p.label.as_deref(), p.mac.as_deref()), ("192.168.0.20", Some("TV"), Some("02:00:00:00:00:09")));
        assert!(device_plan(&d, Some("02:00:00:00:00:02")).unwrap_err().contains("another network"));
        d.is_gateway = true;
        assert!(device_plan(&d, gw.as_deref()).is_err());
        d.is_gateway = false;
        d.is_self = true;
        assert!(device_plan(&d, gw.as_deref()).is_err());
    }
}
