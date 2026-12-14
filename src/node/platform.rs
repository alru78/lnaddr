//! The node platforms that package the node (umbrelOS, StartOS), and what
//! their packages declare about where it runs.
//!
//! Nothing here is guessed. Only the package knows that the node runs on a
//! platform, where that platform's Tor proxy is, and that the backend's
//! credential is a file the platform's Lightning app owns. So the package
//! says so in `LNADDR_NODE_PLATFORM` and the settings below, and the node
//! then speaks of that platform's settings form instead of a host's
//! environment. Each of them is refused without `LNADDR_NODE_PLATFORM`, so
//! that no other host sets one by accident.

use deadhop_netengine::privacy::PlatformFacts;
use serde::{Deserialize, Serialize};

/// A node platform the node is packaged for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Umbrel,
    Startos,
}

/// What the package declares.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Platform {
    pub kind: Kind,
    /// `LNADDR_NODE_TOR_PROXY`: the platform's Tor SOCKS proxy, when it has one.
    pub tor_proxy: Option<String>,
    /// `LNADDR_NODE_USE_TOR`: every relay goes through that proxy, and the
    /// proxies are locked (Relays through Tor, in the package's settings).
    pub use_tor: bool,
}

/// The settings that only a platform's package may set.
const PACKAGE_SETTINGS: [&str; 2] = ["LNADDR_NODE_TOR_PROXY", "LNADDR_NODE_USE_TOR"];

impl Platform {
    /// The platform from the environment, or `None` on any other host.
    pub fn from_lookup(lookup: &dyn Fn(&str) -> Option<String>) -> Result<Option<Self>, String> {
        let get = |k: &str| lookup(k).filter(|v| !v.trim().is_empty());
        let kind = match get("LNADDR_NODE_PLATFORM").as_deref().map(str::trim) {
            None => {
                return match PACKAGE_SETTINGS.iter().find(|k| get(k).is_some()) {
                    Some(k) => Err(format!(
                        "{k} is set by a node platform's package, together with LNADDR_NODE_PLATFORM"
                    )),
                    None => Ok(None),
                }
            }
            Some("umbrel") => Kind::Umbrel,
            Some("startos") => Kind::Startos,
            Some(o) => return Err(format!("LNADDR_NODE_PLATFORM: {o:?} is not umbrel or startos")),
        };
        let tor_proxy = match get("LNADDR_NODE_TOR_PROXY") {
            Some(url) if url.trim().starts_with("socks5://") => Some(crate::settings::proxy_url(&url)?),
            Some(url) => return Err(format!("LNADDR_NODE_TOR_PROXY: {url:?} is not a socks5:// address")),
            None => None,
        };
        let use_tor = match get("LNADDR_NODE_USE_TOR") {
            Some(v) => crate::settings::flag("LNADDR_NODE_USE_TOR", &v)?,
            None => false,
        };
        if use_tor {
            if tor_proxy.is_none() {
                return Err(match kind {
                    Kind::Startos => {
                        "LNADDR_NODE_USE_TOR needs the Tor service: install it from the Marketplace".into()
                    }
                    Kind::Umbrel => "LNADDR_NODE_USE_TOR needs LNADDR_NODE_TOR_PROXY, which the package sets".into(),
                });
            }
            if get("LNADDR_NODE_SOCKS5").is_some() {
                return Err("LNADDR_NODE_USE_TOR and LNADDR_NODE_SOCKS5 both name the relay proxy: set one".into());
            }
        }
        Ok(Some(Platform {
            kind,
            tor_proxy,
            use_tor,
        }))
    }

    /// The proxy relays go through, when Relays through Tor is on.
    pub fn relay_proxy(&self) -> Option<&str> {
        self.use_tor.then_some(self.tor_proxy.as_deref()).flatten()
    }

    pub fn name(&self) -> &'static str {
        name(self.kind)
    }

    /// Where operators change the package's settings.
    pub fn settings_place(&self) -> &'static str {
        settings_place(Some(self.kind))
    }

    /// What the privacy audit needs to know.
    pub fn facts(&self) -> PlatformFacts {
        PlatformFacts {
            name: self.name().into(),
            machine: machine(self.kind).into(),
            settings_place: self.settings_place().into(),
            indexer_place: None,
            electrum_on_device: None,
            tor_proxy: self.tor_proxy.clone(),
            tor_missing: match self.kind {
                Kind::Startos => Some("Install the Tor service from the Marketplace".into()),
                Kind::Umbrel => None,
            },
            use_tor: self.use_tor,
            // The status page, next to the node on purpose.
            expected_listeners: vec![(8080, "status page".into())],
            host_ports_fix: match self.kind {
                Kind::Umbrel => "umbrelOS serves the status page on your LAN through its app proxy. Check that your \
                                 router forwards no port to this device."
                    .into(),
                Kind::Startos => "StartOS serves the status page on your LAN. Check that your router forwards no \
                                  port to this server."
                    .into(),
            },
        }
    }
}

/// The platform's own name.
pub fn name(kind: Kind) -> &'static str {
    match kind {
        Kind::Umbrel => "umbrelOS",
        Kind::Startos => "StartOS",
    }
}

fn machine(kind: Kind) -> &'static str {
    match kind {
        Kind::Umbrel => "device",
        Kind::Startos => "server",
    }
}

/// Where the settings are changed: the platform's form, or the host's own
/// configuration when no platform runs the node.
pub fn settings_place(kind: Option<Kind>) -> &'static str {
    match kind {
        Some(Kind::Umbrel) => "the app's settings in umbrelOS (right-click its icon, then Settings)",
        Some(Kind::Startos) => "deadhop lnaddr, Actions, Configure",
        None => "the node's LNADDR_NODE_* environment or its configuration file",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::config::tests::env;

    fn platform(pairs: &[(&str, &str)]) -> Result<Option<Platform>, String> {
        Platform::from_lookup(&env(pairs))
    }

    #[test]
    fn no_platform_is_no_platform_and_its_settings_are_refused_alone() {
        assert_eq!(platform(&[]), Ok(None));
        assert_eq!(platform(&[("LNADDR_NODE_PLATFORM", " ")]), Ok(None));
        let e = platform(&[("LNADDR_NODE_USE_TOR", "true")]).unwrap_err();
        assert!(e.starts_with("LNADDR_NODE_USE_TOR is set by"), "{e}");
        let e = platform(&[("LNADDR_NODE_TOR_PROXY", "socks5://10.0.0.1:9050")]).unwrap_err();
        assert!(e.starts_with("LNADDR_NODE_TOR_PROXY is set by"), "{e}");
        let e = platform(&[("LNADDR_NODE_PLATFORM", "raspiblitz")]).unwrap_err();
        assert!(e.contains("is not umbrel or startos"), "{e}");
    }

    #[test]
    fn a_package_declares_its_platform_and_tor() {
        let p = platform(&[
            ("LNADDR_NODE_PLATFORM", "umbrel"),
            ("LNADDR_NODE_TOR_PROXY", "socks5://10.21.21.11:9050"),
        ])
        .unwrap()
        .unwrap();
        assert_eq!(p.kind, Kind::Umbrel);
        assert_eq!(p.relay_proxy(), None, "Tor is there, but not turned on");
        assert_eq!(p.name(), "umbrelOS");
        let f = p.facts();
        assert_eq!(f.machine, "device");
        assert!(f.tor_missing.is_none() && !f.use_tor);
        assert!(f.host_ports_fix.contains("app proxy"));

        let p = platform(&[
            ("LNADDR_NODE_PLATFORM", "startos"),
            ("LNADDR_NODE_TOR_PROXY", "socks5://10.0.3.1:9050"),
            ("LNADDR_NODE_USE_TOR", "true"),
        ])
        .unwrap()
        .unwrap();
        assert_eq!(p.relay_proxy(), Some("socks5://10.0.3.1:9050"));
        assert_eq!(p.settings_place(), "deadhop lnaddr, Actions, Configure");
        let f = p.facts();
        assert_eq!((f.machine.as_str(), f.use_tor), ("server", true));
        assert_eq!(f.expected_listeners, vec![(8080, "status page".to_string())]);
        assert!(f.tor_missing.unwrap().contains("Marketplace"));
        assert!(f.host_ports_fix.contains("StartOS"));
        assert!(settings_place(None).contains("LNADDR_NODE_"));
        assert!(settings_place(Some(Kind::Umbrel)).contains("right-click"));
    }

    #[test]
    fn tor_mistakes_are_named() {
        let e = platform(&[
            ("LNADDR_NODE_PLATFORM", "umbrel"),
            ("LNADDR_NODE_TOR_PROXY", "http://10.0.0.1:8118"),
        ])
        .unwrap_err();
        assert!(e.contains("is not a socks5://"), "{e}");
        let e = platform(&[("LNADDR_NODE_PLATFORM", "startos"), ("LNADDR_NODE_USE_TOR", "yes")]).unwrap_err();
        assert!(e.contains("Marketplace"), "{e}");
        let e = platform(&[("LNADDR_NODE_PLATFORM", "umbrel"), ("LNADDR_NODE_USE_TOR", "on")]).unwrap_err();
        assert!(e.contains("which the package sets"), "{e}");
        let e = platform(&[("LNADDR_NODE_PLATFORM", "umbrel"), ("LNADDR_NODE_USE_TOR", "maybe")]).unwrap_err();
        assert!(e.contains("is not on or off"), "{e}");
        let e = platform(&[
            ("LNADDR_NODE_PLATFORM", "umbrel"),
            ("LNADDR_NODE_TOR_PROXY", "socks5://10.0.0.1:9050"),
            ("LNADDR_NODE_USE_TOR", "true"),
            ("LNADDR_NODE_SOCKS5", "socks5://127.0.0.1:9050"),
        ])
        .unwrap_err();
        assert!(e.contains("both name the relay proxy"), "{e}");
    }
}
