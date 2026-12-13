# vpn-monitor

Local macOS diagnostic tool that unifies the state of host-level VPNs on Mac and outbound routing on an OpenWrt (`podkop` / `sing-box`) router.

## Language

**Local VPN**:
A VPN connection terminating on a `utun*` interface on the Mac itself (such as NetBird or Amnezia), which can intercept traffic before it reaches the router.
_Avoid_: host tunnel, client VPN

**Outbound**:
A routing destination configured on the router's `podkop` / `sing-box` instance (a proxy tunnel, selector group, `direct`, or `block`).
_Avoid_: router tunnel, proxy node, route target

**Canary**:
A configured reference website periodically checked to verify end-to-end reachability of a specific network contour (e.g., direct RU, foreign via router, corporate via Local VPN).
_Avoid_: target probe, control site, favorite site

**Domain Trace**:
An on-demand, end-to-end diagnostic of a single domain name covering DNS resolution, Mac interface routing, router rule/Outbound selection, exit IP/country, and TCP/TLS/HTTP reachability.
_Avoid_: domain probe, domain check

**Event**:
An immutable record of a state transition observed by the daemon (such as an Outbound going down or recovering, a Local VPN connecting or disconnecting, or a DNS/default-route change).
_Avoid_: incident, alert, log entry

**Egress**:
The external IP address, country, city, and ASN observed by a destination website when traffic leaves through a specific Local VPN or Outbound.
_Avoid_: exit node, public profile

**Outbound Endpoint**:
The configured `host:port` of the upstream VPN server backing an Outbound, used to resolve its Egress GeoIP and test direct ISP reachability.
_Avoid_: server address, VLESS host, upstream node
