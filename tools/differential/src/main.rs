// Differential oracle: decode test vectors with rustbgpd-wire 0.23.0
// and print one canonical line per vector.
//
// Input: a file of lines "<name> <as4:0|1> <hex>" (hex may be empty).
// Output: "<name> <dump>" where dump is KEEPALIVE, an OPEN / UPDATE /
// NOTIFICATION / ROUTE-REFRESH dump, or ERR when the oracle rejects
// the vector.
// MP_REACH_NLRI / MP_UNREACH_NLRI print typed for IPv4/IPv6 unicast
// (next hop as dotted-decimal when 4 bytes, else 32 lowercase hex
// digits; IPv6 prefixes the same way), VPNv4/VPNv6 (label stacks,
// RD, prefix), EVPN (route types 1-6), IPv4/IPv6 FlowSpec, and
// BGP-LS (NLRI type, protocol ID, identifier, descriptor TLVs).
// Any other AFI/SAFI is parsed typed by the oracle (labeled
// unicast, RT-Constrain) or rejected, so those vectors live in
// vectors_lenient.txt, not vectors.txt.
use bytes::Bytes;
use rustbgpd_wire::{Capability, Message, PathAttribute, decode_message};
use std::env;
use std::fs;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex16(addr: &[u8; 16]) -> String {
    hex(addr)
}

fn fmt_ip(ip: &std::net::IpAddr) -> String {
    match ip {
        std::net::IpAddr::V4(a) => a.to_string(),
        std::net::IpAddr::V6(a) => hex16(&a.octets()),
    }
}

fn fmt_link_local(ll: &Option<std::net::Ipv6Addr>) -> String {
    match ll {
        None => "-".to_string(),
        Some(a) => hex16(&a.octets()),
    }
}

fn dump_mp_prefixes(
    entries: &[rustbgpd_wire::NlriEntry],
) -> (String, String) {
    let mut v4: Vec<String> = Vec::new();
    let mut v6: Vec<String> = Vec::new();
    for e in entries {
        match &e.prefix {
            rustbgpd_wire::Prefix::V4(p) => {
                v4.push(format!("{}/{}", p.addr, p.len));
            }
            rustbgpd_wire::Prefix::V6(p) => {
                v6.push(format!("{}/{}", hex16(&p.addr.octets()), p.len));
            }
        }
    }
    (format!("[{}]", v4.join(",")), format!("[{}]", v6.join(",")))
}

fn dump_caps(caps: &[Capability]) -> String {
    let mut parts: Vec<String> = Vec::new();
    for cap in caps {
        match cap {
            Capability::MultiProtocol { afi, safi } => {
                let afi_num = *afi as u16;
                let safi_num = *safi as u8;
                parts.push(format!(
                    "1:{:02x}{:02x}00{:02x}",
                    afi_num >> 8,
                    afi_num & 0xff,
                    safi_num
                ));
            }
            Capability::RouteRefresh => parts.push("2:".to_string()),
            Capability::EnhancedRouteRefresh => {
                parts.push("128:".to_string());
            }
            Capability::FourOctetAs { asn } => {
                parts.push(format!("65:{asn:08x}"));
            }
            Capability::Unknown { code, data } => {
                parts.push(format!("{code}:{}", hex(data)));
            }
            _ => parts.push("UNHANDLED".to_string()),
        }
    }
    format!("[{}]", parts.join(","))
}

fn dump_prefixes(prefixes: &[rustbgpd_wire::Ipv4Prefix]) -> String {
    let parts: Vec<String> = prefixes
        .iter()
        .map(|p| format!("{}/{}", p.addr, p.len))
        .collect();
    format!("[{}]", parts.join(","))
}

fn dump_rd(rd: &rustbgpd_wire::evpn::RouteDistinguisher) -> String {
    hex(&rd.0)
}

fn dump_tag(tag: &rustbgpd_wire::evpn::EthernetTagId) -> String {
    if tag.is_max_et() {
        "MAX_ET".to_string()
    } else {
        format!("{}", tag.0)
    }
}

fn dump_label(label: &rustbgpd_wire::evpn::MplsLabel) -> String {
    format!("{:06x}", label.value())
}

fn dump_opt_ip(ip: &Option<std::net::IpAddr>) -> String {
    match ip {
        None => "-".to_string(),
        Some(a) => fmt_ip(a),
    }
}

fn dump_vpn_entries(
    entries: &[rustbgpd_wire::vpn::VpnNlriEntry],
) -> (String, String) {
    let mut v4: Vec<String> = Vec::new();
    let mut v6: Vec<String> = Vec::new();
    for e in entries {
        let labels: Vec<String> = e
            .nlri
            .labels
            .iter()
            .map(|l| {
                format!(
                    "{}:{}:{}",
                    l.label,
                    l.traffic_class,
                    if l.bottom_of_stack { 1 } else { 0 }
                )
            })
            .collect();
        let labels = if labels.is_empty() {
            "-".to_string()
        } else {
            labels.join("+")
        };
        let rd = hex(&e.nlri.route_distinguisher.0);
        match &e.nlri.prefix {
            rustbgpd_wire::vpn::VpnPrefix::V4 { addr, len } => {
                v4.push(format!("{labels} rd={rd} {addr}/{len}"));
            }
            rustbgpd_wire::vpn::VpnPrefix::V6 { addr, len } => {
                v6.push(format!(
                    "{labels} rd={rd} {}/{len}",
                    hex16(&addr.octets())
                ));
            }
        }
    }
    (format!("[{}]", v4.join(",")), format!("[{}]", v6.join(",")))
}

fn dump_labeled_entries(
    entries: &[rustbgpd_wire::labeled::LabeledNlriEntry],
) -> (String, String) {
    let mut v4: Vec<String> = Vec::new();
    let mut v6: Vec<String> = Vec::new();
    for e in entries {
        let labels: Vec<String> = e
            .nlri
            .labels
            .iter()
            .map(|l| {
                format!(
                    "{}:{}:{}",
                    l.label,
                    l.traffic_class,
                    if l.bottom_of_stack { 1 } else { 0 }
                )
            })
            .collect();
        let labels = if labels.is_empty() {
            "-".to_string()
        } else {
            labels.join("+")
        };
        match &e.nlri.prefix {
            rustbgpd_wire::Prefix::V4(p) => {
                v4.push(format!("{labels} {}/{}", p.addr, p.len));
            }
            rustbgpd_wire::Prefix::V6(p) => {
                v6.push(format!(
                    "{labels} {}/{}",
                    hex16(&p.addr.octets()),
                    p.len
                ));
            }
        }
    }
    (format!("[{}]", v4.join(",")), format!("[{}]", v6.join(",")))
}

fn dump_rtc(entries: &[rustbgpd_wire::rtc::RtcNlri]) -> String {
    let mut parts: Vec<String> = Vec::new();
    for e in entries {
        if e.prefix_len == 0 {
            parts.push("default".to_string());
        } else {
            parts.push(format!(
                "{}:{:016x}/{}",
                e.origin_as, e.route_target_bits, e.prefix_len
            ));
        }
    }
    format!("[{}]", parts.join(","))
}

fn dump_evpn(routes: &[rustbgpd_wire::evpn::EvpnRoute]) -> String {
    let mut parts: Vec<String> = Vec::new();
    for r in routes {
        use rustbgpd_wire::evpn::EvpnRoute::*;
        match r {
            EadPerEs(e) => parts.push(format!(
                "1:ead rd={} esi={} tag={} label={}",
                dump_rd(&e.rd),
                hex(&e.esi.0),
                dump_tag(&e.ethernet_tag),
                dump_label(&e.label)
            )),
            EadPerEvi(e) => parts.push(format!(
                "1:ead rd={} esi={} tag={} label={}",
                dump_rd(&e.rd),
                hex(&e.esi.0),
                dump_tag(&e.ethernet_tag),
                dump_label(&e.label)
            )),
            MacIp(m) => parts.push(format!(
                "2:macip rd={} esi={} tag={} mac={} ip={} label1={} label2={}",
                dump_rd(&m.rd),
                hex(&m.esi.0),
                dump_tag(&m.ethernet_tag),
                hex(&m.mac.0),
                dump_opt_ip(&m.ip),
                dump_label(&m.label1),
                match &m.label2 {
                    None => "-".to_string(),
                    Some(l) => dump_label(l),
                }
            )),
            Imet(m) => parts.push(format!(
                "3:imet rd={} tag={} orig={}",
                dump_rd(&m.rd),
                dump_tag(&m.ethernet_tag),
                fmt_ip(&m.originator_ip)
            )),
            Es(e) => parts.push(format!(
                "4:es rd={} esi={} orig={}",
                dump_rd(&e.rd),
                hex(&e.esi.0),
                fmt_ip(&e.originator_ip)
            )),
            IpPrefix(p) => {
                let pfx = match &p.prefix {
                    rustbgpd_wire::evpn::EvpnIpPrefixValue::V4(v) => {
                        format!("{}/{}", v.addr, v.len)
                    }
                    rustbgpd_wire::evpn::EvpnIpPrefixValue::V6(v) => {
                        format!("{}/{}", hex16(&v.addr.octets()), v.len)
                    }
                };
                parts.push(format!(
                    "5:ipprefix rd={} esi={} tag={} pfx={} gw={} label={}",
                    dump_rd(&p.rd),
                    hex(&p.esi.0),
                    dump_tag(&p.ethernet_tag),
                    pfx,
                    fmt_ip(&p.gateway),
                    dump_label(&p.label)
                ));
            }
            Smet(s) => parts.push(format!(
                "6:smet rd={} tag={} src={} grp={} orig={} flags={:02x}",
                dump_rd(&s.rd),
                dump_tag(&s.ethernet_tag),
                dump_opt_ip(&s.source_ip),
                dump_opt_ip(&s.group_ip),
                fmt_ip(&s.originator_ip),
                s.flags
            )),
            _ => parts.push("UNHANDLED".to_string()),
        }
    }
    format!("[{}]", parts.join(","))
}

fn dump_numeric(ops: &[rustbgpd_wire::flowspec::NumericMatch]) -> String {
    let mut s = String::new();
    for (i, t) in ops.iter().enumerate() {
        if i == 0 {
            if t.and_bit {
                s.push('&');
            }
        } else {
            s.push(if t.and_bit { '&' } else { '|' });
        }
        let cmp = match (t.lt, t.gt, t.eq) {
            (true, true, true) => "<=>",
            (true, false, true) => "<=",
            (false, true, true) => ">=",
            (true, true, false) => "<>",
            (true, false, false) => "<",
            (false, true, false) => ">",
            (false, false, true) => "=",
            _ => "~",
        };
        s.push_str(cmp);
        s.push_str(&t.value.to_string());
    }
    s
}

fn dump_bitmask(ops: &[rustbgpd_wire::flowspec::BitmaskMatch]) -> String {
    let mut s = String::new();
    for (i, t) in ops.iter().enumerate() {
        if i == 0 {
            if t.and_bit {
                s.push('&');
            }
        } else {
            s.push(if t.and_bit { '&' } else { '|' });
        }
        if t.not_bit {
            s.push('!');
        }
        s.push(if t.match_bit { '*' } else { '+' });
        s.push_str(&format!("0x{:04x}", t.value));
    }
    s
}

fn dump_flowspec(rules: &[rustbgpd_wire::flowspec::FlowSpecRule]) -> String {
    let mut out: Vec<String> = Vec::new();
    for rule in rules {
        let mut comps: Vec<String> = Vec::new();
        for c in &rule.components {
            use rustbgpd_wire::flowspec::FlowSpecComponent::*;
            match c {
                DestinationPrefix(p) | SourcePrefix(p) => {
                    let code = c.type_code();
                    match p {
                        rustbgpd_wire::flowspec::FlowSpecPrefix::V4(
                            v,
                        ) => {
                            comps.push(format!(
                                "{code}:{}/{}",
                                v.addr, v.len
                            ));
                        }
                        rustbgpd_wire::flowspec::FlowSpecPrefix::V6(
                            v,
                        ) => {
                            comps.push(format!(
                                "{code}:{}/{}@{}",
                                hex16(&v.prefix.addr.octets()),
                                v.prefix.len,
                                v.offset
                            ));
                        }
                    }
                }
                IpProtocol(ops) => {
                    comps.push(format!("3:{}", dump_numeric(ops)));
                }
                Port(ops) => {
                    comps.push(format!("4:{}", dump_numeric(ops)));
                }
                DestinationPort(ops) => {
                    comps.push(format!("5:{}", dump_numeric(ops)));
                }
                SourcePort(ops) => {
                    comps.push(format!("6:{}", dump_numeric(ops)));
                }
                IcmpType(ops) => {
                    comps.push(format!("7:{}", dump_numeric(ops)));
                }
                IcmpCode(ops) => {
                    comps.push(format!("8:{}", dump_numeric(ops)));
                }
                TcpFlags(ops) => {
                    comps.push(format!("9:{}", dump_bitmask(ops)));
                }
                PacketLength(ops) => {
                    comps.push(format!("10:{}", dump_numeric(ops)));
                }
                Dscp(ops) => {
                    comps.push(format!("11:{}", dump_numeric(ops)));
                }
                Fragment(ops) => {
                    comps.push(format!("12:{}", dump_bitmask(ops)));
                }
                FlowLabel(ops) => {
                    comps.push(format!("13:{}", dump_numeric(ops)));
                }
                _ => comps.push("UNHANDLED".to_string()),
            }
        }
        out.push(comps.join(";"));
    }
    format!("[{}]", out.join(","))
}

/* One BGP-LS descriptor TLV: a node container (256/257) prints its
 * sub-TLVs, every other descriptor prints its raw value bytes. */
fn dump_bgpls_tlv(t: &rustbgpd_wire::bgpls::BgpLsTlv) -> String {
    if t.type_code == 256 || t.type_code == 257 {
        let mut subs: Vec<String> = Vec::new();
        let mut pos = 0;
        let v = &t.value;
        while pos + 4 <= v.len() {
            let code = u16::from_be_bytes([v[pos], v[pos + 1]]);
            let len = u16::from_be_bytes([v[pos + 2], v[pos + 3]]) as usize;
            if pos + 4 + len > v.len() {
                break;
            }
            subs.push(format!("{}:{}", code, hex(&v[pos + 4..pos + 4 + len])));
            pos += 4 + len;
        }
        format!("{}:[{}]", t.type_code, subs.join(","))
    } else {
        format!("{}:{}", t.type_code, hex(&t.value))
    }
}

fn dump_bgpls(routes: &[rustbgpd_wire::bgpls::BgpLsNlri]) -> String {
    let mut parts: Vec<String> = Vec::new();
    for n in routes {
        match n.descriptor_tlvs() {
            Ok(Some(tlvs)) => {
                let descs: Vec<String> =
                    tlvs.iter().map(dump_bgpls_tlv).collect();
                parts.push(format!(
                    "{}:{}:{}:[{}]",
                    n.nlri_type.as_u16(),
                    n.protocol_id().unwrap_or(0),
                    n.identifier().unwrap_or(0),
                    descs.join(",")
                ));
            }
            /* Unknown NLRI type (or an unparseable descriptor list,
             * which decode already rejects): opaque payload. */
            _ => {
                parts.push(format!(
                    "{}:raw:{}",
                    n.nlri_type.as_u16(),
                    hex(&n.payload)
                ));
            }
        }
    }
    format!("[{}]", parts.join(","))
}

fn dump_attrs(attrs: &[PathAttribute]) -> String {
    let mut parts: Vec<String> = Vec::new();
    for attr in attrs {
        match attr {
            PathAttribute::Origin(o) => {
                parts.push(format!("1:origin={}", *o as u8));
            }
            PathAttribute::AsPath(p) => {
                let mut segs: Vec<String> = Vec::new();
                for seg in &p.segments {
                    match seg {
                        rustbgpd_wire::AsPathSegment::AsSequence(
                            asns,
                        ) => {
                            let list: Vec<String> = asns
                                .iter()
                                .map(|a| a.to_string())
                                .collect();
                            segs.push(format!("SEQ[{}]", list.join(",")));
                        }
                        rustbgpd_wire::AsPathSegment::AsSet(asns) => {
                            let list: Vec<String> = asns
                                .iter()
                                .map(|a| a.to_string())
                                .collect();
                            segs.push(format!("SET[{}]", list.join(",")));
                        }
                    }
                }
                parts.push(format!("2:aspath={}", segs.join(";")));
            }
            PathAttribute::NextHop(addr) => {
                parts.push(format!("3:nexthop={addr}"));
            }
            PathAttribute::Med(v) => {
                parts.push(format!("4:med={v}"));
            }
            PathAttribute::LocalPref(v) => {
                parts.push(format!("5:localpref={v}"));
            }
            PathAttribute::AtomicAggregate => {
                parts.push("6:atomic".to_string());
            }
            PathAttribute::Aggregator(a) => {
                parts.push(format!("7:agg={}@{}", a.asn, a.router_id));
            }
            PathAttribute::MpReachNlri(mp) => {
                let (v4, v6) = dump_mp_prefixes(&mp.announced);
                let (vpn4, vpn6) = dump_vpn_entries(&mp.vpn_announced);
                let (labeled4, labeled6) =
                    dump_labeled_entries(&mp.labeled_announced);
                let evpn = dump_evpn(&mp.evpn_announced);
                let flowspec = dump_flowspec(&mp.flowspec_announced);
                let bgpls = dump_bgpls(&mp.bgpls_announced);
                let rtc = dump_rtc(&mp.rtc_announced);
                parts.push(format!(
                    "14:mp_reach=afi={} safi={} nh={} ll={} v4={} v6={} vpn4={} vpn6={} labeled4={} labeled6={} evpn={} flowspec={} bgpls={} rtc={} raw=-",
                    mp.afi as u16,
                    mp.safi as u8,
                    fmt_ip(&mp.next_hop),
                    fmt_link_local(&mp.link_local_next_hop),
                    v4,
                    v6,
                    vpn4,
                    vpn6,
                    labeled4,
                    labeled6,
                    evpn,
                    flowspec,
                    bgpls,
                    rtc
                ));
            }
            PathAttribute::MpUnreachNlri(mp) => {
                let (v4, v6) = dump_mp_prefixes(&mp.withdrawn);
                let (vpn4, vpn6) = dump_vpn_entries(&mp.vpn_withdrawn);
                let (labeled4, labeled6) =
                    dump_labeled_entries(&mp.labeled_withdrawn);
                let evpn = dump_evpn(&mp.evpn_withdrawn);
                let flowspec = dump_flowspec(&mp.flowspec_withdrawn);
                let bgpls = dump_bgpls(&mp.bgpls_withdrawn);
                let rtc = dump_rtc(&mp.rtc_withdrawn);
                parts.push(format!(
                    "15:mp_unreach=afi={} safi={} v4={} v6={} vpn4={} vpn6={} labeled4={} labeled6={} evpn={} flowspec={} bgpls={} rtc={} raw=-",
                    mp.afi as u16,
                    mp.safi as u8,
                    v4,
                    v6,
                    vpn4,
                    vpn6,
                    labeled4,
                    labeled6,
                    evpn,
                    flowspec,
                    bgpls,
                    rtc
                ));
            }
            PathAttribute::Communities(values) => {
                let mut bytes: Vec<u8> = Vec::new();
                for v in values {
                    bytes.extend_from_slice(&v.to_be_bytes());
                }
                parts.push(format!("8:raw:c0:{}", hex(&bytes)));
            }
            PathAttribute::Unknown(raw) => {
                parts.push(format!(
                    "{}:raw:{:02x}:{}",
                    raw.type_code,
                    raw.flags,
                    hex(&raw.data)
                ));
            }
            _ => parts.push("UNHANDLED".to_string()),
        }
    }
    format!("[{}]", parts.join(","))
}

fn dump_one(name: &str, as4: bool, bytes: &[u8]) -> String {
    let mut buf = Bytes::copy_from_slice(bytes);
    let msg = match decode_message(&mut buf, 4096) {
        Ok(m) => m,
        Err(_) => return format!("{name} ERR"),
    };
    let dump = match msg {
        Message::Keepalive => "KEEPALIVE".to_string(),
        Message::Open(o) => format!(
            "OPEN my_as={} hold={} router={} caps={}",
            o.my_as,
            o.hold_time,
            o.bgp_identifier,
            dump_caps(&o.capabilities)
        ),
        Message::Notification(n) => format!(
            "NOTIFICATION code={} subcode={} data={}",
            n.code.as_u8(),
            n.subcode,
            hex(&n.data)
        ),
        Message::RouteRefresh(rr) => format!(
            "ROUTEREFRESH afi={} subtype={} safi={} orf={}",
            rr.afi_raw,
            rr.subtype_raw,
            rr.safi_raw,
            if rr.orf.is_some() { 1 } else { 0 }
        ),
        Message::Update(u) => match u.parse(as4, false, &[]) {
            Ok(p) => format!(
                "UPDATE withdrawn={} attrs={} nlri={}",
                dump_prefixes(
                    &p.withdrawn
                        .iter()
                        .map(|e| e.prefix)
                        .collect::<Vec<_>>()
                ),
                dump_attrs(&p.attributes),
                dump_prefixes(
                    &p.announced
                        .iter()
                        .map(|e| e.prefix)
                        .collect::<Vec<_>>()
                )
            ),
            Err(_) => return format!("{name} ERR"),
        },
        _ => return format!("{name} ERR"),
    };
    format!("{name} {dump}")
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() != 2 {
        eprintln!("usage: bgpkt-oracle <vectors-file>");
        std::process::exit(1);
    }
    let text = fs::read_to_string(&args[1]).expect("read vectors");
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut fields = line.split_whitespace();
        let name = fields.next().unwrap_or("?");
        let as4 = fields.next().unwrap_or("0") == "1";
        let hexstr = fields.next().unwrap_or("");
        let mut bytes: Vec<u8> = Vec::new();
        let mut i = 0;
        let raw = hexstr.as_bytes();
        while i + 1 < raw.len() {
            let hi = (raw[i] as char).to_digit(16).unwrap_or(0);
            let lo = (raw[i + 1] as char).to_digit(16).unwrap_or(0);
            bytes.push(((hi << 4) | lo) as u8);
            i += 2;
        }
        println!("{}", dump_one(name, as4, &bytes));
    }
}
