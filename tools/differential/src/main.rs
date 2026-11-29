// Differential oracle: decode test vectors with rustbgpd-wire 0.23.0
// and print one canonical line per vector.
//
// Input: a file of lines "<name> <as4:0|1> <hex>" (hex may be empty).
// Output: "<name> <dump>" where dump is KEEPALIVE, an OPEN / UPDATE /
// NOTIFICATION dump, or ERR when the oracle rejects the vector.
// ROUTE-REFRESH vectors are not fed here: the oracle accepts them
// and bgpkt v0.1.0 deliberately returns UNSUPPORTED for them.
use bytes::Bytes;
use rustbgpd_wire::{Capability, Message, PathAttribute, decode_message};
use std::env;
use std::fs;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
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
        Message::RouteRefresh(_) => return format!("{name} ERR"),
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
