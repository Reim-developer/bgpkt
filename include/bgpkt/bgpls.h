/* bgpkt BGP-LS (AFI 16388, SAFI 71, RFC 9552, obsoletes RFC 7752):
 * typed NLRI (Node / Link / Prefix descriptors) and the BGP-LS
 * Attribute (path attribute type 29).
 *
 * The NLRI payload for the four known types is a 1-byte protocol ID,
 * an 8-byte instance identifier, then descriptor TLVs in canonical
 * ascending order (RFC 9552 section 5.2.1). Any other NLRI type is
 * carried opaque (raw payload bytes, never dropped). BGP-LS VPN
 * (AFI 16388, SAFI 72) is NOT typed: it stays raw-carried.
 *
 * Value-length rule (RFC 9552 section 8.2.2): the decoder validates
 * TLV framing only. A known TLV whose value has the wrong length
 * for its type is carried verbatim, not rejected; the scalar readers
 * below report it with BGPKT_ERR_BAD_ATTRIBUTE. The builders are
 * strict: they reject a wrong-length known TLV with
 * BGPKT_ERR_BAD_ATTRIBUTE. The one exception on decode is the IP
 * Reachability prefix (TLV 265): a malformed prefix (length beyond
 * the NLRI family, non-minimal bytes, trailing bits set) is rejected
 * with BGPKT_ERR_BAD_PREFIX, like every other prefix in this codec.
 */
#ifndef BGPKT_BGPLS_H
#define BGPKT_BGPLS_H

#include <stddef.h>
#include <stdint.h>

#include "bgpkt/error.h"
#include "bgpkt/types.h"

#ifdef __cplusplus
extern "C" {
#endif

/* BGP-LS NLRI types (RFC 9552 section 5.2). */
#define BGPKT_BGPLS_NODE 1
#define BGPKT_BGPLS_LINK 2
#define BGPKT_BGPLS_PREFIX4 3
#define BGPKT_BGPLS_PREFIX6 4

/* NLRI descriptor TLV types (RFC 9552 sections 5.2.1-5.2.3). A
 * node descriptor container (256 or 257) carries its sub-TLVs in
 * sub_tlvs; the sub-TLV list is authoritative for builders, which
 * encode the container value from it and ignore the caller's value
 * (so a decoded NLRI round-trips through the setters unchanged).
 * Every other descriptor is encoded from its value bytes. */
#define BGPKT_BGPLS_TLV_LOCAL_NODE 256
#define BGPKT_BGPLS_TLV_REMOTE_NODE 257
#define BGPKT_BGPLS_TLV_LINK_IDS 258
#define BGPKT_BGPLS_TLV_IPV4_IFACE 259
#define BGPKT_BGPLS_TLV_IPV4_NEIGHBOR 260
#define BGPKT_BGPLS_TLV_IPV6_IFACE 261
#define BGPKT_BGPLS_TLV_IPV6_NEIGHBOR 262
#define BGPKT_BGPLS_TLV_MT_ID 263
#define BGPKT_BGPLS_TLV_OSPF_ROUTE_TYPE 264
#define BGPKT_BGPLS_TLV_IP_REACHABILITY 265

/* Node descriptor sub-TLV types (RFC 9552 section 5.2.1.4). */
#define BGPKT_BGPLS_TLV_AS 512
#define BGPKT_BGPLS_TLV_BGPLS_ID 513
#define BGPKT_BGPLS_TLV_OSPF_AREA_ID 514
#define BGPKT_BGPLS_TLV_IGP_ROUTER_ID 515
#define BGPKT_BGPLS_TLV_BGP_ROUTER_ID 516
#define BGPKT_BGPLS_TLV_MEMBER_ASN 517

/* BGP-LS Attribute TLV types, node (RFC 9552 section 5.3.1). */
#define BGPKT_BGPLS_TLV_NODE_FLAG_BITS 1024
#define BGPKT_BGPLS_TLV_NODE_NAME 1025
#define BGPKT_BGPLS_TLV_ISIS_AREA_ID 1026

/* BGP-LS Attribute TLV types, link (RFC 9552 section 5.3.2). */
#define BGPKT_BGPLS_TLV_IPV4_ROUTER_ID_LOCAL 1028
#define BGPKT_BGPLS_TLV_IPV6_ROUTER_ID_LOCAL 1029
#define BGPKT_BGPLS_TLV_IPV4_ROUTER_ID_REMOTE 1030
#define BGPKT_BGPLS_TLV_IPV6_ROUTER_ID_REMOTE 1031
#define BGPKT_BGPLS_TLV_ADMIN_GROUP 1088
#define BGPKT_BGPLS_TLV_MAX_LINK_BW 1089
#define BGPKT_BGPLS_TLV_MAX_RESERVABLE_BW 1090
#define BGPKT_BGPLS_TLV_UNRESERVED_BW 1091
#define BGPKT_BGPLS_TLV_TE_DEFAULT_METRIC 1092
#define BGPKT_BGPLS_TLV_LINK_PROTECTION 1093
#define BGPKT_BGPLS_TLV_MPLS_PROTOCOL_MASK 1094
#define BGPKT_BGPLS_TLV_IGP_METRIC 1095
#define BGPKT_BGPLS_TLV_SRLG 1096
#define BGPKT_BGPLS_TLV_OPAQUE_LINK_ATTR 1097
#define BGPKT_BGPLS_TLV_LINK_NAME 1098

/* BGP-LS Attribute TLV types, prefix (RFC 9552 section 5.3.3). */
#define BGPKT_BGPLS_TLV_IGP_FLAGS 1152
#define BGPKT_BGPLS_TLV_IGP_ROUTE_TAG 1153
#define BGPKT_BGPLS_TLV_IGP_EXT_ROUTE_TAG 1154
#define BGPKT_BGPLS_TLV_PREFIX_METRIC 1155
#define BGPKT_BGPLS_TLV_OSPF_FWD_ADDR 1156
#define BGPKT_BGPLS_TLV_OPAQUE_PREFIX_ATTR 1157

/* Nonzero when type is a known NLRI descriptor TLV (256-265),
 * a known node-descriptor sub-TLV (512-517), or a known BGP-LS
 * Attribute TLV (1024-1026, 1028-1031, 1088-1098, 1152-1157),
 * respectively. Unknown types are carried verbatim, never dropped. */
int bgpkt_bgpls_descriptor_is_known(uint16_t type);
int bgpkt_bgpls_node_subtlv_is_known(uint16_t type);
int bgpkt_bgpls_attr_tlv_is_known(uint16_t type);

/* Read a fixed-length scalar out of a TLV value (big-endian).
 * Returns BGPKT_OK, or BGPKT_ERR_BAD_ATTRIBUTE when the TLV value
 * is not exactly 1, 2 or 4 bytes long, or the TLV is NULL. Use
 * these for the fixed-length known TLVs (AS number, MT-ID, metrics,
 * router IDs are read as bytes, not through these). */
bgpkt_error bgpkt_bgpls_tlv_u8(const bgpkt_bgpls_tlv *tlv,
                               uint8_t *out);
bgpkt_error bgpkt_bgpls_tlv_u16(const bgpkt_bgpls_tlv *tlv,
                                uint16_t *out);
bgpkt_error bgpkt_bgpls_tlv_u32(const bgpkt_bgpls_tlv *tlv,
                                uint32_t *out);

/* Set MP_REACH_NLRI for BGP-LS (AFI 16388, SAFI 71): the next hop
 * is 4, 16 or 32 bytes (same as unicast; an all-zero next hop is
 * rejected). Each NLRI is a known type (1-4) with descriptor TLVs
 * in canonical ascending order, or an unknown type with a raw
 * payload. Descriptor values of known TLVs must have the RFC
 * length (258: 8, 259/260: 4, 261/262: 16, 263: 2, 264: 1, 265: a
 * well-formed prefix for the NLRI family; node sub-TLVs 512/513/
 * 514/516/517: 4, 515: 4 or 6); unknown TLVs are carried verbatim
 * at any length. An empty NLRI list is the End-of-RIB marker.
 * Same duplicate error as bgpkt_update_set_mp_reach; an invalid
 * NLRI fails with BGPKT_ERR_INVALID (a known type carrying a raw
 * payload, or an unknown type carrying descriptors) or
 * BGPKT_ERR_BAD_ATTRIBUTE (out-of-order descriptors, wrong-length
 * known TLV, malformed prefix, all-zero next hop). */
bgpkt_error bgpkt_update_set_mp_reach_bgpls(
    bgpkt_msg *msg, const uint8_t *next_hop, size_t next_hop_len,
    const bgpkt_bgpls_nlri *nlris, size_t count);

/* Set MP_UNREACH_NLRI for BGP-LS (AFI 16388, SAFI 71). Same
 * errors as bgpkt_update_set_mp_reach_bgpls (no next hop). */
bgpkt_error bgpkt_update_set_mp_unreach_bgpls(
    bgpkt_msg *msg, const bgpkt_bgpls_nlri *nlris, size_t count);

/* Set the BGP-LS Attribute (path attribute type 29, optional
 * non-transitive) from a TLV list, in wire order. Known TLVs must
 * have the RFC length (1024: 1, 1028/1030/1088/1089/1090/1092/
 * 1155/1156: 4, 1029/1031: 16, 1091: 32, 1093: 2, 1094: 1,
 * 1095: 1-3, 1096: a multiple of 4, 1152: 1, 1153: a multiple of
 * 4, 1154: a multiple of 8; 1025/1026/1097/1098/1157: any length);
 * unknown TLVs are carried verbatim at any length. Set-once: a
 * second call fails with BGPKT_ERR_DUPLICATE_ATTRIBUTE. */
bgpkt_error bgpkt_update_set_bgpls_attr(
    bgpkt_msg *msg, const bgpkt_bgpls_tlv *tlvs, size_t count);

/* The parsed BGP-LS Attribute of a message, or NULL when the
 * message carries no attribute 29. The view is borrowed from the
 * message. */
const bgpkt_bgpls_attr *bgpkt_msg_bgpls_attr(const bgpkt_msg *msg);

#ifdef __cplusplus
}
#endif

#endif /* BGPKT_BGPLS_H */
