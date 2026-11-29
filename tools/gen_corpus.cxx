// Corpus seed generator: writes fuzz/corpus/*.hex (lowercase hex, one
// line per file) from the exact test vectors in tests/vectors.h plus
// the adversarial mutations. Hex text, not raw bytes: the push route
// reads every snapshot file as UTF-8, so binary seeds cannot be
// pushed. Run once (not part of the build): g++ -std=c++17 -Itests
// tools/gen_corpus.cxx -o /tmp/gen_corpus && /tmp/gen_corpus
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include "vectors.h"

static void Write(const std::string &name,
                  const std::vector<uint8_t> &v) {
    static const char kDigits[] = "0123456789abcdef";
    std::string path = "fuzz/corpus/" + name + ".hex";
    FILE *fp = fopen(path.c_str(), "w");
    if (fp == nullptr) {
        fprintf(stderr, "cannot write %s\n", path.c_str());
        return;
    }
    for (uint8_t b : v) {
        fputc(kDigits[b >> 4], fp);
        fputc(kDigits[b & 0x0F], fp);
    }
    fputc('\n', fp);
    fclose(fp);
    printf("%s: %u bytes\n", path.c_str(), (unsigned)v.size());
}

static std::vector<uint8_t> Vec(const uint8_t *b, size_t n) {
    return std::vector<uint8_t>(b, b + n);
}

static void PutU16(std::vector<uint8_t> &v, size_t off, uint16_t x) {
    v[off] = static_cast<uint8_t>(x >> 8);
    v[off + 1] = static_cast<uint8_t>(x);
}

int main() {
    Write("open", Vec(kOpen, sizeof(kOpen)));
    Write("open_caps", Vec(kOpenCaps, sizeof(kOpenCaps)));
    Write("open_param", Vec(kOpenParam, sizeof(kOpenParam)));
    Write("keepalive", Vec(kKeepalive, sizeof(kKeepalive)));
    Write("notif_cease", Vec(kNotifCease, sizeof(kNotifCease)));
    Write("notif_data", Vec(kNotifData, sizeof(kNotifData)));
    Write("update_basic", Vec(kUpdateBasic, sizeof(kUpdateBasic)));
    Write("update_withdraw_only",
          Vec(kUpdateWithdrawOnly, sizeof(kUpdateWithdrawOnly)));
    Write("update_full", Vec(kUpdateFull, sizeof(kUpdateFull)));
    Write("update_as4", Vec(kUpdateAs4, sizeof(kUpdateAs4)));
    Write("update_unknown", Vec(kUpdateUnknown, sizeof(kUpdateUnknown)));
    Write("update_default",
          Vec(kUpdateDefault, sizeof(kUpdateDefault)));
    Write("update_as_set", Vec(kUpdateAsSet, sizeof(kUpdateAsSet)));
    Write("update_empty_aspath",
          Vec(kUpdateEmptyAsPath, sizeof(kUpdateEmptyAsPath)));

    std::vector<uint8_t> v;
    v = Vec(kKeepalive, sizeof(kKeepalive));
    v[0] = 0xFE;
    Write("bad_marker", v);
    v = Vec(kKeepalive, sizeof(kKeepalive));
    v[17] = 0x14;
    Write("bad_length", v);
    v = Vec(kKeepalive, sizeof(kKeepalive));
    v[18] = 6;
    Write("bad_type", v);
    v = Vec(kKeepalive, sizeof(kKeepalive));
    v[18] = 5;
    Write("route_refresh", v);
    Write("route_refresh_v4", Vec(kRouteRefresh, sizeof(kRouteRefresh)));
    Write("route_refresh_borr",
          Vec(kRouteRefreshBorr, sizeof(kRouteRefreshBorr)));
    Write("route_refresh_eorr",
          Vec(kRouteRefreshEorr, sizeof(kRouteRefreshEorr)));
    Write("route_refresh_subtype7",
          Vec(kRouteRefreshSubtype7, sizeof(kRouteRefreshSubtype7)));
    Write("route_refresh_short",
          Vec(kRouteRefreshShort, sizeof(kRouteRefreshShort)));
    Write("route_refresh_orf",
          Vec(kRouteRefreshOrf, sizeof(kRouteRefreshOrf)));
    Write("update_mp_reach_v6",
          Vec(kUpdateMpReachV6, sizeof(kUpdateMpReachV6)));
    Write("update_mp_reach_v4",
          Vec(kUpdateMpReachV4, sizeof(kUpdateMpReachV4)));
    Write("update_mp_reach_v6ll",
          Vec(kUpdateMpReachV6LL, sizeof(kUpdateMpReachV6LL)));
    Write("update_mp_unreach_v6",
          Vec(kUpdateMpUnreachV6, sizeof(kUpdateMpUnreachV6)));
    Write("update_mp_reach_raw",
          Vec(kUpdateMpReachRaw, sizeof(kUpdateMpReachRaw)));
    Write("update_mp_reach_vpn4",
          Vec(kUpdateMpReachVpn4, sizeof(kUpdateMpReachVpn4)));
    Write("update_mp_reach_vpn6",
          Vec(kUpdateMpReachVpn6, sizeof(kUpdateMpReachVpn6)));
    Write("update_mp_unreach_vpn4",
          Vec(kUpdateMpUnreachVpn4, sizeof(kUpdateMpUnreachVpn4)));
    Write("update_mp_unreach_vpn6_echoed",
          Vec(kUpdateMpUnreachVpn6Echoed,
              sizeof(kUpdateMpUnreachVpn6Echoed)));
    Write("update_mp_reach_vpn4_trailing",
          Vec(kUpdateMpReachVpn4TrailingBits,
              sizeof(kUpdateMpReachVpn4TrailingBits)));
    Write("update_mp_reach_vpn4_no_bos",
          Vec(kUpdateMpReachVpn4NoBos,
              sizeof(kUpdateMpReachVpn4NoBos)));
    Write("update_mp_reach_evpn",
          Vec(kUpdateMpReachEvpn, sizeof(kUpdateMpReachEvpn)));
    Write("update_mp_unreach_evpn",
          Vec(kUpdateMpUnreachEvpn, sizeof(kUpdateMpUnreachEvpn)));
    Write("update_mp_reach_flowspec",
          Vec(kUpdateMpReachFlowspec,
              sizeof(kUpdateMpReachFlowspec)));
    Write("update_mp_unreach_flowspec",
          Vec(kUpdateMpUnreachFlowspec,
              sizeof(kUpdateMpUnreachFlowspec)));
    Write("update_mp_reach_flowspec6",
          Vec(kUpdateMpReachFlowspec6,
              sizeof(kUpdateMpReachFlowspec6)));
    Write("update_mp_unreach_flowspec6",
          Vec(kUpdateMpUnreachFlowspec6,
              sizeof(kUpdateMpUnreachFlowspec6)));
    Write("update_mp_reach_flowspec6_offset",
          Vec(kUpdateMpReachFlowspec6Offset,
              sizeof(kUpdateMpReachFlowspec6Offset)));
    Write("update_mp_reach_flowspec6_multi",
          Vec(kUpdateMpReachFlowspec6Multi,
              sizeof(kUpdateMpReachFlowspec6Multi)));
    Write("update_mp_reach_flowspec6_trailing",
          Vec(kUpdateMpReachFlowspec6Trailing,
              sizeof(kUpdateMpReachFlowspec6Trailing)));
    Write("update_mp_reach_bgpls",
          Vec(kUpdateMpReachBgpls, sizeof(kUpdateMpReachBgpls)));
    Write("update_mp_reach_bgpls_link",
          Vec(kUpdateMpReachBgplsLink,
              sizeof(kUpdateMpReachBgplsLink)));
    Write("update_mp_reach_bgpls_prefix6",
          Vec(kUpdateMpReachBgplsPrefix6,
              sizeof(kUpdateMpReachBgplsPrefix6)));
    Write("update_mp_unreach_bgpls",
          Vec(kUpdateMpUnreachBgpls, sizeof(kUpdateMpUnreachBgpls)));
    Write("update_bgpls_attr",
          Vec(kUpdateBgplsAttr, sizeof(kUpdateBgplsAttr)));
    Write("update_mp_reach_bgpls_trailing",
          Vec(kUpdateMpReachBgplsTrailing,
              sizeof(kUpdateMpReachBgplsTrailing)));
    Write("update_mp_reach_labeled4",
          Vec(kUpdateMpReachLabeled4, sizeof(kUpdateMpReachLabeled4)));
    Write("update_mp_reach_labeled6",
          Vec(kUpdateMpReachLabeled6, sizeof(kUpdateMpReachLabeled6)));
    Write("update_mp_unreach_labeled4",
          Vec(kUpdateMpUnreachLabeled4,
              sizeof(kUpdateMpUnreachLabeled4)));
    Write("update_mp_reach_labeled4_multi",
          Vec(kUpdateMpReachLabeled4Multi,
              sizeof(kUpdateMpReachLabeled4Multi)));
    Write("update_mp_unreach_labeled4_echoed",
          Vec(kUpdateMpUnreachLabeled4Echoed,
              sizeof(kUpdateMpUnreachLabeled4Echoed)));
    Write("update_mp_reach_labeled4_trailing",
          Vec(kUpdateMpReachLabeled4Trailing,
              sizeof(kUpdateMpReachLabeled4Trailing)));
    Write("update_mp_reach_rtc",
          Vec(kUpdateMpReachRtc, sizeof(kUpdateMpReachRtc)));
    Write("update_mp_reach_rtc_default",
          Vec(kUpdateMpReachRtcDefault,
              sizeof(kUpdateMpReachRtcDefault)));
    Write("update_mp_unreach_rtc",
          Vec(kUpdateMpUnreachRtc, sizeof(kUpdateMpUnreachRtc)));
    Write("update_mp_reach_rtc_multi",
          Vec(kUpdateMpReachRtcMulti, sizeof(kUpdateMpReachRtcMulti)));
    Write("update_mp_reach_rtc_trailing",
          Vec(kUpdateMpReachRtcTrailing,
              sizeof(kUpdateMpReachRtcTrailing)));
    Write("update_mp_reach_v6_empty",
          Vec(kUpdateMpReachV6Empty, sizeof(kUpdateMpReachV6Empty)));
    v = Vec(kOpen, sizeof(kOpen));
    v[19] = 3;
    Write("open_version3", v);
    v = Vec(kOpen, sizeof(kOpen));
    v[23] = 1;
    Write("open_hold1", v);
    v = Vec(kOpen, sizeof(kOpen));
    v[24] = 0;
    v[25] = 0;
    v[26] = 0;
    v[27] = 0;
    Write("open_router0", v);
    v = Vec(kUpdateBasic, sizeof(kUpdateBasic));
    v[32] = 3;
    Write("aspath_bad_type", v);
    v = Vec(kUpdateBasic, sizeof(kUpdateBasic));
    v[33] = 0;
    Write("aspath_zero_count", v);
    v = Vec(kUpdateBasic, sizeof(kUpdateBasic));
    v.insert(v.begin() + 45, {0x40, 0x01, 0x01, 0x00});
    PutU16(v, 16, static_cast<uint16_t>(v.size()));
    PutU16(v, 23, 24);
    Write("duplicate_origin", v);
    v = Vec(kUpdateBasic, sizeof(kUpdateBasic));
    v.insert(v.begin() + 45, {0x00, 0x63, 0x00});
    PutU16(v, 16, static_cast<uint16_t>(v.size()));
    PutU16(v, 23, 23);
    Write("unknown_wellknown", v);
    v = Vec(kUpdateBasic, sizeof(kUpdateBasic));
    v[25] = 0x80;
    Write("origin_flags", v);
    v = Vec(kUpdateBasic, sizeof(kUpdateBasic));
    v[28] = 3;
    Write("origin_value3", v);
    v = Vec(kUpdateBasic, sizeof(kUpdateBasic));
    v[41] = 0;
    v[42] = 0;
    v[43] = 0;
    v[44] = 0;
    Write("nexthop_zero", v);
    v = Vec(kUpdateBasic, sizeof(kUpdateBasic));
    v[45] = 33;
    Write("nlri_len33", v);
    v = Vec(kUpdateBasic, sizeof(kUpdateBasic));
    v[45] = 25;
    v.insert(v.begin() + 49, 0x81);
    PutU16(v, 16, static_cast<uint16_t>(v.size()));
    Write("nlri_trailing_bits", v);
    v = Vec(kUpdateBasic, sizeof(kUpdateBasic));
    v.push_back(0xFF);
    PutU16(v, 16, static_cast<uint16_t>(v.size()));
    Write("trailing_garbage", v);
    Write("empty", std::vector<uint8_t>());
    uint8_t eighteen[18];
    memset(eighteen, 0xFF, sizeof(eighteen));
    Write("short18", Vec(eighteen, sizeof(eighteen)));
    v = Vec(kUpdateBasic, sizeof(kUpdateBasic));
    v.resize(30);
    Write("truncated_update", v);
    v = Vec(kUpdateBasic, sizeof(kUpdateBasic));
    v[27] = 60;
    Write("attr_overrun", v);
    v = Vec(kUpdateBasic, sizeof(kUpdateBasic));
    v[25] = 0x10;
    PutU16(v, 23, 3);
    v.resize(28);
    PutU16(v, 16, static_cast<uint16_t>(v.size()));
    Write("extended_truncated", v);
    v = Vec(kUpdateUnknown, sizeof(kUpdateUnknown));
    v[52] = 0xC1;
    Write("unused_flags", v);
    v = Vec(kUpdateBasic, sizeof(kUpdateBasic));
    v[25] = 0x20;
    Write("partial_wellknown", v);
    v = Vec(kUpdateBasic, sizeof(kUpdateBasic));
    v.erase(v.begin() + 25, v.begin() + 29);
    PutU16(v, 16, static_cast<uint16_t>(v.size()));
    PutU16(v, 23, 16);
    Write("missing_origin", v);
    v = Vec(kUpdateBasic, sizeof(kUpdateBasic));
    v.erase(v.begin() + 29, v.begin() + 38);
    PutU16(v, 16, static_cast<uint16_t>(v.size()));
    PutU16(v, 23, 11);
    Write("missing_aspath", v);
    v = Vec(kUpdateBasic, sizeof(kUpdateBasic));
    v.erase(v.begin() + 38, v.begin() + 45);
    PutU16(v, 16, static_cast<uint16_t>(v.size()));
    PutU16(v, 23, 13);
    Write("missing_nexthop", v);
    return 0;
}
