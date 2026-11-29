/* bgpkt version. */
#ifndef BGPKT_VERSION_H
#define BGPKT_VERSION_H

#ifdef __cplusplus
extern "C" {
#endif

#define BGPKT_VERSION_MAJOR 0
#define BGPKT_VERSION_MINOR 3
#define BGPKT_VERSION_PATCH 0

/* "0.3.0". Never NULL. */
const char *bgpkt_version_string(void);

#ifdef __cplusplus
}
#endif

#endif /* BGPKT_VERSION_H */
