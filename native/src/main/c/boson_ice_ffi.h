/*
 * Copyright (c) 2026 bosonnetwork.io
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */

#ifndef BOSON_ICE_FFI_H
#define BOSON_ICE_FFI_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Status and error codes. */
#define BOSON_ICE_OK                        0
#define BOSON_ICE_ERR_FAILED               -1
#define BOSON_ICE_ERR_ALREADY_EXISTS       -2
#define BOSON_ICE_ERR_ALREADY_IN_PROGRESS  -3
#define BOSON_ICE_ERR_NOT_IN_PROGRESS      -4
#define BOSON_ICE_ERR_RESOURCE_NOT_FOUND   -5
#define BOSON_ICE_ERR_MALFORMED            -6
#define BOSON_ICE_ERR_WRONG_IMPLEMENTATION -7
#define BOSON_ICE_ERR_CONNECTION_CLOSED    -8
#define BOSON_ICE_ERR_STUN_PARSE           -9
#define BOSON_ICE_ERR_STUN_WRITE          -10
#define BOSON_ICE_ERR_CANDIDATE_PARSE     -11
#define BOSON_ICE_ERR_PROTOCOL_VIOLATION  -12
#define BOSON_ICE_ERR_BUFFER_TOO_SHORT    -13
#define BOSON_ICE_ERR_INVALID_ARGUMENT    -14

/* TransportType codes. */
#define BOSON_ICE_TRANSPORT_UDP 0
#define BOSON_ICE_TRANSPORT_TCP 1

/* CandidateType codes. */
#define BOSON_ICE_CANDIDATE_HOST    0
#define BOSON_ICE_CANDIDATE_SRFLX   1
#define BOSON_ICE_CANDIDATE_PRFLX   2
#define BOSON_ICE_CANDIDATE_RELAYED 3

/* TcpType codes. */
#define BOSON_ICE_TCP_NONE   (-1)
#define BOSON_ICE_TCP_ACTIVE   0
#define BOSON_ICE_TCP_PASSIVE  1
#define BOSON_ICE_TCP_SO       2

/* ComponentState codes. */
#define BOSON_ICE_STATE_NEW        0
#define BOSON_ICE_STATE_CONNECTING 1
#define BOSON_ICE_STATE_CONNECTED  2
#define BOSON_ICE_STATE_FAILED     3

/* PollEventType codes. */
#define BOSON_ICE_POLL_WAIT_UNTIL             0
#define BOSON_ICE_POLL_ALLOCATE_SOCKET        1
#define BOSON_ICE_POLL_REMOVE_SOCKET          2
#define BOSON_ICE_POLL_GATHERED_CANDIDATE     3
#define BOSON_ICE_POLL_GATHERING_COMPLETE     4
#define BOSON_ICE_POLL_COMPONENT_STATE_CHANGE 5
#define BOSON_ICE_POLL_SELECTED_PAIR          6
#define BOSON_ICE_POLL_CLOSED                 7

/* Maximum foundation length supported across FFI (RFC 8445 max is 32). */
#define BOSON_ICE_MAX_FOUNDATION 64

typedef struct BosonIceAgent BosonIceAgent;

typedef struct {
    uint8_t family;      /* 0 = none, 4 = IPv4, 6 = IPv6 */
    uint8_t addr[16];    /* network byte order (IPv4 in [0..4], IPv6 in [0..16]) */
    uint16_t port;       /* host byte order */
    uint32_t scope_id;   /* IPv6 scope id, 0 for IPv4 or unscoped */
} BosonIceAddr;

typedef struct {
    uint8_t transport;
    BosonIceAddr address;
} BosonIceSocket;

typedef struct {
    uint8_t client_transport;
    uint8_t allocation_transport;
    uint8_t ipv4;
    uint8_t ipv6;
    BosonIceAddr local_address;
    BosonIceAddr server_address;
    const uint8_t *username;
    size_t username_len;
    const uint8_t *password;
    size_t password_len;
} BosonIceTurnServer;

typedef struct {
    uint8_t controlling;
    uint8_t trickle_ice;
    uint8_t has_timing_advance;
    uint8_t has_retransmits;
    int64_t timing_advance_nanos;
    int64_t rto_initial_nanos;
    int64_t rto_max_nanos;
    uint32_t rto_retransmits;
    int64_t rto_final_timeout_nanos;
} BosonIceConfig;

typedef struct {
    uint32_t component_id;
    uint8_t candidate_type;
    uint8_t transport;
    int8_t tcp_type;
    uint8_t has_base_address;
    uint8_t has_related_address;
    uint32_t priority;
    BosonIceAddr address;
    BosonIceAddr base_address;
    BosonIceAddr related_address;
    uint32_t foundation_len;
    uint8_t foundation[BOSON_ICE_MAX_FOUNDATION];
} BosonIceCandidate;

typedef struct {
    uint8_t transport;
    BosonIceAddr local_address;
    BosonIceAddr remote_address;
} BosonIceSelectedTurn;

typedef struct {
    uint8_t kind;
    uint8_t transport;
    uint8_t component_state;
    uint8_t has_selected_turn;
    uint32_t stream_id;
    uint32_t component_id;
    int64_t wait_until_nanos;
    BosonIceAddr from;
    BosonIceAddr to;
    BosonIceCandidate local_candidate;
    BosonIceCandidate remote_candidate;
    BosonIceSelectedTurn selected_turn;
} BosonIcePollEvent;

typedef struct {
    uint32_t stream_id;
    uint8_t transport;
    BosonIceAddr from;
    BosonIceAddr to;
    size_t len;
} BosonIceTransmitInfo;

typedef struct {
    uint8_t handled;
    uint8_t have_more_data;
    size_t data_len;
} BosonIceRecvResult;

typedef struct {
    uint8_t handled;
    uint8_t have_more_data;
    uint8_t in_place;
    size_t data_offset;
    size_t data_len;
} BosonIceRecvInPlaceResult;

const char *boson_ice_version(void);

int32_t boson_ice_random_string(size_t len, uint8_t *out, size_t out_len);

int32_t boson_ice_candidate_parse_sdp(const uint8_t *sdp, size_t sdp_len,
                                      BosonIceCandidate *out);

int32_t boson_ice_candidate_to_sdp(const BosonIceCandidate *cand,
                                   uint8_t *out, size_t *out_len);

BosonIceAgent *boson_ice_agent_new(const BosonIceConfig *config);

void boson_ice_agent_free(BosonIceAgent *agent);

uint8_t boson_ice_agent_controlling(const BosonIceAgent *agent);

int64_t boson_ice_agent_timing_advance_nanos(const BosonIceAgent *agent);

int32_t boson_ice_agent_set_timing_advance_nanos(BosonIceAgent *agent, int64_t nanos);

int32_t boson_ice_agent_set_request_retransmits(BosonIceAgent *agent,
                                                int64_t initial_nanos,
                                                int64_t max_nanos,
                                                uint32_t retransmits,
                                                int64_t final_timeout_nanos);

int32_t boson_ice_agent_add_stream(BosonIceAgent *agent);

int32_t boson_ice_agent_add_component(BosonIceAgent *agent, uint32_t stream_id);

int32_t boson_ice_stream_set_local_credentials(BosonIceAgent *agent,
                                               uint32_t stream_id,
                                               const uint8_t *ufrag, size_t ufrag_len,
                                               const uint8_t *passwd, size_t passwd_len);

int32_t boson_ice_stream_get_local_credentials(const BosonIceAgent *agent,
                                               uint32_t stream_id,
                                               uint8_t *ufrag_out, size_t *ufrag_len,
                                               uint8_t *passwd_out, size_t *passwd_len);

int32_t boson_ice_stream_set_remote_credentials(BosonIceAgent *agent,
                                                uint32_t stream_id,
                                                const uint8_t *ufrag, size_t ufrag_len,
                                                const uint8_t *passwd, size_t passwd_len);

int32_t boson_ice_stream_get_remote_credentials(const BosonIceAgent *agent,
                                                uint32_t stream_id,
                                                uint8_t *ufrag_out, size_t *ufrag_len,
                                                uint8_t *passwd_out, size_t *passwd_len);

int32_t boson_ice_component_gather_candidates(BosonIceAgent *agent,
                                              uint32_t stream_id,
                                              uint32_t component_id,
                                              const BosonIceSocket *sockets,
                                              size_t sockets_len,
                                              const BosonIceSocket *stun_servers,
                                              size_t stun_servers_len,
                                              const BosonIceTurnServer *turn_servers,
                                              size_t turn_servers_len);

int32_t boson_ice_stream_add_local_candidate(BosonIceAgent *agent,
                                             uint32_t stream_id,
                                             const BosonIceCandidate *cand);

int32_t boson_ice_stream_end_of_local_candidates(BosonIceAgent *agent,
                                                 uint32_t stream_id);

int32_t boson_ice_stream_add_remote_candidate(BosonIceAgent *agent,
                                              uint32_t stream_id,
                                              const BosonIceCandidate *cand);

int32_t boson_ice_stream_end_of_remote_candidates(BosonIceAgent *agent,
                                                  uint32_t stream_id);

int32_t boson_ice_stream_allocated_socket(BosonIceAgent *agent,
                                          uint32_t stream_id,
                                          uint32_t component_id,
                                          uint8_t transport,
                                          const BosonIceAddr *from,
                                          const BosonIceAddr *to,
                                          const BosonIceAddr *local_addr_or_null,
                                          int64_t now_nanos);

int32_t boson_ice_component_state(const BosonIceAgent *agent,
                                  uint32_t stream_id,
                                  uint32_t component_id);

int32_t boson_ice_component_selected_pair(const BosonIceAgent *agent,
                                          uint32_t stream_id,
                                          uint32_t component_id,
                                          BosonIceCandidate *local_out,
                                          BosonIceCandidate *remote_out,
                                          BosonIceSelectedTurn *turn_out,
                                          uint8_t *has_turn_out);

int32_t boson_ice_agent_close(BosonIceAgent *agent, int64_t now_nanos);

int32_t boson_ice_agent_poll(BosonIceAgent *agent,
                             int64_t now_nanos,
                             BosonIcePollEvent *event_out);

int32_t boson_ice_agent_poll_transmit(BosonIceAgent *agent,
                                      int64_t now_nanos,
                                      uint8_t *out,
                                      size_t out_len,
                                      BosonIceTransmitInfo *info_out);

int32_t boson_ice_stream_handle_recv(BosonIceAgent *agent,
                                     uint32_t stream_id,
                                     uint32_t component_id,
                                     uint8_t transport,
                                     const BosonIceAddr *from,
                                     const BosonIceAddr *to,
                                     const uint8_t *packet,
                                     size_t packet_len,
                                     uint8_t *data_out,
                                     size_t data_out_len,
                                     int64_t now_nanos,
                                     BosonIceRecvResult *result_out);

int32_t boson_ice_stream_handle_recv_in_place(BosonIceAgent *agent,
                                              uint32_t stream_id,
                                              uint32_t component_id,
                                              uint8_t transport,
                                              const BosonIceAddr *from_or_null,
                                              const BosonIceAddr *to_or_null,
                                              const uint8_t *packet,
                                              size_t packet_len,
                                              uint8_t *data_out,
                                              size_t data_out_len,
                                              int64_t now_nanos,
                                              BosonIceRecvInPlaceResult *result_out);

int32_t boson_ice_stream_poll_recv(BosonIceAgent *agent,
                                   uint32_t stream_id,
                                   uint8_t *data_out,
                                   size_t data_out_len,
                                   uint32_t *component_id_out,
                                   size_t *written_out);

int32_t boson_ice_component_send_data(BosonIceAgent *agent,
                                      uint32_t stream_id,
                                      uint32_t component_id,
                                      const uint8_t *payload,
                                      size_t payload_len,
                                      uint8_t *packet_out,
                                      size_t packet_out_len,
                                      int64_t now_nanos,
                                      BosonIceTransmitInfo *info_out);

int32_t boson_ice_component_send_data_cached(BosonIceAgent *agent,
                                             uint32_t stream_id,
                                             uint32_t component_id,
                                             const uint8_t *payload,
                                             size_t payload_len,
                                             uint8_t *packet_out,
                                             size_t packet_out_len,
                                             int64_t now_nanos,
                                             uint64_t expected_route_version,
                                             uint64_t *route_version_out,
                                             size_t *written_out,
                                             uint8_t *route_changed_out,
                                             BosonIceTransmitInfo *info_out);

#ifdef __cplusplus
}
#endif

#endif /* BOSON_ICE_FFI_H */
