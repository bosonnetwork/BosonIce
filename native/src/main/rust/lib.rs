// Copyright (c) 2026 bosonnetwork.io
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.

//! Thin C-ABI adapter around `rice-proto` for the BosonIce JNI library.

use std::collections::{BTreeMap, VecDeque};
use std::ffi::c_char;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;
use std::slice;
use std::str::FromStr;
use std::time::Duration;

use rice_proto::AddressFamily;
use rice_proto::agent::{Agent, AgentError, AgentPoll, AgentTransmit};
use rice_proto::candidate::{Candidate, CandidateType, TcpType, TransportType};
use rice_proto::component::ComponentConnectionState;
use rice_proto::stream::Credentials;
use rice_proto::turn::{TurnConfig, TurnCredentials};
use stun_proto::Instant;
use stun_proto::agent::{StunError, Transmit};

const BOSON_ICE_OK: i32 = 0;
const BOSON_ICE_ERR_FAILED: i32 = -1;
const BOSON_ICE_ERR_ALREADY_EXISTS: i32 = -2;
const BOSON_ICE_ERR_ALREADY_IN_PROGRESS: i32 = -3;
const BOSON_ICE_ERR_NOT_IN_PROGRESS: i32 = -4;
const BOSON_ICE_ERR_RESOURCE_NOT_FOUND: i32 = -5;
const BOSON_ICE_ERR_MALFORMED: i32 = -6;
const BOSON_ICE_ERR_WRONG_IMPLEMENTATION: i32 = -7;
const BOSON_ICE_ERR_CONNECTION_CLOSED: i32 = -8;
const BOSON_ICE_ERR_STUN_PARSE: i32 = -9;
const BOSON_ICE_ERR_STUN_WRITE: i32 = -10;
const BOSON_ICE_ERR_CANDIDATE_PARSE: i32 = -11;
const BOSON_ICE_ERR_PROTOCOL_VIOLATION: i32 = -12;
const BOSON_ICE_ERR_BUFFER_TOO_SHORT: i32 = -13;
const BOSON_ICE_ERR_INVALID_ARGUMENT: i32 = -14;

const BOSON_ICE_TRANSPORT_UDP: u8 = 0;
const BOSON_ICE_TRANSPORT_TCP: u8 = 1;

const BOSON_ICE_CANDIDATE_HOST: u8 = 0;
const BOSON_ICE_CANDIDATE_SRFLX: u8 = 1;
const BOSON_ICE_CANDIDATE_PRFLX: u8 = 2;
const BOSON_ICE_CANDIDATE_RELAYED: u8 = 3;

const BOSON_ICE_TCP_NONE: i8 = -1;
const BOSON_ICE_TCP_ACTIVE: i8 = 0;
const BOSON_ICE_TCP_PASSIVE: i8 = 1;
const BOSON_ICE_TCP_SO: i8 = 2;

const BOSON_ICE_STATE_NEW: u8 = 0;
const BOSON_ICE_STATE_CONNECTING: u8 = 1;
const BOSON_ICE_STATE_CONNECTED: u8 = 2;
const BOSON_ICE_STATE_FAILED: u8 = 3;

const BOSON_ICE_POLL_WAIT_UNTIL: u8 = 0;
const BOSON_ICE_POLL_ALLOCATE_SOCKET: u8 = 1;
const BOSON_ICE_POLL_REMOVE_SOCKET: u8 = 2;
const BOSON_ICE_POLL_GATHERED_CANDIDATE: u8 = 3;
const BOSON_ICE_POLL_GATHERING_COMPLETE: u8 = 4;
const BOSON_ICE_POLL_COMPONENT_STATE_CHANGE: u8 = 5;
const BOSON_ICE_POLL_SELECTED_PAIR: u8 = 6;
const BOSON_ICE_POLL_CLOSED: u8 = 7;

const BOSON_ICE_MAX_FOUNDATION: usize = 64;

const RICE_VERSION_CSTR: &str = concat!(env!("BOSON_RICE_PROTO_VERSION"), "\0");

#[derive(Clone, Copy)]
struct CachedTurn {
    transport: TransportType,
    local_addr: SocketAddr,
    remote_addr: SocketAddr,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct CachedTxRoute {
    stream_id: u32,
    transport: TransportType,
    from: SocketAddr,
    to: SocketAddr,
}

pub struct BosonIceAgent {
    agent: Agent,
    pending_transmit: Option<AgentTransmit>,
    pending_recv: BTreeMap<usize, VecDeque<(usize, Vec<u8>)>>,
    selected_turns: BTreeMap<(usize, usize), Option<CachedTurn>>,
    last_recv_addrs: Option<(SocketAddr, SocketAddr)>,
    last_tx_route: Option<CachedTxRoute>,
    last_tx_route_version: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct BosonIceAddr {
    pub family: u8,
    pub addr: [u8; 16],
    pub port: u16,
    pub scope_id: u32,
}

impl Default for BosonIceAddr {
    fn default() -> Self {
        Self {
            family: 0,
            addr: [0u8; 16],
            port: 0,
            scope_id: 0,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct BosonIceSocket {
    pub transport: u8,
    pub address: BosonIceAddr,
}

#[repr(C)]
pub struct BosonIceTurnServer {
    pub client_transport: u8,
    pub allocation_transport: u8,
    pub ipv4: u8,
    pub ipv6: u8,
    pub local_address: BosonIceAddr,
    pub server_address: BosonIceAddr,
    pub username: *const u8,
    pub username_len: usize,
    pub password: *const u8,
    pub password_len: usize,
}

#[repr(C)]
pub struct BosonIceConfig {
    pub controlling: u8,
    pub trickle_ice: u8,
    pub has_timing_advance: u8,
    pub has_retransmits: u8,
    pub timing_advance_nanos: i64,
    pub rto_initial_nanos: i64,
    pub rto_max_nanos: i64,
    pub rto_retransmits: u32,
    pub rto_final_timeout_nanos: i64,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct BosonIceCandidate {
    pub component_id: u32,
    pub candidate_type: u8,
    pub transport: u8,
    pub tcp_type: i8,
    pub has_base_address: u8,
    pub has_related_address: u8,
    pub priority: u32,
    pub address: BosonIceAddr,
    pub base_address: BosonIceAddr,
    pub related_address: BosonIceAddr,
    pub foundation_len: u32,
    pub foundation: [u8; BOSON_ICE_MAX_FOUNDATION],
}

impl Default for BosonIceCandidate {
    fn default() -> Self {
        Self {
            component_id: 0,
            candidate_type: 0,
            transport: 0,
            tcp_type: BOSON_ICE_TCP_NONE,
            has_base_address: 0,
            has_related_address: 0,
            priority: 0,
            address: BosonIceAddr::default(),
            base_address: BosonIceAddr::default(),
            related_address: BosonIceAddr::default(),
            foundation_len: 0,
            foundation: [0u8; BOSON_ICE_MAX_FOUNDATION],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct BosonIceSelectedTurn {
    pub transport: u8,
    pub local_address: BosonIceAddr,
    pub remote_address: BosonIceAddr,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct BosonIcePollEvent {
    pub kind: u8,
    pub transport: u8,
    pub component_state: u8,
    pub has_selected_turn: u8,
    pub stream_id: u32,
    pub component_id: u32,
    pub wait_until_nanos: i64,
    pub from: BosonIceAddr,
    pub to: BosonIceAddr,
    pub local_candidate: BosonIceCandidate,
    pub remote_candidate: BosonIceCandidate,
    pub selected_turn: BosonIceSelectedTurn,
}

impl Default for BosonIcePollEvent {
    fn default() -> Self {
        Self {
            kind: 0,
            transport: 0,
            component_state: 0,
            has_selected_turn: 0,
            stream_id: 0,
            component_id: 0,
            wait_until_nanos: 0,
            from: BosonIceAddr::default(),
            to: BosonIceAddr::default(),
            local_candidate: BosonIceCandidate::default(),
            remote_candidate: BosonIceCandidate::default(),
            selected_turn: BosonIceSelectedTurn::default(),
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct BosonIceTransmitInfo {
    pub stream_id: u32,
    pub transport: u8,
    pub from: BosonIceAddr,
    pub to: BosonIceAddr,
    pub len: usize,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct BosonIceRecvResult {
    pub handled: u8,
    pub have_more_data: u8,
    pub data_len: usize,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct BosonIceRecvInPlaceResult {
    pub handled: u8,
    pub have_more_data: u8,
    pub in_place: u8,
    pub data_offset: usize,
    pub data_len: usize,
}

fn map_error(err: AgentError) -> i32 {
    match err {
        AgentError::Failed => BOSON_ICE_ERR_FAILED,
        AgentError::AlreadyExists => BOSON_ICE_ERR_ALREADY_EXISTS,
        AgentError::AlreadyInProgress => BOSON_ICE_ERR_ALREADY_IN_PROGRESS,
        AgentError::NotInProgress => BOSON_ICE_ERR_NOT_IN_PROGRESS,
        AgentError::ResourceNotFound => BOSON_ICE_ERR_RESOURCE_NOT_FOUND,
        AgentError::Malformed => BOSON_ICE_ERR_MALFORMED,
        AgentError::WrongImplementation => BOSON_ICE_ERR_WRONG_IMPLEMENTATION,
        AgentError::ConnectionClosed => BOSON_ICE_ERR_CONNECTION_CLOSED,
        AgentError::StunParse => BOSON_ICE_ERR_STUN_PARSE,
        AgentError::StunWrite => BOSON_ICE_ERR_STUN_WRITE,
        AgentError::CandidateParse(_) => BOSON_ICE_ERR_CANDIDATE_PARSE,
        AgentError::ProtocolViolation => BOSON_ICE_ERR_PROTOCOL_VIOLATION,
    }
}

fn transport_to_c(t: TransportType) -> u8 {
    match t {
        TransportType::Udp => BOSON_ICE_TRANSPORT_UDP,
        TransportType::Tcp => BOSON_ICE_TRANSPORT_TCP,
    }
}

fn transport_from_c(v: u8) -> Result<TransportType, i32> {
    match v {
        BOSON_ICE_TRANSPORT_UDP => Ok(TransportType::Udp),
        BOSON_ICE_TRANSPORT_TCP => Ok(TransportType::Tcp),
        _ => Err(BOSON_ICE_ERR_INVALID_ARGUMENT),
    }
}

fn candidate_type_to_c(t: CandidateType) -> u8 {
    match t {
        CandidateType::Host => BOSON_ICE_CANDIDATE_HOST,
        CandidateType::ServerReflexive => BOSON_ICE_CANDIDATE_SRFLX,
        CandidateType::PeerReflexive => BOSON_ICE_CANDIDATE_PRFLX,
        CandidateType::Relayed => BOSON_ICE_CANDIDATE_RELAYED,
    }
}

fn candidate_type_from_c(v: u8) -> Result<CandidateType, i32> {
    match v {
        BOSON_ICE_CANDIDATE_HOST => Ok(CandidateType::Host),
        BOSON_ICE_CANDIDATE_SRFLX => Ok(CandidateType::ServerReflexive),
        BOSON_ICE_CANDIDATE_PRFLX => Ok(CandidateType::PeerReflexive),
        BOSON_ICE_CANDIDATE_RELAYED => Ok(CandidateType::Relayed),
        _ => Err(BOSON_ICE_ERR_INVALID_ARGUMENT),
    }
}

fn tcp_type_to_c(t: Option<TcpType>) -> i8 {
    match t {
        None => BOSON_ICE_TCP_NONE,
        Some(TcpType::Active) => BOSON_ICE_TCP_ACTIVE,
        Some(TcpType::Passive) => BOSON_ICE_TCP_PASSIVE,
        Some(TcpType::So) => BOSON_ICE_TCP_SO,
    }
}

fn tcp_type_from_c(v: i8) -> Result<Option<TcpType>, i32> {
    match v {
        BOSON_ICE_TCP_NONE => Ok(None),
        BOSON_ICE_TCP_ACTIVE => Ok(Some(TcpType::Active)),
        BOSON_ICE_TCP_PASSIVE => Ok(Some(TcpType::Passive)),
        BOSON_ICE_TCP_SO => Ok(Some(TcpType::So)),
        _ => Err(BOSON_ICE_ERR_INVALID_ARGUMENT),
    }
}

fn state_to_c(s: ComponentConnectionState) -> u8 {
    match s {
        ComponentConnectionState::New => BOSON_ICE_STATE_NEW,
        ComponentConnectionState::Connecting => BOSON_ICE_STATE_CONNECTING,
        ComponentConnectionState::Connected => BOSON_ICE_STATE_CONNECTED,
        ComponentConnectionState::Failed => BOSON_ICE_STATE_FAILED,
    }
}

fn addr_to_c(addr: SocketAddr) -> BosonIceAddr {
    let mut out = BosonIceAddr::default();
    match addr {
        SocketAddr::V4(v4) => {
            out.family = 4;
            out.addr[..4].copy_from_slice(&v4.ip().octets());
            out.port = v4.port();
            out.scope_id = 0;
        }
        SocketAddr::V6(v6) => {
            out.family = 6;
            out.addr.copy_from_slice(&v6.ip().octets());
            out.port = v6.port();
            out.scope_id = v6.scope_id();
        }
    }
    out
}

fn addr_from_c(addr: &BosonIceAddr) -> Result<SocketAddr, i32> {
    match addr.family {
        4 => {
            let ip = Ipv4Addr::new(addr.addr[0], addr.addr[1], addr.addr[2], addr.addr[3]);
            Ok(SocketAddr::V4(SocketAddrV4::new(ip, addr.port)))
        }
        6 => {
            let ip = Ipv6Addr::from(addr.addr);
            Ok(SocketAddr::V6(SocketAddrV6::new(ip, addr.port, 0, addr.scope_id)))
        }
        _ => Err(BOSON_ICE_ERR_INVALID_ARGUMENT),
    }
}

fn candidate_to_c(cand: &Candidate) -> Result<BosonIceCandidate, i32> {
    let fbytes = cand.foundation.as_bytes();
    if fbytes.len() > BOSON_ICE_MAX_FOUNDATION {
        return Err(BOSON_ICE_ERR_MALFORMED);
    }
    let mut out = BosonIceCandidate::default();
    out.component_id = u32::try_from(cand.component_id).map_err(|_| BOSON_ICE_ERR_MALFORMED)?;
    out.candidate_type = candidate_type_to_c(cand.candidate_type);
    out.transport = transport_to_c(cand.transport_type);
    out.tcp_type = tcp_type_to_c(cand.tcp_type);
    out.priority = cand.priority;
    out.address = addr_to_c(cand.address);
    out.has_base_address = 1;
    out.base_address = addr_to_c(cand.base_address);
    if let Some(related) = cand.related_address {
        out.has_related_address = 1;
        out.related_address = addr_to_c(related);
    }
    out.foundation_len = fbytes.len() as u32;
    out.foundation[..fbytes.len()].copy_from_slice(fbytes);
    Ok(out)
}

fn candidate_from_c(cand: &BosonIceCandidate) -> Result<Candidate, i32> {
    if cand.component_id == 0 {
        return Err(BOSON_ICE_ERR_INVALID_ARGUMENT);
    }
    let flen = cand.foundation_len as usize;
    if flen == 0 || flen > 32 || flen > BOSON_ICE_MAX_FOUNDATION {
        return Err(BOSON_ICE_ERR_INVALID_ARGUMENT);
    }
    if !cand.foundation[..flen]
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
    {
        return Err(BOSON_ICE_ERR_INVALID_ARGUMENT);
    }
    let foundation = std::str::from_utf8(&cand.foundation[..flen])
        .map_err(|_| BOSON_ICE_ERR_INVALID_ARGUMENT)?;
    let ctype = candidate_type_from_c(cand.candidate_type)?;
    let transport = transport_from_c(cand.transport)?;
    let tcp_type = tcp_type_from_c(cand.tcp_type)?;
    let address = addr_from_c(&cand.address)?;

    let mut builder = Candidate::builder(
        cand.component_id as usize,
        ctype,
        transport,
        foundation,
        address,
    )
    .priority(cand.priority);

    if cand.has_base_address != 0 {
        builder = builder.base_address(addr_from_c(&cand.base_address)?);
    }
    if cand.has_related_address != 0 {
        builder = builder.related_address(addr_from_c(&cand.related_address)?);
    }
    if let Some(tt) = tcp_type {
        builder = builder.tcp_type(tt);
    }
    Ok(builder.build())
}

fn duration_from_nanos(nanos: i64) -> Result<Duration, i32> {
    if nanos < 0 {
        Err(BOSON_ICE_ERR_INVALID_ARGUMENT)
    } else {
        Ok(Duration::from_nanos(nanos as u64))
    }
}

fn instant_from_nanos(nanos: i64) -> Result<Instant, i32> {
    if nanos < 0 {
        Err(BOSON_ICE_ERR_INVALID_ARGUMENT)
    } else {
        Ok(Instant::from_nanos(nanos))
    }
}

unsafe fn bytes_to_str<'a>(ptr: *const u8, len: usize) -> Result<&'a str, i32> {
    if len == 0 {
        return Ok("");
    }
    if ptr.is_null() {
        return Err(BOSON_ICE_ERR_INVALID_ARGUMENT);
    }
    let bytes = unsafe { slice::from_raw_parts(ptr, len) };
    std::str::from_utf8(bytes).map_err(|_| BOSON_ICE_ERR_INVALID_ARGUMENT)
}

#[no_mangle]
pub extern "C" fn boson_ice_version() -> *const c_char {
    RICE_VERSION_CSTR.as_ptr() as *const c_char
}

#[no_mangle]
pub unsafe extern "C" fn boson_ice_random_string(
    len: usize,
    out: *mut u8,
    out_len: usize,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if len == 0 {
            return BOSON_ICE_OK;
        }
        if out.is_null() {
            return BOSON_ICE_ERR_INVALID_ARGUMENT;
        }
        if out_len < len {
            return BOSON_ICE_ERR_BUFFER_TOO_SHORT;
        }
        let s = rice_proto::random_string(len);
        let bytes = s.as_bytes();
        if bytes.len() > out_len {
            return BOSON_ICE_ERR_BUFFER_TOO_SHORT;
        }
        unsafe {
            ptr::copy_nonoverlapping(bytes.as_ptr(), out, bytes.len());
        }
        bytes.len() as i32
    }))
    .unwrap_or(BOSON_ICE_ERR_FAILED)
}

#[no_mangle]
pub unsafe extern "C" fn boson_ice_candidate_parse_sdp(
    sdp: *const u8,
    sdp_len: usize,
    out: *mut BosonIceCandidate,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if out.is_null() || (sdp_len > 0 && sdp.is_null()) {
            return BOSON_ICE_ERR_INVALID_ARGUMENT;
        }
        let text = match unsafe { bytes_to_str(sdp, sdp_len) } {
            Ok(s) => s,
            Err(code) => return code,
        };
        let cand = match Candidate::from_str(text) {
            Ok(c) => c,
            Err(_) => return BOSON_ICE_ERR_CANDIDATE_PARSE,
        };
        let c_cand = match candidate_to_c(&cand) {
            Ok(c) => c,
            Err(code) => return code,
        };
        unsafe {
            *out = c_cand;
        }
        BOSON_ICE_OK
    }))
    .unwrap_or(BOSON_ICE_ERR_FAILED)
}

#[no_mangle]
pub unsafe extern "C" fn boson_ice_candidate_to_sdp(
    cand: *const BosonIceCandidate,
    out: *mut u8,
    out_len: *mut usize,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if cand.is_null() || out_len.is_null() {
            return BOSON_ICE_ERR_INVALID_ARGUMENT;
        }
        let rust_cand = match candidate_from_c(unsafe { &*cand }) {
            Ok(c) => c,
            Err(code) => return code,
        };
        let sdp = rust_cand.to_sdp_string();
        let bytes = sdp.as_bytes();
        let cap = unsafe { *out_len };
        unsafe {
            *out_len = bytes.len();
        }
        if out.is_null() || cap < bytes.len() {
            return BOSON_ICE_ERR_BUFFER_TOO_SHORT;
        }
        unsafe {
            ptr::copy_nonoverlapping(bytes.as_ptr(), out, bytes.len());
        }
        BOSON_ICE_OK
    }))
    .unwrap_or(BOSON_ICE_ERR_FAILED)
}

#[no_mangle]
pub unsafe extern "C" fn boson_ice_agent_new(config: *const BosonIceConfig) -> *mut BosonIceAgent {
    catch_unwind(AssertUnwindSafe(|| {
        if config.is_null() {
            return ptr::null_mut();
        }
        let cfg = unsafe { &*config };
        let mut builder = Agent::builder()
            .controlling(cfg.controlling != 0)
            .trickle_ice(cfg.trickle_ice != 0);

        if cfg.has_timing_advance != 0 {
            let ta = match duration_from_nanos(cfg.timing_advance_nanos) {
                Ok(d) => d,
                Err(_) => return ptr::null_mut(),
            };
            builder = builder.timing_advance(ta);
        }
        if cfg.has_retransmits != 0 {
            let initial = match duration_from_nanos(cfg.rto_initial_nanos) {
                Ok(d) => d,
                Err(_) => return ptr::null_mut(),
            };
            let max = match duration_from_nanos(cfg.rto_max_nanos) {
                Ok(d) => d,
                Err(_) => return ptr::null_mut(),
            };
            let final_timeout = match duration_from_nanos(cfg.rto_final_timeout_nanos) {
                Ok(d) => d,
                Err(_) => return ptr::null_mut(),
            };
            builder = builder.set_request_retransmits(
                initial,
                max,
                cfg.rto_retransmits,
                final_timeout,
            );
        }

        let wrapper = Box::new(BosonIceAgent {
            agent: builder.build(),
            pending_transmit: None,
            pending_recv: BTreeMap::new(),
            selected_turns: BTreeMap::new(),
            last_recv_addrs: None,
            last_tx_route: None,
            last_tx_route_version: 0,
        });
        Box::into_raw(wrapper)
    }))
    .unwrap_or(ptr::null_mut())
}

#[no_mangle]
pub unsafe extern "C" fn boson_ice_agent_free(agent: *mut BosonIceAgent) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if !agent.is_null() {
            unsafe {
                drop(Box::from_raw(agent));
            }
        }
    }));
}

#[no_mangle]
pub unsafe extern "C" fn boson_ice_agent_controlling(agent: *const BosonIceAgent) -> u8 {
    catch_unwind(AssertUnwindSafe(|| {
        if agent.is_null() {
            return 0;
        }
        let wrapper = unsafe { &*agent };
        u8::from(wrapper.agent.controlling())
    }))
    .unwrap_or(0)
}

#[no_mangle]
pub unsafe extern "C" fn boson_ice_agent_timing_advance_nanos(agent: *const BosonIceAgent) -> i64 {
    catch_unwind(AssertUnwindSafe(|| {
        if agent.is_null() {
            return -1;
        }
        let wrapper = unsafe { &*agent };
        let nanos = wrapper.agent.timing_advance().as_nanos();
        i64::try_from(nanos).unwrap_or(i64::MAX)
    }))
    .unwrap_or(-1)
}

#[no_mangle]
pub unsafe extern "C" fn boson_ice_agent_set_timing_advance_nanos(
    agent: *mut BosonIceAgent,
    nanos: i64,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if agent.is_null() {
            return BOSON_ICE_ERR_INVALID_ARGUMENT;
        }
        let ta = match duration_from_nanos(nanos) {
            Ok(d) => d,
            Err(code) => return code,
        };
        let wrapper = unsafe { &mut *agent };
        wrapper.agent.set_timing_advance(ta);
        BOSON_ICE_OK
    }))
    .unwrap_or(BOSON_ICE_ERR_FAILED)
}

#[no_mangle]
pub unsafe extern "C" fn boson_ice_agent_set_request_retransmits(
    agent: *mut BosonIceAgent,
    initial_nanos: i64,
    max_nanos: i64,
    retransmits: u32,
    final_timeout_nanos: i64,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if agent.is_null() {
            return BOSON_ICE_ERR_INVALID_ARGUMENT;
        }
        let initial = match duration_from_nanos(initial_nanos) {
            Ok(d) => d,
            Err(code) => return code,
        };
        let max = match duration_from_nanos(max_nanos) {
            Ok(d) => d,
            Err(code) => return code,
        };
        let final_timeout = match duration_from_nanos(final_timeout_nanos) {
            Ok(d) => d,
            Err(code) => return code,
        };
        let wrapper = unsafe { &mut *agent };
        wrapper
            .agent
            .set_request_retransmits(initial, max, retransmits, final_timeout);
        BOSON_ICE_OK
    }))
    .unwrap_or(BOSON_ICE_ERR_FAILED)
}

#[no_mangle]
pub unsafe extern "C" fn boson_ice_agent_add_stream(agent: *mut BosonIceAgent) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if agent.is_null() {
            return BOSON_ICE_ERR_INVALID_ARGUMENT;
        }
        let wrapper = unsafe { &mut *agent };
        let stream_id = wrapper.agent.add_stream();
        i32::try_from(stream_id).unwrap_or(BOSON_ICE_ERR_FAILED)
    }))
    .unwrap_or(BOSON_ICE_ERR_FAILED)
}

#[no_mangle]
pub unsafe extern "C" fn boson_ice_agent_add_component(
    agent: *mut BosonIceAgent,
    stream_id: u32,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if agent.is_null() {
            return BOSON_ICE_ERR_INVALID_ARGUMENT;
        }
        let wrapper = unsafe { &mut *agent };
        let Some(mut stream) = wrapper.agent.mut_stream(stream_id as usize) else {
            return BOSON_ICE_ERR_RESOURCE_NOT_FOUND;
        };
        match stream.add_component() {
            Ok(cid) => i32::try_from(cid).unwrap_or(BOSON_ICE_ERR_FAILED),
            Err(e) => map_error(e),
        }
    }))
    .unwrap_or(BOSON_ICE_ERR_FAILED)
}

unsafe fn set_credentials_impl(
    agent: *mut BosonIceAgent,
    stream_id: u32,
    ufrag: *const u8,
    ufrag_len: usize,
    passwd: *const u8,
    passwd_len: usize,
    local: bool,
) -> i32 {
    if agent.is_null() || ufrag_len == 0 || passwd_len == 0 {
        return BOSON_ICE_ERR_INVALID_ARGUMENT;
    }
    let ufrag_str = match unsafe { bytes_to_str(ufrag, ufrag_len) } {
        Ok(s) => s,
        Err(code) => return code,
    };
    let passwd_str = match unsafe { bytes_to_str(passwd, passwd_len) } {
        Ok(s) => s,
        Err(code) => return code,
    };
    let wrapper = unsafe { &mut *agent };
    let Some(mut stream) = wrapper.agent.mut_stream(stream_id as usize) else {
        return BOSON_ICE_ERR_RESOURCE_NOT_FOUND;
    };
    let creds = Credentials::new(ufrag_str.to_owned(), passwd_str.to_owned());
    if local {
        stream.set_local_credentials(creds);
    } else {
        stream.set_remote_credentials(creds);
    }
    BOSON_ICE_OK
}

unsafe fn get_credentials_impl(
    agent: *const BosonIceAgent,
    stream_id: u32,
    ufrag_out: *mut u8,
    ufrag_len: *mut usize,
    passwd_out: *mut u8,
    passwd_len: *mut usize,
    local: bool,
) -> i32 {
    if agent.is_null() || ufrag_len.is_null() || passwd_len.is_null() {
        return BOSON_ICE_ERR_INVALID_ARGUMENT;
    }
    let wrapper = unsafe { &*agent };
    let Some(stream) = wrapper.agent.stream(stream_id as usize) else {
        return BOSON_ICE_ERR_RESOURCE_NOT_FOUND;
    };
    let creds = if local {
        stream.local_credentials()
    } else {
        stream.remote_credentials()
    };
    let Some(creds) = creds else {
        unsafe {
            *ufrag_len = 0;
            *passwd_len = 0;
        }
        return 0;
    };
    let ub = creds.ufrag.as_bytes();
    let pb = creds.passwd.as_bytes();
    let u_cap = unsafe { *ufrag_len };
    let p_cap = unsafe { *passwd_len };
    unsafe {
        *ufrag_len = ub.len();
        *passwd_len = pb.len();
    }
    if ufrag_out.is_null() || passwd_out.is_null() || u_cap < ub.len() || p_cap < pb.len() {
        return BOSON_ICE_ERR_BUFFER_TOO_SHORT;
    }
    unsafe {
        ptr::copy_nonoverlapping(ub.as_ptr(), ufrag_out, ub.len());
        ptr::copy_nonoverlapping(pb.as_ptr(), passwd_out, pb.len());
    }
    1
}

#[no_mangle]
pub unsafe extern "C" fn boson_ice_stream_set_local_credentials(
    agent: *mut BosonIceAgent,
    stream_id: u32,
    ufrag: *const u8,
    ufrag_len: usize,
    passwd: *const u8,
    passwd_len: usize,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| unsafe {
        set_credentials_impl(agent, stream_id, ufrag, ufrag_len, passwd, passwd_len, true)
    }))
    .unwrap_or(BOSON_ICE_ERR_FAILED)
}

#[no_mangle]
pub unsafe extern "C" fn boson_ice_stream_get_local_credentials(
    agent: *const BosonIceAgent,
    stream_id: u32,
    ufrag_out: *mut u8,
    ufrag_len: *mut usize,
    passwd_out: *mut u8,
    passwd_len: *mut usize,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| unsafe {
        get_credentials_impl(
            agent, stream_id, ufrag_out, ufrag_len, passwd_out, passwd_len, true,
        )
    }))
    .unwrap_or(BOSON_ICE_ERR_FAILED)
}

#[no_mangle]
pub unsafe extern "C" fn boson_ice_stream_set_remote_credentials(
    agent: *mut BosonIceAgent,
    stream_id: u32,
    ufrag: *const u8,
    ufrag_len: usize,
    passwd: *const u8,
    passwd_len: usize,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| unsafe {
        set_credentials_impl(agent, stream_id, ufrag, ufrag_len, passwd, passwd_len, false)
    }))
    .unwrap_or(BOSON_ICE_ERR_FAILED)
}

#[no_mangle]
pub unsafe extern "C" fn boson_ice_stream_get_remote_credentials(
    agent: *const BosonIceAgent,
    stream_id: u32,
    ufrag_out: *mut u8,
    ufrag_len: *mut usize,
    passwd_out: *mut u8,
    passwd_len: *mut usize,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| unsafe {
        get_credentials_impl(
            agent, stream_id, ufrag_out, ufrag_len, passwd_out, passwd_len, false,
        )
    }))
    .unwrap_or(BOSON_ICE_ERR_FAILED)
}

#[no_mangle]
pub unsafe extern "C" fn boson_ice_component_gather_candidates(
    agent: *mut BosonIceAgent,
    stream_id: u32,
    component_id: u32,
    sockets: *const BosonIceSocket,
    sockets_len: usize,
    stun_servers: *const BosonIceSocket,
    stun_servers_len: usize,
    turn_servers: *const BosonIceTurnServer,
    turn_servers_len: usize,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if agent.is_null() {
            return BOSON_ICE_ERR_INVALID_ARGUMENT;
        }
        if (sockets_len > 0 && sockets.is_null())
            || (stun_servers_len > 0 && stun_servers.is_null())
            || (turn_servers_len > 0 && turn_servers.is_null())
        {
            return BOSON_ICE_ERR_INVALID_ARGUMENT;
        }

        let mut rust_sockets = Vec::with_capacity(sockets_len);
        if sockets_len > 0 {
            let slice_sockets = unsafe { slice::from_raw_parts(sockets, sockets_len) };
            for s in slice_sockets {
                let transport = match transport_from_c(s.transport) {
                    Ok(t) => t,
                    Err(code) => return code,
                };
                let addr = match addr_from_c(&s.address) {
                    Ok(a) => a,
                    Err(code) => return code,
                };
                rust_sockets.push((transport, addr));
            }
        }

        let mut rust_stuns = Vec::with_capacity(stun_servers_len);
        if stun_servers_len > 0 {
            let slice_stuns = unsafe { slice::from_raw_parts(stun_servers, stun_servers_len) };
            for s in slice_stuns {
                let transport = match transport_from_c(s.transport) {
                    Ok(t) => t,
                    Err(code) => return code,
                };
                let addr = match addr_from_c(&s.address) {
                    Ok(a) => a,
                    Err(code) => return code,
                };
                rust_stuns.push((transport, addr));
            }
        }

        let mut rust_turns: Vec<(SocketAddr, TurnConfig)> = Vec::with_capacity(turn_servers_len);
        if turn_servers_len > 0 {
            let slice_turns = unsafe { slice::from_raw_parts(turn_servers, turn_servers_len) };
            for t in slice_turns {
                let client_transport = match transport_from_c(t.client_transport) {
                    Ok(tr) => tr,
                    Err(code) => return code,
                };
                let alloc_transport = match transport_from_c(t.allocation_transport) {
                    Ok(tr) => tr,
                    Err(code) => return code,
                };
                let local_addr = match addr_from_c(&t.local_address) {
                    Ok(a) => a,
                    Err(code) => return code,
                };
                let server_addr = match addr_from_c(&t.server_address) {
                    Ok(a) => a,
                    Err(code) => return code,
                };
                let username = match unsafe { bytes_to_str(t.username, t.username_len) } {
                    Ok(s) => s,
                    Err(code) => return code,
                };
                let password = match unsafe { bytes_to_str(t.password, t.password_len) } {
                    Ok(s) => s,
                    Err(code) => return code,
                };
                if t.ipv4 == 0 && t.ipv6 == 0 {
                    return BOSON_ICE_ERR_INVALID_ARGUMENT;
                }
                let creds = TurnCredentials::new(username, password);
                let mut turn_cfg = TurnConfig::new(client_transport, server_addr, creds);
                turn_cfg.set_allocation_transport(alloc_transport);
                if t.ipv4 != 0 && t.ipv6 != 0 {
                    turn_cfg.set_address_family(AddressFamily::IPV4);
                    turn_cfg.add_address_family(AddressFamily::IPV6);
                } else if t.ipv6 != 0 {
                    turn_cfg.set_address_family(AddressFamily::IPV6);
                } else {
                    turn_cfg.set_address_family(AddressFamily::IPV4);
                }
                rust_turns.push((local_addr, turn_cfg));
            }
        }

        let wrapper = unsafe { &mut *agent };
        let Some(mut stream) = wrapper.agent.mut_stream(stream_id as usize) else {
            return BOSON_ICE_ERR_RESOURCE_NOT_FOUND;
        };
        let Some(mut component) = stream.mut_component(component_id as usize) else {
            return BOSON_ICE_ERR_RESOURCE_NOT_FOUND;
        };
        let turn_refs: Vec<(SocketAddr, &TurnConfig)> =
            rust_turns.iter().map(|(a, cfg)| (*a, cfg)).collect();
        match component.gather_candidates(&rust_sockets, &rust_stuns, &turn_refs) {
            Ok(()) => BOSON_ICE_OK,
            Err(e) => map_error(e),
        }
    }))
    .unwrap_or(BOSON_ICE_ERR_FAILED)
}

#[no_mangle]
pub unsafe extern "C" fn boson_ice_stream_add_local_candidate(
    agent: *mut BosonIceAgent,
    stream_id: u32,
    cand: *const BosonIceCandidate,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if agent.is_null() || cand.is_null() {
            return BOSON_ICE_ERR_INVALID_ARGUMENT;
        }
        let rust_cand = match candidate_from_c(unsafe { &*cand }) {
            Ok(c) => c,
            Err(code) => return code,
        };
        let wrapper = unsafe { &mut *agent };
        let Some(mut stream) = wrapper.agent.mut_stream(stream_id as usize) else {
            return BOSON_ICE_ERR_RESOURCE_NOT_FOUND;
        };
        i32::from(stream.add_local_candidate(rust_cand))
    }))
    .unwrap_or(BOSON_ICE_ERR_FAILED)
}

#[no_mangle]
pub unsafe extern "C" fn boson_ice_stream_end_of_local_candidates(
    agent: *mut BosonIceAgent,
    stream_id: u32,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if agent.is_null() {
            return BOSON_ICE_ERR_INVALID_ARGUMENT;
        }
        let wrapper = unsafe { &mut *agent };
        let Some(mut stream) = wrapper.agent.mut_stream(stream_id as usize) else {
            return BOSON_ICE_ERR_RESOURCE_NOT_FOUND;
        };
        stream.end_of_local_candidates();
        BOSON_ICE_OK
    }))
    .unwrap_or(BOSON_ICE_ERR_FAILED)
}

#[no_mangle]
pub unsafe extern "C" fn boson_ice_stream_add_remote_candidate(
    agent: *mut BosonIceAgent,
    stream_id: u32,
    cand: *const BosonIceCandidate,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if agent.is_null() || cand.is_null() {
            return BOSON_ICE_ERR_INVALID_ARGUMENT;
        }
        let rust_cand = match candidate_from_c(unsafe { &*cand }) {
            Ok(c) => c,
            Err(code) => return code,
        };
        let wrapper = unsafe { &mut *agent };
        let Some(mut stream) = wrapper.agent.mut_stream(stream_id as usize) else {
            return BOSON_ICE_ERR_RESOURCE_NOT_FOUND;
        };
        stream.add_remote_candidate(rust_cand);
        BOSON_ICE_OK
    }))
    .unwrap_or(BOSON_ICE_ERR_FAILED)
}

#[no_mangle]
pub unsafe extern "C" fn boson_ice_stream_end_of_remote_candidates(
    agent: *mut BosonIceAgent,
    stream_id: u32,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if agent.is_null() {
            return BOSON_ICE_ERR_INVALID_ARGUMENT;
        }
        let wrapper = unsafe { &mut *agent };
        let Some(mut stream) = wrapper.agent.mut_stream(stream_id as usize) else {
            return BOSON_ICE_ERR_RESOURCE_NOT_FOUND;
        };
        stream.end_of_remote_candidates();
        BOSON_ICE_OK
    }))
    .unwrap_or(BOSON_ICE_ERR_FAILED)
}

#[no_mangle]
pub unsafe extern "C" fn boson_ice_stream_allocated_socket(
    agent: *mut BosonIceAgent,
    stream_id: u32,
    component_id: u32,
    transport: u8,
    from: *const BosonIceAddr,
    to: *const BosonIceAddr,
    local_addr_or_null: *const BosonIceAddr,
    now_nanos: i64,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if agent.is_null() || from.is_null() || to.is_null() {
            return BOSON_ICE_ERR_INVALID_ARGUMENT;
        }
        let transport = match transport_from_c(transport) {
            Ok(t) => t,
            Err(code) => return code,
        };
        let from_addr = match addr_from_c(unsafe { &*from }) {
            Ok(a) => a,
            Err(code) => return code,
        };
        let to_addr = match addr_from_c(unsafe { &*to }) {
            Ok(a) => a,
            Err(code) => return code,
        };
        let local_result = if local_addr_or_null.is_null() {
            Err(StunError::ResourceNotFound)
        } else {
            match addr_from_c(unsafe { &*local_addr_or_null }) {
                Ok(a) => Ok(a),
                Err(code) => return code,
            }
        };
        let now = match instant_from_nanos(now_nanos) {
            Ok(i) => i,
            Err(code) => return code,
        };

        let wrapper = unsafe { &mut *agent };
        let Some(mut stream) = wrapper.agent.mut_stream(stream_id as usize) else {
            return BOSON_ICE_ERR_RESOURCE_NOT_FOUND;
        };
        if stream.component(component_id as usize).is_none() {
            return BOSON_ICE_ERR_RESOURCE_NOT_FOUND;
        }
        stream.allocated_socket(
            component_id as usize,
            transport,
            from_addr,
            to_addr,
            local_result,
            now,
        );
        BOSON_ICE_OK
    }))
    .unwrap_or(BOSON_ICE_ERR_FAILED)
}

#[no_mangle]
pub unsafe extern "C" fn boson_ice_component_state(
    agent: *const BosonIceAgent,
    stream_id: u32,
    component_id: u32,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if agent.is_null() {
            return BOSON_ICE_ERR_INVALID_ARGUMENT;
        }
        let wrapper = unsafe { &*agent };
        let Some(stream) = wrapper.agent.stream(stream_id as usize) else {
            return BOSON_ICE_ERR_RESOURCE_NOT_FOUND;
        };
        let Some(component) = stream.component(component_id as usize) else {
            return BOSON_ICE_ERR_RESOURCE_NOT_FOUND;
        };
        state_to_c(component.state()) as i32
    }))
    .unwrap_or(BOSON_ICE_ERR_FAILED)
}

#[no_mangle]
pub unsafe extern "C" fn boson_ice_component_selected_pair(
    agent: *const BosonIceAgent,
    stream_id: u32,
    component_id: u32,
    local_out: *mut BosonIceCandidate,
    remote_out: *mut BosonIceCandidate,
    turn_out: *mut BosonIceSelectedTurn,
    has_turn_out: *mut u8,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if agent.is_null()
            || local_out.is_null()
            || remote_out.is_null()
            || turn_out.is_null()
            || has_turn_out.is_null()
        {
            return BOSON_ICE_ERR_INVALID_ARGUMENT;
        }
        let wrapper = unsafe { &*agent };
        let Some(stream) = wrapper.agent.stream(stream_id as usize) else {
            return BOSON_ICE_ERR_RESOURCE_NOT_FOUND;
        };
        let Some(component) = stream.component(component_id as usize) else {
            return BOSON_ICE_ERR_RESOURCE_NOT_FOUND;
        };
        let Some(pair) = component.selected_pair() else {
            unsafe {
                *has_turn_out = 0;
            }
            return 0;
        };
        let c_local = match candidate_to_c(&pair.local) {
            Ok(c) => c,
            Err(code) => return code,
        };
        let c_remote = match candidate_to_c(&pair.remote) {
            Ok(c) => c,
            Err(code) => return code,
        };
        unsafe {
            *local_out = c_local;
            *remote_out = c_remote;
            if let Some(Some(turn)) = wrapper
                .selected_turns
                .get(&(stream_id as usize, component_id as usize))
            {
                *has_turn_out = 1;
                *turn_out = BosonIceSelectedTurn {
                    transport: transport_to_c(turn.transport),
                    local_address: addr_to_c(turn.local_addr),
                    remote_address: addr_to_c(turn.remote_addr),
                };
            } else {
                *has_turn_out = 0;
                *turn_out = BosonIceSelectedTurn::default();
            }
        }
        1
    }))
    .unwrap_or(BOSON_ICE_ERR_FAILED)
}

#[no_mangle]
pub unsafe extern "C" fn boson_ice_agent_close(
    agent: *mut BosonIceAgent,
    now_nanos: i64,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if agent.is_null() {
            return BOSON_ICE_ERR_INVALID_ARGUMENT;
        }
        let now = match instant_from_nanos(now_nanos) {
            Ok(i) => i,
            Err(code) => return code,
        };
        let wrapper = unsafe { &mut *agent };
        wrapper.agent.close(now);
        BOSON_ICE_OK
    }))
    .unwrap_or(BOSON_ICE_ERR_FAILED)
}

#[no_mangle]
pub unsafe extern "C" fn boson_ice_agent_poll(
    agent: *mut BosonIceAgent,
    now_nanos: i64,
    event_out: *mut BosonIcePollEvent,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if agent.is_null() || event_out.is_null() {
            return BOSON_ICE_ERR_INVALID_ARGUMENT;
        }
        let now = match instant_from_nanos(now_nanos) {
            Ok(i) => i,
            Err(code) => return code,
        };
        let wrapper = unsafe { &mut *agent };
        let mut ev = BosonIcePollEvent::default();

        match wrapper.agent.poll(now) {
            AgentPoll::Closed => {
                ev.kind = BOSON_ICE_POLL_CLOSED;
            }
            AgentPoll::WaitUntil(inst) => {
                ev.kind = BOSON_ICE_POLL_WAIT_UNTIL;
                ev.wait_until_nanos = inst.as_nanos();
            }
            AgentPoll::AllocateSocket(sock) => {
                ev.kind = BOSON_ICE_POLL_ALLOCATE_SOCKET;
                ev.stream_id = sock.stream_id as u32;
                ev.component_id = sock.component_id as u32;
                ev.transport = transport_to_c(sock.transport);
                ev.from = addr_to_c(sock.from);
                ev.to = addr_to_c(sock.to);
            }
            AgentPoll::RemoveSocket(sock) => {
                ev.kind = BOSON_ICE_POLL_REMOVE_SOCKET;
                ev.stream_id = sock.stream_id as u32;
                ev.component_id = sock.component_id as u32;
                ev.transport = transport_to_c(sock.transport);
                ev.from = addr_to_c(sock.from);
                ev.to = addr_to_c(sock.to);
            }
            AgentPoll::GatheredCandidate(gc) => {
                let c_cand = match candidate_to_c(&gc.gathered.candidate) {
                    Ok(c) => c,
                    Err(code) => return code,
                };
                ev.kind = BOSON_ICE_POLL_GATHERED_CANDIDATE;
                ev.stream_id = gc.stream_id as u32;
                ev.component_id = c_cand.component_id;
                ev.local_candidate = c_cand;
                if let Some(mut stream) = wrapper.agent.mut_stream(gc.stream_id) {
                    stream.add_local_gathered_candidate(gc.gathered);
                }
            }
            AgentPoll::GatheringComplete(done) => {
                ev.kind = BOSON_ICE_POLL_GATHERING_COMPLETE;
                ev.stream_id = done.stream_id as u32;
                ev.component_id = done.component_id as u32;
            }
            AgentPoll::ComponentStateChange(chg) => {
                ev.kind = BOSON_ICE_POLL_COMPONENT_STATE_CHANGE;
                ev.stream_id = chg.stream_id as u32;
                ev.component_id = chg.component_id as u32;
                ev.component_state = state_to_c(chg.state);
            }
            AgentPoll::SelectedPair(sp) => {
                let pair = sp.selected.candidate_pair();
                let c_local = match candidate_to_c(&pair.local) {
                    Ok(c) => c,
                    Err(code) => return code,
                };
                let c_remote = match candidate_to_c(&pair.remote) {
                    Ok(c) => c,
                    Err(code) => return code,
                };
                let cached_turn = sp.selected.local_turn().map(|t| CachedTurn {
                    transport: t.transport(),
                    local_addr: t.local_addr(),
                    remote_addr: t.remote_addr(),
                });
                if let Some(mut stream) = wrapper.agent.mut_stream(sp.stream_id) {
                    if let Some(mut component) = stream.mut_component(sp.component_id) {
                        if component.set_selected_pair(pair.clone()).is_ok() {
                            wrapper
                                .selected_turns
                                .insert((sp.stream_id, sp.component_id), cached_turn);
                        }
                    }
                }
                ev.kind = BOSON_ICE_POLL_SELECTED_PAIR;
                ev.stream_id = sp.stream_id as u32;
                ev.component_id = sp.component_id as u32;
                ev.local_candidate = c_local;
                ev.remote_candidate = c_remote;
                if let Some(turn) = cached_turn {
                    ev.has_selected_turn = 1;
                    ev.selected_turn = BosonIceSelectedTurn {
                        transport: transport_to_c(turn.transport),
                        local_address: addr_to_c(turn.local_addr),
                        remote_address: addr_to_c(turn.remote_addr),
                    };
                }
            }
        }

        unsafe {
            *event_out = ev;
        }
        BOSON_ICE_OK
    }))
    .unwrap_or(BOSON_ICE_ERR_FAILED)
}

#[no_mangle]
pub unsafe extern "C" fn boson_ice_agent_poll_transmit(
    agent: *mut BosonIceAgent,
    now_nanos: i64,
    out: *mut u8,
    out_len: usize,
    info_out: *mut BosonIceTransmitInfo,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if agent.is_null() || info_out.is_null() || (out_len > 0 && out.is_null()) {
            return BOSON_ICE_ERR_INVALID_ARGUMENT;
        }
        let now = match instant_from_nanos(now_nanos) {
            Ok(i) => i,
            Err(code) => return code,
        };
        let wrapper = unsafe { &mut *agent };
        if wrapper.pending_transmit.is_none() {
            wrapper.pending_transmit = wrapper.agent.poll_transmit(now);
        }
        let Some(ref tx) = wrapper.pending_transmit else {
            unsafe {
                *info_out = BosonIceTransmitInfo::default();
            }
            return 0;
        };

        let data = tx.transmit.data.as_ref();
        let info = BosonIceTransmitInfo {
            stream_id: tx.stream_id as u32,
            transport: transport_to_c(tx.transmit.transport),
            from: addr_to_c(tx.transmit.from),
            to: addr_to_c(tx.transmit.to),
            len: data.len(),
        };
        unsafe {
            *info_out = info;
        }
        if out_len < data.len() {
            return BOSON_ICE_ERR_BUFFER_TOO_SHORT;
        }
        if !data.is_empty() {
            unsafe {
                ptr::copy_nonoverlapping(data.as_ptr(), out, data.len());
            }
        }
        wrapper.pending_transmit = None;
        1
    }))
    .unwrap_or(BOSON_ICE_ERR_FAILED)
}

unsafe fn handle_recv_core(
    agent: *mut BosonIceAgent,
    stream_id: u32,
    component_id: u32,
    transport: u8,
    from: *const BosonIceAddr,
    to: *const BosonIceAddr,
    packet: *const u8,
    packet_len: usize,
    data_out: *mut u8,
    data_out_len: usize,
    now_nanos: i64,
    allow_in_place: bool,
) -> Result<BosonIceRecvInPlaceResult, i32> {
    if agent.is_null()
        || (packet_len > 0 && packet.is_null())
        || (data_out_len > 0 && data_out.is_null())
    {
        return Err(BOSON_ICE_ERR_INVALID_ARGUMENT);
    }
    if packet_len > 0 && data_out_len > 0 {
        let p_start = packet as usize;
        let o_start = data_out as usize;
        let p_end = p_start
            .checked_add(packet_len)
            .ok_or(BOSON_ICE_ERR_INVALID_ARGUMENT)?;
        let o_end = o_start
            .checked_add(data_out_len)
            .ok_or(BOSON_ICE_ERR_INVALID_ARGUMENT)?;
        if p_start < o_end && o_start < p_end {
            return Err(BOSON_ICE_ERR_INVALID_ARGUMENT);
        }
    }
    let transport = transport_from_c(transport)?;
    let now = instant_from_nanos(now_nanos)?;
    let wrapper = &mut *agent;

    let (from_addr, to_addr, update_cached_addrs) = if from.is_null() && to.is_null() {
        match wrapper.last_recv_addrs {
            Some((f, t)) => (f, t, false),
            None => return Err(BOSON_ICE_ERR_INVALID_ARGUMENT),
        }
    } else if from.is_null() || to.is_null() {
        return Err(BOSON_ICE_ERR_INVALID_ARGUMENT);
    } else {
        (addr_from_c(&*from)?, addr_from_c(&*to)?, true)
    };

    let pkt_slice = if packet_len == 0 {
        &[][..]
    } else {
        slice::from_raw_parts(packet, packet_len)
    };

    let sid = stream_id as usize;
    let cid = component_id as usize;

    let queue_was_empty = wrapper.pending_recv.is_empty()
        || wrapper
            .pending_recv
            .get(&sid)
            .map(|q| q.is_empty())
            .unwrap_or(true);

    let (handled, mut written, mut data_offset, in_place, wrote_inline, overflow_inline, drained_pending) = {
        let Some(mut stream) = wrapper.agent.mut_stream(sid) else {
            return Err(BOSON_ICE_ERR_RESOURCE_NOT_FOUND);
        };
        if stream.component(cid).is_none() {
            return Err(BOSON_ICE_ERR_RESOURCE_NOT_FOUND);
        }
        let transmit = Transmit::new(pkt_slice, transport, from_addr, to_addr);
        let reply = stream.handle_incoming_data(cid, transmit, now);
        let handled = reply.handled;
        let mut written = 0usize;
        let mut data_offset = 0usize;
        let mut in_place = false;
        let mut wrote_inline = false;
        let mut overflow = None;
        if let Some(data_range) = reply.data {
            let bytes = data_range.as_ref();
            if queue_was_empty {
                if bytes.is_empty() {
                    wrote_inline = true;
                } else if allow_in_place && packet_len > 0 {
                    let b_start = bytes.as_ptr() as usize;
                    let p_start = packet as usize;
                    let p_end = p_start + packet_len;
                    if b_start >= p_start
                        && b_start.checked_add(bytes.len()).map(|end| end <= p_end).unwrap_or(false)
                    {
                        data_offset = b_start - p_start;
                        written = bytes.len();
                        in_place = true;
                        wrote_inline = true;
                    } else if !data_out.is_null() && data_out_len >= bytes.len() {
                        ptr::copy_nonoverlapping(bytes.as_ptr(), data_out, bytes.len());
                        written = bytes.len();
                        wrote_inline = true;
                    } else {
                        overflow = Some(bytes.to_vec());
                    }
                } else if !data_out.is_null() && data_out_len >= bytes.len() {
                    ptr::copy_nonoverlapping(bytes.as_ptr(), data_out, bytes.len());
                    written = bytes.len();
                    wrote_inline = true;
                } else {
                    overflow = Some(bytes.to_vec());
                }
            } else {
                overflow = Some(bytes.to_vec());
            }
        }
        let mut drained = Vec::new();
        if reply.have_more_data {
            while let Some(pending) = stream.poll_recv() {
                drained.push((pending.component_id, pending.data));
            }
        }
        (handled, written, data_offset, in_place, wrote_inline, overflow, drained)
    };

    if update_cached_addrs {
        wrapper.last_recv_addrs = Some((from_addr, to_addr));
    }

    let have_more = if overflow_inline.is_some() || !drained_pending.is_empty() || !queue_was_empty {
        let queue = wrapper.pending_recv.entry(sid).or_default();
        if let Some(bytes) = overflow_inline {
            queue.push_back((cid, bytes));
        }
        for item in drained_pending {
            queue.push_back(item);
        }
        if !wrote_inline {
            let can_pop_inline = queue
                .front()
                .map(|(front_cid, bytes)| {
                    *front_cid == cid && !data_out.is_null() && data_out_len >= bytes.len()
                })
                .unwrap_or(false);
            if can_pop_inline {
                if let Some((_, bytes)) = queue.pop_front() {
                    if !bytes.is_empty() {
                        ptr::copy_nonoverlapping(bytes.as_ptr(), data_out, bytes.len());
                    }
                    written = bytes.len();
                    data_offset = 0;
                }
            }
        }
        let empty = queue.is_empty();
        if empty {
            wrapper.pending_recv.remove(&sid);
        }
        !empty
    } else {
        false
    };

    Ok(BosonIceRecvInPlaceResult {
        handled: u8::from(handled),
        have_more_data: u8::from(have_more),
        in_place: u8::from(in_place),
        data_offset,
        data_len: written,
    })
}

#[no_mangle]
pub unsafe extern "C" fn boson_ice_stream_handle_recv(
    agent: *mut BosonIceAgent,
    stream_id: u32,
    component_id: u32,
    transport: u8,
    from: *const BosonIceAddr,
    to: *const BosonIceAddr,
    packet: *const u8,
    packet_len: usize,
    data_out: *mut u8,
    data_out_len: usize,
    now_nanos: i64,
    result_out: *mut BosonIceRecvResult,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if result_out.is_null() {
            return BOSON_ICE_ERR_INVALID_ARGUMENT;
        }
        match handle_recv_core(
            agent,
            stream_id,
            component_id,
            transport,
            from,
            to,
            packet,
            packet_len,
            data_out,
            data_out_len,
            now_nanos,
            false,
        ) {
            Ok(res) => {
                *result_out = BosonIceRecvResult {
                    handled: res.handled,
                    have_more_data: res.have_more_data,
                    data_len: res.data_len,
                };
                BOSON_ICE_OK
            }
            Err(code) => code,
        }
    }))
    .unwrap_or(BOSON_ICE_ERR_FAILED)
}

#[no_mangle]
pub unsafe extern "C" fn boson_ice_stream_handle_recv_in_place(
    agent: *mut BosonIceAgent,
    stream_id: u32,
    component_id: u32,
    transport: u8,
    from_or_null: *const BosonIceAddr,
    to_or_null: *const BosonIceAddr,
    packet: *const u8,
    packet_len: usize,
    data_out: *mut u8,
    data_out_len: usize,
    now_nanos: i64,
    result_out: *mut BosonIceRecvInPlaceResult,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if result_out.is_null() {
            return BOSON_ICE_ERR_INVALID_ARGUMENT;
        }
        match handle_recv_core(
            agent,
            stream_id,
            component_id,
            transport,
            from_or_null,
            to_or_null,
            packet,
            packet_len,
            data_out,
            data_out_len,
            now_nanos,
            true,
        ) {
            Ok(res) => {
                *result_out = res;
                BOSON_ICE_OK
            }
            Err(code) => code,
        }
    }))
    .unwrap_or(BOSON_ICE_ERR_FAILED)
}

#[no_mangle]
pub unsafe extern "C" fn boson_ice_stream_poll_recv(
    agent: *mut BosonIceAgent,
    stream_id: u32,
    data_out: *mut u8,
    data_out_len: usize,
    component_id_out: *mut u32,
    written_out: *mut usize,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if agent.is_null()
            || component_id_out.is_null()
            || written_out.is_null()
            || (data_out_len > 0 && data_out.is_null())
        {
            return BOSON_ICE_ERR_INVALID_ARGUMENT;
        }
        let wrapper = unsafe { &mut *agent };
        let sid = stream_id as usize;
        if wrapper.agent.stream(sid).is_none() {
            return BOSON_ICE_ERR_RESOURCE_NOT_FOUND;
        }
        let needs_drain = wrapper
            .pending_recv
            .get(&sid)
            .map(|q| q.is_empty())
            .unwrap_or(true);
        if needs_drain {
            if let Some(mut stream) = wrapper.agent.mut_stream(sid) {
                while let Some(pending) = stream.poll_recv() {
                    wrapper
                        .pending_recv
                        .entry(sid)
                        .or_default()
                        .push_back((pending.component_id, pending.data));
                }
            }
        }
        let Some(queue) = wrapper.pending_recv.get_mut(&sid) else {
            unsafe {
                *component_id_out = 0;
                *written_out = 0;
            }
            return 0;
        };
        let Some((front_cid, front_bytes)) = queue.front() else {
            wrapper.pending_recv.remove(&sid);
            unsafe {
                *component_id_out = 0;
                *written_out = 0;
            }
            return 0;
        };

        let len = front_bytes.len();
        unsafe {
            *component_id_out = *front_cid as u32;
            *written_out = len;
        }
        if data_out_len < len {
            return BOSON_ICE_ERR_BUFFER_TOO_SHORT;
        }
        let Some((_, bytes)) = queue.pop_front() else {
            return 0;
        };
        if queue.is_empty() {
            wrapper.pending_recv.remove(&sid);
        }
        if !bytes.is_empty() {
            unsafe {
                ptr::copy_nonoverlapping(bytes.as_ptr(), data_out, bytes.len());
            }
        }
        1
    }))
    .unwrap_or(BOSON_ICE_ERR_FAILED)
}

#[no_mangle]
pub unsafe extern "C" fn boson_ice_component_send_data(
    agent: *mut BosonIceAgent,
    stream_id: u32,
    component_id: u32,
    payload: *const u8,
    payload_len: usize,
    packet_out: *mut u8,
    packet_out_len: usize,
    now_nanos: i64,
    info_out: *mut BosonIceTransmitInfo,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if agent.is_null()
            || info_out.is_null()
            || (payload_len > 0 && payload.is_null())
            || (packet_out_len > 0 && packet_out.is_null())
        {
            return BOSON_ICE_ERR_INVALID_ARGUMENT;
        }
        let now = match instant_from_nanos(now_nanos) {
            Ok(i) => i,
            Err(code) => return code,
        };
        let payload_slice = if payload_len == 0 {
            &[][..]
        } else {
            unsafe { slice::from_raw_parts(payload, payload_len) }
        };

        let wrapper = unsafe { &mut *agent };
        let Some(mut stream) = wrapper.agent.mut_stream(stream_id as usize) else {
            return BOSON_ICE_ERR_RESOURCE_NOT_FOUND;
        };
        let Some(mut component) = stream.mut_component(component_id as usize) else {
            return BOSON_ICE_ERR_RESOURCE_NOT_FOUND;
        };
        let transmit = match component.send(payload_slice, now) {
            Ok(t) => t,
            Err(e) => return map_error(e),
        };

        let data = transmit.data.as_ref();
        let info = BosonIceTransmitInfo {
            stream_id,
            transport: transport_to_c(transmit.transport),
            from: addr_to_c(transmit.from),
            to: addr_to_c(transmit.to),
            len: data.len(),
        };
        unsafe {
            *info_out = info;
        }
        if packet_out_len < data.len() {
            return BOSON_ICE_ERR_BUFFER_TOO_SHORT;
        }
        if !data.is_empty() {
            unsafe {
                ptr::copy_nonoverlapping(data.as_ptr(), packet_out, data.len());
            }
        }
        BOSON_ICE_OK
    }))
    .unwrap_or(BOSON_ICE_ERR_FAILED)
}

#[no_mangle]
pub unsafe extern "C" fn boson_ice_component_send_data_cached(
    agent: *mut BosonIceAgent,
    stream_id: u32,
    component_id: u32,
    payload: *const u8,
    payload_len: usize,
    packet_out: *mut u8,
    packet_out_len: usize,
    now_nanos: i64,
    expected_route_version: u64,
    route_version_out: *mut u64,
    written_out: *mut usize,
    route_changed_out: *mut u8,
    info_out: *mut BosonIceTransmitInfo,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if agent.is_null()
            || route_version_out.is_null()
            || written_out.is_null()
            || route_changed_out.is_null()
            || info_out.is_null()
            || (payload_len > 0 && payload.is_null())
            || (packet_out_len > 0 && packet_out.is_null())
        {
            return BOSON_ICE_ERR_INVALID_ARGUMENT;
        }
        let now = match instant_from_nanos(now_nanos) {
            Ok(i) => i,
            Err(code) => return code,
        };
        let payload_slice = if payload_len == 0 {
            &[][..]
        } else {
            unsafe { slice::from_raw_parts(payload, payload_len) }
        };

        let wrapper = unsafe { &mut *agent };
        let transmit = {
            let Some(mut stream) = wrapper.agent.mut_stream(stream_id as usize) else {
                return BOSON_ICE_ERR_RESOURCE_NOT_FOUND;
            };
            let Some(mut component) = stream.mut_component(component_id as usize) else {
                return BOSON_ICE_ERR_RESOURCE_NOT_FOUND;
            };
            match component.send(payload_slice, now) {
                Ok(t) => t,
                Err(e) => return map_error(e),
            }
        };

        let data = transmit.data.as_ref();
        unsafe {
            *written_out = data.len();
        }
        if packet_out_len < data.len() {
            unsafe {
                *route_changed_out = 0;
            }
            return BOSON_ICE_ERR_BUFFER_TOO_SHORT;
        }
        if !data.is_empty() {
            unsafe {
                ptr::copy_nonoverlapping(data.as_ptr(), packet_out, data.len());
            }
        }

        let route = CachedTxRoute {
            stream_id,
            transport: transmit.transport,
            from: transmit.from,
            to: transmit.to,
        };
        if wrapper.last_tx_route != Some(route) {
            wrapper.last_tx_route = Some(route);
            let next = wrapper.last_tx_route_version.wrapping_add(1);
            wrapper.last_tx_route_version = if next == 0 { 1 } else { next };
        }
        let version = wrapper.last_tx_route_version;
        unsafe {
            *route_version_out = version;
        }
        if expected_route_version != 0 && expected_route_version == version {
            unsafe {
                *route_changed_out = 0;
            }
        } else {
            unsafe {
                *route_changed_out = 1;
                *info_out = BosonIceTransmitInfo {
                    stream_id,
                    transport: transport_to_c(transmit.transport),
                    from: addr_to_c(transmit.from),
                    to: addr_to_c(transmit.to),
                    len: data.len(),
                };
            }
        }
        BOSON_ICE_OK
    }))
    .unwrap_or(BOSON_ICE_ERR_FAILED)
}
