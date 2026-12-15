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

package io.bosonnetwork.ice;

import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Sans-I/O RFC 8445 ICE agent wrapping Rust {@code rice-proto}.
 *
 * <p>All methods are thread-safe and serialized on this agent's internal monitor. Callers own
 * network sockets and timers and pass nonnegative monotonic nanosecond timestamps
 * ({@code nowNanos >= 0}) to time-dependent methods. Do not pass raw {@link System#nanoTime()}
 * directly because its origin is arbitrary and may be negative; subtract a captured start mark
 * (e.g. {@code Math.max(0L, System.nanoTime() - startNanos)}) instead. Call {@link #close()} to
 * free native memory when finished.
 */
public final class IceAgent extends NativeResource {
    private static final AtomicLong NEXT_AGENT_ID = new AtomicLong(1L);
    private static final long RECV_FIELD_MASK = 0x3FFF_FFFFL;
    private static final long RECV_FLAG_HANDLED = 1L << 60;
    private static final long RECV_FLAG_MORE = 1L << 61;
    private static final long RECV_FLAG_IN_PLACE = 1L << 62;

    private final long agentId = NEXT_AGENT_ID.getAndIncrement();
    private InetSocketAddress cachedRecvFrom;
    private int cachedRecvFromScope;
    private InetSocketAddress cachedRecvTo;
    private int cachedRecvToScope;

    /**
     * Creates a new ICE agent with the supplied configuration.
     *
     * @param config the immutable agent configuration
     * @throws IllegalArgumentException if {@code config} is null
     */
    public IceAgent(IceConfig config) {
        super(createAgent(config));
    }

    private static long createAgent(IceConfig config) {
        if (config == null) {
            throw new IllegalArgumentException("config must not be null");
        }
        return Native.agentNew(
                config.controlling(),
                config.trickleIce(),
                config.hasTimingAdvance(),
                config.hasTimingAdvance() ? config.timingAdvanceNanos() : 0L,
                config.hasRetransmits(),
                config.rtoInitialNanos(),
                config.rtoMaxNanos(),
                config.rtoRetransmits(),
                config.rtoFinalTimeoutNanos());
    }

    /**
     * Returns the pinned upstream {@code rice-proto} version compiled into the native library.
     *
     * @return the upstream {@code rice-proto} version string
     */
    public static String version() {
        return Native.version();
    }

    /**
     * Generates a random RFC 8445 ICE character string of the requested length
     * suitable for username fragments or passwords.
     *
     * @param length number of characters ({@code 0..4096})
     * @return random ICE character string
     * @throws IllegalArgumentException if {@code length} is out of range
     */
    public static String randomString(int length) {
        if (length < 0 || length > 4096) {
            throw new IllegalArgumentException("length must be between 0 and 4096");
        }
        return Native.randomString(length);
    }

    /**
     * Returns the current ICE controlling role of this agent (may change due to tie-breaking).
     *
     * @return {@code true} if currently controlling
     */
    public boolean isControlling() {
        synchronized (lock) {
            return Native.agentControlling(pointer());
        }
    }

    /**
     * Returns the current STUN check pacing interval (Ta) in nanoseconds.
     *
     * @return timing advance in nanoseconds
     */
    public long timingAdvanceNanos() {
        synchronized (lock) {
            return Native.agentTimingAdvanceNanos(pointer());
        }
    }

    /**
     * Updates the minimum STUN check pacing interval (Ta) in nanoseconds.
     *
     * @param nanos pacing interval in nanoseconds (nonnegative)
     * @throws IllegalArgumentException if {@code nanos < 0}
     */
    public void setTimingAdvanceNanos(long nanos) {
        if (nanos < 0) {
            throw new IllegalArgumentException("nanos must be nonnegative");
        }
        synchronized (lock) {
            Native.checkStatus(Native.agentSetTimingAdvanceNanos(pointer(), nanos));
        }
    }

    /**
     * Updates STUN request retransmission timing parameters for this agent and its streams.
     *
     * @param initialNanos initial RTO in nanoseconds
     * @param maxNanos maximum RTO cap in nanoseconds
     * @param retransmits total number of transmissions
     * @param finalTimeoutNanos wait duration after final transmission in nanoseconds
     * @throws IllegalArgumentException if any argument is negative
     */
    public void setRequestRetransmits(long initialNanos, long maxNanos,
            int retransmits, long finalTimeoutNanos) {
        if (initialNanos < 0 || maxNanos < 0 || retransmits < 0 || finalTimeoutNanos < 0) {
            throw new IllegalArgumentException("retransmit parameters must be nonnegative");
        }
        synchronized (lock) {
            Native.checkStatus(Native.agentSetRequestRetransmits(
                    pointer(), initialNanos, maxNanos, retransmits, finalTimeoutNanos));
        }
    }

    /**
     * Adds a new ICE stream to this agent.
     *
     * @return the newly allocated 0-based stream identifier
     */
    public int addStream() {
        synchronized (lock) {
            int streamId = Native.agentAddStream(pointer());
            Native.checkStatus(streamId);
            return streamId;
        }
    }

    /**
     * Adds a new component to the specified stream.
     *
     * @param streamId stream identifier returned by {@link #addStream()}
     * @return the newly allocated 1-based component identifier
     * @throws IceException if the stream does not exist or adding fails
     */
    public int addComponent(int streamId) {
        synchronized (lock) {
            int componentId = Native.agentAddComponent(pointer(), streamId);
            Native.checkStatus(componentId);
            return componentId;
        }
    }

    /**
     * Sets the local ICE credentials (ufrag and password) for a stream.
     *
     * @param streamId stream identifier
     * @param credentials local credentials
     */
    public void setLocalCredentials(int streamId, IceCredentials credentials) {
        if (credentials == null) {
            throw new IllegalArgumentException("credentials must not be null");
        }
        synchronized (lock) {
            Native.checkStatus(Native.streamSetLocalCredentials(
                    pointer(), streamId, credentials.ufrag(), credentials.password()));
        }
    }

    /**
     * Returns the local ICE credentials configured on a stream, or {@code null} if unset.
     *
     * @param streamId stream identifier
     * @return local credentials or {@code null}
     */
    public IceCredentials localCredentials(int streamId) {
        synchronized (lock) {
            return Native.streamGetLocalCredentials(pointer(), streamId);
        }
    }

    /**
     * Sets the remote peer's ICE credentials (ufrag and password) for a stream.
     *
     * @param streamId stream identifier
     * @param credentials remote credentials
     */
    public void setRemoteCredentials(int streamId, IceCredentials credentials) {
        if (credentials == null) {
            throw new IllegalArgumentException("credentials must not be null");
        }
        synchronized (lock) {
            Native.checkStatus(Native.streamSetRemoteCredentials(
                    pointer(), streamId, credentials.ufrag(), credentials.password()));
        }
    }

    /**
     * Returns the remote peer's ICE credentials configured on a stream, or {@code null} if unset.
     *
     * @param streamId stream identifier
     * @return remote credentials or {@code null}
     */
    public IceCredentials remoteCredentials(int streamId) {
        synchronized (lock) {
            return Native.streamGetRemoteCredentials(pointer(), streamId);
        }
    }

    /**
     * Starts candidate gathering for a component. Can be invoked only once per component;
     * drive progress afterward via {@link #poll(long)} and {@link #pollTransmit(ByteBuffer, long)}.
     *
     * @param streamId stream identifier
     * @param componentId 1-based component identifier
     * @param sockets bound local host sockets (may be empty for relay-only gathering)
     * @param stunServers STUN servers for server-reflexive gathering (may be empty)
     * @param turnServers TURN server bindings for relayed gathering (may be empty)
     * @throws IceException if the stream/component does not exist or gathering already started
     */
    public void gatherCandidates(int streamId, int componentId,
            List<LocalSocket> sockets, List<StunServer> stunServers, List<TurnServer> turnServers) {
        List<LocalSocket> sockList = sockets == null ? Collections.emptyList() : sockets;
        List<StunServer> stunList = stunServers == null ? Collections.emptyList() : stunServers;
        List<TurnServer> turnList = turnServers == null ? Collections.emptyList() : turnServers;

        int sn = sockList.size();
        int[] sockTransports = new int[sn];
        byte[][] sockAddrs = new byte[sn][];
        int[] sockPorts = new int[sn];
        int[] sockScopes = new int[sn];
        for (int i = 0; i < sn; i++) {
            LocalSocket s = sockList.get(i);
            if (s == null) {
                throw new IllegalArgumentException("sockets must not contain null");
            }
            sockTransports[i] = s.transport().code();
            sockAddrs[i] = Native.addressBytes(s.address());
            sockPorts[i] = s.address().getPort();
            sockScopes[i] = Native.scopeId(s.address());
        }

        int stn = stunList.size();
        int[] stunTransports = new int[stn];
        byte[][] stunAddrs = new byte[stn][];
        int[] stunPorts = new int[stn];
        int[] stunScopes = new int[stn];
        for (int i = 0; i < stn; i++) {
            StunServer s = stunList.get(i);
            if (s == null) {
                throw new IllegalArgumentException("stunServers must not contain null");
            }
            stunTransports[i] = s.transport().code();
            stunAddrs[i] = Native.addressBytes(s.address());
            stunPorts[i] = s.address().getPort();
            stunScopes[i] = Native.scopeId(s.address());
        }

        int tn = turnList.size();
        int[] turnClientTransports = new int[tn];
        int[] turnAllocTransports = new int[tn];
        boolean[] turnIpv4 = new boolean[tn];
        boolean[] turnIpv6 = new boolean[tn];
        byte[][] turnLocalAddrs = new byte[tn][];
        int[] turnLocalPorts = new int[tn];
        int[] turnLocalScopes = new int[tn];
        byte[][] turnServerAddrs = new byte[tn][];
        int[] turnServerPorts = new int[tn];
        int[] turnServerScopes = new int[tn];
        String[] turnUsers = new String[tn];
        String[] turnPasses = new String[tn];
        for (int i = 0; i < tn; i++) {
            TurnServer t = turnList.get(i);
            if (t == null) {
                throw new IllegalArgumentException("turnServers must not contain null");
            }
            turnClientTransports[i] = t.clientTransport().code();
            turnAllocTransports[i] = t.allocationTransport().code();
            turnIpv4[i] = t.ipv4();
            turnIpv6[i] = t.ipv6();
            turnLocalAddrs[i] = Native.addressBytes(t.localAddress());
            turnLocalPorts[i] = t.localAddress().getPort();
            turnLocalScopes[i] = Native.scopeId(t.localAddress());
            turnServerAddrs[i] = Native.addressBytes(t.serverAddress());
            turnServerPorts[i] = t.serverAddress().getPort();
            turnServerScopes[i] = Native.scopeId(t.serverAddress());
            turnUsers[i] = t.username();
            turnPasses[i] = t.password();
        }

        synchronized (lock) {
            Native.checkStatus(Native.componentGatherCandidates(
                    pointer(), streamId, componentId,
                    sockTransports, sockAddrs, sockPorts, sockScopes,
                    stunTransports, stunAddrs, stunPorts, stunScopes,
                    turnClientTransports, turnAllocTransports, turnIpv4, turnIpv6,
                    turnLocalAddrs, turnLocalPorts, turnLocalScopes,
                    turnServerAddrs, turnServerPorts, turnServerScopes,
                    turnUsers, turnPasses));
        }
    }

    /**
     * Manually adds a non-gathered local candidate to a stream. Candidates emitted by
     * {@link PollEventType#GATHERED_CANDIDATE} are already registered automatically.
     *
     * @param streamId stream identifier
     * @param candidate local candidate to add
     * @return {@code true} if the candidate was added to the checklist
     */
    public boolean addLocalCandidate(int streamId, Candidate candidate) {
        if (candidate == null) {
            throw new IllegalArgumentException("candidate must not be null");
        }
        InetSocketAddress related = candidate.relatedAddress();
        synchronized (lock) {
            int rc = Native.streamAddLocalCandidate(
                    pointer(), streamId,
                    candidate.componentId(),
                    candidate.type().code(),
                    candidate.transport().code(),
                    candidate.tcpType() == null ? -1 : candidate.tcpType().code(),
                    candidate.priority(),
                    Native.addressBytes(candidate.address()),
                    candidate.address().getPort(),
                    Native.scopeId(candidate.address()),
                    Native.addressBytes(candidate.baseAddress()),
                    candidate.baseAddress().getPort(),
                    Native.scopeId(candidate.baseAddress()),
                    related == null ? null : Native.addressBytes(related),
                    related == null ? 0 : related.getPort(),
                    related == null ? 0 : Native.scopeId(related),
                    candidate.foundation());
            Native.checkStatus(rc);
            return rc != 0;
        }
    }

    /**
     * Signals that no further local candidates will be added to this stream.
     *
     * @param streamId stream identifier
     */
    public void endOfLocalCandidates(int streamId) {
        synchronized (lock) {
            Native.checkStatus(Native.streamEndOfLocalCandidates(pointer(), streamId));
        }
    }

    /**
     * Adds a remote peer candidate to a stream.
     *
     * @param streamId stream identifier
     * @param candidate remote candidate received over signaling
     */
    public void addRemoteCandidate(int streamId, Candidate candidate) {
        if (candidate == null) {
            throw new IllegalArgumentException("candidate must not be null");
        }
        InetSocketAddress related = candidate.relatedAddress();
        synchronized (lock) {
            Native.checkStatus(Native.streamAddRemoteCandidate(
                    pointer(), streamId,
                    candidate.componentId(),
                    candidate.type().code(),
                    candidate.transport().code(),
                    candidate.tcpType() == null ? -1 : candidate.tcpType().code(),
                    candidate.priority(),
                    Native.addressBytes(candidate.address()),
                    candidate.address().getPort(),
                    Native.scopeId(candidate.address()),
                    Native.addressBytes(candidate.baseAddress()),
                    candidate.baseAddress().getPort(),
                    Native.scopeId(candidate.baseAddress()),
                    related == null ? null : Native.addressBytes(related),
                    related == null ? 0 : related.getPort(),
                    related == null ? 0 : Native.scopeId(related),
                    candidate.foundation()));
        }
    }

    /**
     * Signals that no further remote candidates will arrive for this stream.
     *
     * @param streamId stream identifier
     */
    public void endOfRemoteCandidates(int streamId) {
        synchronized (lock) {
            Native.checkStatus(Native.streamEndOfRemoteCandidates(pointer(), streamId));
        }
    }

    /**
     * Reports the outcome of a prior {@link PollEventType#ALLOCATE_SOCKET} request.
     * Pass {@code localAddress == null} to indicate that socket creation or TCP connect failed.
     *
     * <p>Once {@link #initiateClose(long)} has been called (or {@link PollEventType#CLOSED} has
     * been observed), the caller owns cancelling or closing any pending socket-allocation attempts
     * rather than waiting for a subsequent {@link PollEventType#REMOVE_SOCKET} event.
     *
     * @param streamId stream identifier from the event
     * @param componentId component identifier from the event
     * @param transport transport protocol from the event
     * @param from requested local address from the event (must match exactly)
     * @param to remote address from the event (must match exactly)
     * @param localAddress actual bound local address on success, or {@code null} on failure
     * @param nowNanos monotonic timestamp in nanoseconds ({@code >= 0})
     */
    public void allocatedSocket(int streamId, int componentId, TransportType transport,
            InetSocketAddress from, InetSocketAddress to,
            InetSocketAddress localAddress, long nowNanos) {
        if (transport == null) {
            throw new IllegalArgumentException("transport must not be null");
        }
        if (nowNanos < 0) {
            throw new IllegalArgumentException("nowNanos must be nonnegative");
        }
        synchronized (lock) {
            Native.checkStatus(Native.streamAllocatedSocket(
                    pointer(), streamId, componentId, transport.code(),
                    Native.addressBytes(from), from.getPort(), Native.scopeId(from),
                    Native.addressBytes(to), to.getPort(), Native.scopeId(to),
                    localAddress == null ? null : Native.addressBytes(localAddress),
                    localAddress == null ? 0 : localAddress.getPort(),
                    localAddress == null ? 0 : Native.scopeId(localAddress),
                    nowNanos));
        }
    }

    /**
     * Returns the current connection state of a stream component.
     *
     * @param streamId stream identifier
     * @param componentId 1-based component identifier
     * @return the current {@link ComponentState}
     */
    public ComponentState componentState(int streamId, int componentId) {
        synchronized (lock) {
            int rc = Native.componentState(pointer(), streamId, componentId);
            Native.checkStatus(rc);
            return ComponentState.fromCode(rc);
        }
    }

    /**
     * Returns the currently selected candidate pair for a component, or {@code null} if none is selected.
     *
     * @param streamId stream identifier
     * @param componentId 1-based component identifier
     * @return the selected pair or {@code null}
     */
    public SelectedPair selectedPair(int streamId, int componentId) {
        synchronized (lock) {
            return Native.componentSelectedPair(pointer(), streamId, componentId);
        }
    }

    /**
     * Initiates graceful protocol shutdown, including TURN allocation teardown ({@code Lifetime = 0}).
     * Drive {@link #poll(long)} and {@link #pollTransmit(ByteBuffer, long)} until
     * {@link PollEventType#CLOSED} is observed before calling {@link #close()}.
     *
     * <p>Shutdown does not wait for pending external {@link PollEventType#ALLOCATE_SOCKET}
     * connection attempts; callers should cancel or close any in-flight connects on their side
     * once shutdown is initiated.
     *
     * @param nowNanos monotonic timestamp in nanoseconds ({@code >= 0})
     */
    public void initiateClose(long nowNanos) {
        if (nowNanos < 0) {
            throw new IllegalArgumentException("nowNanos must be nonnegative");
        }
        synchronized (lock) {
            Native.checkStatus(Native.agentClose(pointer(), nowNanos));
        }
    }

    /**
     * Advances the ICE/STUN/TURN state machines and returns the next event.
     * Call repeatedly until {@link PollEventType#WAIT_UNTIL} or {@link PollEventType#CLOSED}.
     *
     * @param nowNanos monotonic timestamp in nanoseconds ({@code >= 0})
     * @return the next {@link PollEvent}
     */
    public PollEvent poll(long nowNanos) {
        if (nowNanos < 0) {
            throw new IllegalArgumentException("nowNanos must be nonnegative");
        }
        synchronized (lock) {
            return Native.agentPoll(pointer(), nowNanos);
        }
    }

    /**
     * Drains one outgoing STUN/TURN/ICE control packet into a direct {@link ByteBuffer},
     * advancing {@code out.position()} by {@link TransmitInfo#length()} on success.
     * If {@code out.remaining()} is too small, throws {@link IceException} with
     * {@link IceError#BUFFER_TOO_SHORT} and preserves the packet for retry with a larger buffer.
     *
     * @param out writable direct output buffer
     * @param nowNanos monotonic timestamp in nanoseconds ({@code >= 0})
     * @return transmit metadata, or {@code null} if no outgoing packet is queued
     * @throws IceException with {@link IceError#BUFFER_TOO_SHORT} if {@code out.remaining()} is insufficient
     */
    public TransmitInfo pollTransmit(ByteBuffer out, long nowNanos) {
        Native.checkWritableDirect(out, "out", false);
        if (nowNanos < 0) {
            throw new IllegalArgumentException("nowNanos must be nonnegative");
        }
        int pos = out.position();
        int len = out.remaining();
        synchronized (lock) {
            TransmitInfo info = Native.agentPollTransmit(pointer(), nowNanos, out, pos, len);
            if (info != null) {
                out.position(pos + info.length());
            }
            return info;
        }
    }

    private boolean matchesCachedRecvAddrs(InetSocketAddress from, int fromScope,
            InetSocketAddress to, int toScope) {
        InetSocketAddress lastFrom = cachedRecvFrom;
        InetSocketAddress lastTo = cachedRecvTo;
        if (lastFrom == null || lastTo == null) {
            return false;
        }
        boolean toMatches = (to == lastTo)
                || (toScope == cachedRecvToScope && to.equals(lastTo));
        if (!toMatches) {
            return false;
        }
        return (from == lastFrom)
                || (fromScope == cachedRecvFromScope && from.equals(lastFrom));
    }

    /**
     * Feeds one received UDP datagram or TCP stream chunk into a stream component.
     *
     * <p>Reads {@code [packet.position(), packet.limit())} and advances {@code packet.position()}
     * to {@code packet.limit()} on success. If an unwrapped application payload is produced and
     * fits into {@code dataOut}, it is written directly into {@code dataOut} (advancing
     * {@code dataOut.position()}) and reported in {@link RecvResult#dataLength()}. If additional
     * payloads remain buffered (or did not fit into {@code dataOut}), {@link RecvResult#hasMoreData()}
     * is {@code true} and callers should drain them via {@link #pollRecv(int, ByteBuffer)}.
     *
     * @param streamId stream identifier
     * @param componentId 1-based component identifier
     * @param transport transport protocol of the receiving socket
     * @param from source socket address of the received packet
     * @param to local socket address that received the packet
     * @param packet direct input buffer containing the received wire bytes
     * @param dataOut optional writable direct output buffer for unwrapped application payload (may be {@code null})
     * @param nowNanos monotonic timestamp in nanoseconds ({@code >= 0})
     * @return receive outcome
     */
    public RecvResult handleRecv(int streamId, int componentId, TransportType transport,
            InetSocketAddress from, InetSocketAddress to,
            ByteBuffer packet, ByteBuffer dataOut, long nowNanos) {
        if (transport == null) {
            throw new IllegalArgumentException("transport must not be null");
        }
        Native.checkSocketAddress(from);
        Native.checkSocketAddress(to);
        Native.checkDirect(packet, "packet", false);
        Native.checkWritableDirect(dataOut, "dataOut", true);
        if (nowNanos < 0) {
            throw new IllegalArgumentException("nowNanos must be nonnegative");
        }
        int pktPos = packet.position();
        int pktLen = packet.remaining();
        int outPos = dataOut == null ? 0 : dataOut.position();
        int outLen = dataOut == null ? 0 : dataOut.remaining();
        int fromScope = Native.scopeId(from);
        int toScope = Native.scopeId(to);

        synchronized (lock) {
            boolean useCache = matchesCachedRecvAddrs(from, fromScope, to, toScope);
            RecvResult result = Native.streamHandleRecv(
                    pointer(), streamId, componentId, transport.code(),
                    useCache ? null : Native.addressBytes(from), useCache ? 0 : from.getPort(),
                    useCache ? 0 : fromScope,
                    useCache ? null : Native.addressBytes(to), useCache ? 0 : to.getPort(),
                    useCache ? 0 : toScope,
                    packet, pktPos, pktLen,
                    dataOut, outPos, outLen,
                    nowNanos);
            if (!useCache) {
                cachedRecvFrom = from;
                cachedRecvFromScope = fromScope;
                cachedRecvTo = to;
                cachedRecvToScope = toScope;
            }
            packet.position(pktPos + pktLen);
            if (dataOut != null && result.dataLength() > 0) {
                dataOut.position(outPos + result.dataLength());
            }
            return result;
        }
    }

    /**
     * Feeds one received UDP datagram or TCP stream chunk into a stream component without
     * allocating a {@link RecvResult}, populating the caller-owned {@link RecvOutcome}.
     *
     * <p>Reads {@code [packet.position(), packet.limit())} and advances {@code packet.position()}
     * to {@code packet.limit()} on success. When the unwrapped application payload is a contiguous
     * sub-slice of {@code packet} and no earlier payloads are queued for the stream (for example,
     * direct UDP or TURN ChannelData), {@link RecvOutcome#isInPlace()} is set to {@code true},
     * {@link RecvOutcome#dataOffset()} holds the absolute starting index inside {@code packet},
     * {@link RecvOutcome#dataLength()} holds the payload length, and {@code dataOut} is left
     * untouched. Otherwise, if a payload is produced and fits into {@code dataOut}, it is copied
     * into {@code dataOut} (advancing {@code dataOut.position()}), with
     * {@link RecvOutcome#isInPlace()} set to {@code false} and {@link RecvOutcome#dataOffset()}
     * set to the starting position written in {@code dataOut}.
     *
     * @param streamId stream identifier
     * @param componentId 1-based component identifier
     * @param transport transport protocol of the receiving socket
     * @param from source socket address of the received packet
     * @param to local socket address that received the packet
     * @param packet direct input buffer containing the received wire bytes
     * @param dataOut optional writable direct fallback buffer for non-in-place payloads (may be {@code null})
     * @param nowNanos monotonic timestamp in nanoseconds ({@code >= 0})
     * @param outcome reusable caller-owned outcome holder populated on success
     */
    public void handleRecv(int streamId, int componentId, TransportType transport,
            InetSocketAddress from, InetSocketAddress to,
            ByteBuffer packet, ByteBuffer dataOut, long nowNanos,
            RecvOutcome outcome) {
        if (transport == null) {
            throw new IllegalArgumentException("transport must not be null");
        }
        if (outcome == null) {
            throw new IllegalArgumentException("outcome must not be null");
        }
        Native.checkSocketAddress(from);
        Native.checkSocketAddress(to);
        Native.checkDirect(packet, "packet", false);
        Native.checkWritableDirect(dataOut, "dataOut", true);
        if (nowNanos < 0) {
            throw new IllegalArgumentException("nowNanos must be nonnegative");
        }
        int pktPos = packet.position();
        int pktLen = packet.remaining();
        int outPos = dataOut == null ? 0 : dataOut.position();
        int outLen = dataOut == null ? 0 : dataOut.remaining();
        int fromScope = Native.scopeId(from);
        int toScope = Native.scopeId(to);

        synchronized (lock) {
            boolean useCache = matchesCachedRecvAddrs(from, fromScope, to, toScope);
            long packed = Native.streamHandleRecvInPlace(
                    pointer(), streamId, componentId, transport.code(),
                    useCache ? null : Native.addressBytes(from), useCache ? 0 : from.getPort(),
                    useCache ? 0 : fromScope,
                    useCache ? null : Native.addressBytes(to), useCache ? 0 : to.getPort(),
                    useCache ? 0 : toScope,
                    packet, pktPos, pktLen,
                    dataOut, outPos, outLen,
                    nowNanos);
            if (!useCache) {
                cachedRecvFrom = from;
                cachedRecvFromScope = fromScope;
                cachedRecvTo = to;
                cachedRecvToScope = toScope;
            }
            int dataLen = (int) (packed & RECV_FIELD_MASK);
            int relOffset = (int) ((packed >>> 30) & RECV_FIELD_MASK);
            boolean handled = (packed & RECV_FLAG_HANDLED) != 0L;
            boolean more = (packed & RECV_FLAG_MORE) != 0L;
            boolean inPlace = (packed & RECV_FLAG_IN_PLACE) != 0L;

            packet.position(pktPos + pktLen);
            if (!inPlace && dataOut != null && dataLen > 0) {
                dataOut.position(outPos + dataLen);
            }
            int absOffset = dataLen == 0 ? 0 : (inPlace ? pktPos + relOffset : outPos);
            outcome.set(handled, more, inPlace, absOffset, dataLen);
        }
    }

    /**
     * Drains one buffered unwrapped application packet queued by {@link #handleRecv},
     * advancing {@code dataOut.position()} by {@link PendingPacket#length()} on success.
     * If {@code dataOut.remaining()} is too small, throws {@link IceException} with
     * {@link IceError#BUFFER_TOO_SHORT} and preserves the packet for retry.
     *
     * @param streamId stream identifier
     * @param dataOut writable direct output buffer
     * @return packet metadata, or {@code null} if no buffered packets remain
     * @throws IceException with {@link IceError#BUFFER_TOO_SHORT} if {@code dataOut.remaining()} is insufficient
     */
    public PendingPacket pollRecv(int streamId, ByteBuffer dataOut) {
        Native.checkWritableDirect(dataOut, "dataOut", false);
        int outPos = dataOut.position();
        int outLen = dataOut.remaining();
        synchronized (lock) {
            PendingPacket pkt = Native.streamPollRecv(pointer(), streamId, dataOut, outPos, outLen);
            if (pkt != null) {
                dataOut.position(outPos + pkt.length());
            }
            return pkt;
        }
    }

    /**
     * Encodes an outgoing application datagram (e.g. a QUIC packet) for the component's
     * selected candidate pair into {@code packetOut} (direct pass-through or TURN framing).
     *
     * <p>On success, advances {@code payload.position()} to {@code payload.limit()} and
     * advances {@code packetOut.position()} by {@link TransmitInfo#length()}.
     *
     * @param streamId stream identifier
     * @param componentId 1-based component identifier
     * @param payload direct input buffer containing application bytes to send
     * @param packetOut writable direct output buffer to receive wire bytes
     * @param nowNanos monotonic timestamp in nanoseconds ({@code >= 0})
     * @return transmit metadata describing the socket 5-tuple and written length
     * @throws IceException if no pair is selected ({@link IceError#RESOURCE_NOT_FOUND}) or
     *     {@code packetOut.remaining()} is too small ({@link IceError#BUFFER_TOO_SHORT})
     */
    public TransmitInfo sendData(int streamId, int componentId,
            ByteBuffer payload, ByteBuffer packetOut, long nowNanos) {
        Native.checkDirect(payload, "payload", false);
        Native.checkWritableDirect(packetOut, "packetOut", false);
        if (nowNanos < 0) {
            throw new IllegalArgumentException("nowNanos must be nonnegative");
        }
        int inPos = payload.position();
        int inLen = payload.remaining();
        int outPos = packetOut.position();
        int outLen = packetOut.remaining();
        synchronized (lock) {
            TransmitInfo info = Native.componentSendData(
                    pointer(), streamId, componentId,
                    payload, inPos, inLen,
                    packetOut, outPos, outLen,
                    nowNanos);
            payload.position(inPos + inLen);
            packetOut.position(outPos + info.length());
            return info;
        }
    }

    /**
     * Encodes an outgoing application datagram (e.g. a QUIC packet) for the component's
     * selected candidate pair into {@code packetOut} (direct pass-through or TURN framing),
     * reusing {@code route} to avoid per-packet {@link TransmitInfo} and
     * {@link InetSocketAddress} allocations while the selected 5-tuple remains unchanged.
     *
     * <p>On success, advances {@code payload.position()} to {@code payload.limit()}, advances
     * {@code packetOut.position()} by the returned wire byte count, and ensures {@code route}
     * reflects the exact stream, transport, source address, destination address, and byte length
     * for the written packet.
     *
     * @param streamId stream identifier
     * @param componentId 1-based component identifier
     * @param payload direct input buffer containing application bytes to send
     * @param packetOut writable direct output buffer to receive wire bytes
     * @param nowNanos monotonic timestamp in nanoseconds ({@code >= 0})
     * @param route reusable caller-owned route cache updated automatically on route changes
     * @return number of wire packet bytes written into {@code packetOut}
     * @throws IceException if no pair is selected ({@link IceError#RESOURCE_NOT_FOUND}) or
     *     {@code packetOut.remaining()} is too small ({@link IceError#BUFFER_TOO_SHORT})
     */
    public int sendData(int streamId, int componentId,
            ByteBuffer payload, ByteBuffer packetOut, long nowNanos,
            TransmitRoute route) {
        Native.checkDirect(payload, "payload", false);
        Native.checkWritableDirect(packetOut, "packetOut", false);
        if (nowNanos < 0) {
            throw new IllegalArgumentException("nowNanos must be nonnegative");
        }
        if (route == null) {
            throw new IllegalArgumentException("route must not be null");
        }
        int inPos = payload.position();
        int inLen = payload.remaining();
        int outPos = packetOut.position();
        int outLen = packetOut.remaining();
        synchronized (lock) {
            long expectedVersion = (route.agentId() == this.agentId) ? route.routeVersion() : 0L;
            int raw = Native.componentSendDataCached(
                    pointer(), streamId, componentId,
                    payload, inPos, inLen,
                    packetOut, outPos, outLen,
                    nowNanos, expectedVersion,
                    route.infoScratch, route.versionScratch);
            int written;
            if (raw >= 0) {
                written = raw;
                route.setLength(written);
            } else {
                written = ~raw;
                TransmitInfo info = route.infoScratch[0];
                route.infoScratch[0] = null;
                long newVersion = route.versionScratch[0];
                route.update(this.agentId, newVersion, info.streamId(),
                        info.transport(), info.from(), info.to(), written);
            }
            payload.position(inPos + inLen);
            packetOut.position(outPos + written);
            return written;
        }
    }
}
