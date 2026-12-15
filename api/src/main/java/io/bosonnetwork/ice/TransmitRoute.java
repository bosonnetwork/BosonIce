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

/**
 * Reusable cached route holder for
 * {@link IceAgent#sendData(int, int, java.nio.ByteBuffer, java.nio.ByteBuffer, long, TransmitRoute)}.
 *
 * <p>On steady-state traffic where the selected ICE candidate pair (transport, source socket, and
 * destination socket) does not change, {@code IceAgent} updates only {@link #length()} without
 * allocating {@link TransmitInfo} or {@link InetSocketAddress} instances across JNI. Whenever the
 * underlying selected route changes (or when this holder is fresh, reset, or moved to another
 * {@link IceAgent}), the route metadata is refreshed automatically on that packet.
 *
 * <p>Instances are not thread-safe and should be owned by the caller's I/O thread.
 */
public final class TransmitRoute {
    private long agentId;
    private long routeVersion;
    private int streamId = -1;
    private TransportType transport;
    private InetSocketAddress from;
    private InetSocketAddress to;
    private int length;

    final TransmitInfo[] infoScratch = new TransmitInfo[1];
    final long[] versionScratch = new long[1];

    /** Creates an empty route holder. */
    public TransmitRoute() {
    }

    /** Clears any cached route state so the next send refreshes route metadata from native code. */
    public void reset() {
        this.agentId = 0L;
        this.routeVersion = 0L;
        this.streamId = -1;
        this.transport = null;
        this.from = null;
        this.to = null;
        this.length = 0;
        this.infoScratch[0] = null;
        this.versionScratch[0] = 0L;
    }

    long agentId() {
        return agentId;
    }

    long routeVersion() {
        return routeVersion;
    }

    void setLength(int length) {
        this.length = length;
    }

    void update(long agentId, long routeVersion, int streamId, TransportType transport,
            InetSocketAddress from, InetSocketAddress to, int length) {
        this.agentId = agentId;
        this.routeVersion = routeVersion;
        this.streamId = streamId;
        this.transport = transport;
        this.from = from;
        this.to = to;
        this.length = length;
    }

    /**
     * Returns whether this holder currently carries a populated route from a previous send.
     *
     * @return {@code true} if transport, source, and destination addresses are populated
     */
    public boolean hasRoute() {
        return routeVersion != 0L && transport != null && from != null && to != null;
    }

    /**
     * Returns the stream identifier associated with the last outgoing packet, or {@code -1} if unset.
     *
     * @return the stream identifier
     */
    public int streamId() {
        return streamId;
    }

    /**
     * Returns the transport protocol on which to send the packet, or {@code null} if unset.
     *
     * @return the transport protocol
     */
    public TransportType transport() {
        return transport;
    }

    /**
     * Returns the local socket address from which the packet must be sent, or {@code null} if unset.
     *
     * @return the source socket address
     */
    public InetSocketAddress from() {
        return from;
    }

    /**
     * Returns the destination socket address to which the packet must be sent, or {@code null} if unset.
     *
     * @return the destination socket address
     */
    public InetSocketAddress to() {
        return to;
    }

    /**
     * Returns the number of packet bytes written into the output buffer by the last send call.
     *
     * @return byte length written
     */
    public int length() {
        return length;
    }

    @Override
    public String toString() {
        return "TransmitRoute[stream=" + streamId + ", " + transport + " " + from + " -> " + to
                + ", len=" + length + "]";
    }
}
