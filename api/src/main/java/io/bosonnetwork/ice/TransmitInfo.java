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
import java.util.Objects;

/**
 * Metadata describing an outgoing packet written into a caller's direct {@link java.nio.ByteBuffer}
 * by {@link IceAgent#pollTransmit} or {@link IceAgent#sendData}.
 */
public final class TransmitInfo {
    private final int streamId;
    private final TransportType transport;
    private final InetSocketAddress from;
    private final InetSocketAddress to;
    private final int length;

    /* Called from JNI. */
    TransmitInfo(int streamId, int transport, InetSocketAddress from, InetSocketAddress to, int length) {
        this.streamId = streamId;
        this.transport = TransportType.fromCode(transport);
        this.from = from;
        this.to = to;
        this.length = length;
    }

    /**
     * Returns the stream identifier associated with the outgoing packet.
     *
     * @return the stream identifier
     */
    public int streamId() {
        return streamId;
    }

    /**
     * Returns the transport protocol on which to send the packet.
     *
     * @return the transport protocol
     */
    public TransportType transport() {
        return transport;
    }

    /**
     * Returns the local socket address from which the packet must be sent.
     *
     * @return the source socket address
     */
    public InetSocketAddress from() {
        return from;
    }

    /**
     * Returns the destination socket address to which the packet must be sent.
     *
     * @return the destination socket address
     */
    public InetSocketAddress to() {
        return to;
    }

    /**
     * Returns the number of packet bytes written into the caller's output buffer.
     *
     * @return byte length written
     */
    public int length() {
        return length;
    }

    @Override
    public boolean equals(Object other) {
        if (this == other) {
            return true;
        }
        if (!(other instanceof TransmitInfo)) {
            return false;
        }
        TransmitInfo that = (TransmitInfo) other;
        return streamId == that.streamId
                && transport == that.transport
                && length == that.length
                && Objects.equals(from, that.from)
                && Objects.equals(to, that.to);
    }

    @Override
    public int hashCode() {
        return Objects.hash(streamId, transport, from, to, length);
    }

    @Override
    public String toString() {
        return "TransmitInfo[stream=" + streamId + ", " + transport + " " + from + " -> " + to
                + ", len=" + length + "]";
    }
}
