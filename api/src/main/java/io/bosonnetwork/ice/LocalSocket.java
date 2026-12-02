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
 * Local bound socket endpoint supplied to {@link IceAgent#gatherCandidates}.
 */
public final class LocalSocket {
    private final TransportType transport;
    private final InetSocketAddress address;

    /**
     * Creates a local socket specification.
     *
     * @param transport the socket transport protocol
     * @param address the resolved local socket address
     * @throws IllegalArgumentException if {@code transport} is null or {@code address} is null or unresolved
     */
    public LocalSocket(TransportType transport, InetSocketAddress address) {
        if (transport == null) {
            throw new IllegalArgumentException("transport must not be null");
        }
        if (address == null || address.isUnresolved()) {
            throw new IllegalArgumentException("address must be non-null and resolved");
        }
        this.transport = transport;
        this.address = address;
    }

    /**
     * Convenience factory for a UDP local socket.
     *
     * @param address the resolved bound UDP socket address
     * @return a UDP local socket descriptor
     */
    public static LocalSocket udp(InetSocketAddress address) {
        return new LocalSocket(TransportType.UDP, address);
    }

    /**
     * Returns the socket transport protocol.
     *
     * @return the transport protocol
     */
    public TransportType transport() {
        return transport;
    }

    /**
     * Returns the resolved local socket address.
     *
     * @return the local socket address
     */
    public InetSocketAddress address() {
        return address;
    }

    @Override
    public boolean equals(Object other) {
        if (this == other) {
            return true;
        }
        if (!(other instanceof LocalSocket)) {
            return false;
        }
        LocalSocket that = (LocalSocket) other;
        return transport == that.transport && address.equals(that.address);
    }

    @Override
    public int hashCode() {
        return Objects.hash(transport, address);
    }

    @Override
    public String toString() {
        return "LocalSocket[" + transport + " " + address + "]";
    }
}
