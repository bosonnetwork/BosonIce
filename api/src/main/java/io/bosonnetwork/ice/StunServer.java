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
 * STUN server endpoint supplied to {@link IceAgent#gatherCandidates}.
 */
public final class StunServer {
    private final TransportType transport;
    private final InetSocketAddress address;

    /**
     * Creates a STUN server descriptor.
     *
     * @param transport the transport used to contact the STUN server
     * @param address the resolved STUN server socket address
     * @throws IllegalArgumentException if {@code transport} is null or {@code address} is null or unresolved
     */
    public StunServer(TransportType transport, InetSocketAddress address) {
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
     * Convenience factory for a UDP STUN server.
     *
     * @param address the resolved STUN server address
     * @return a UDP STUN server descriptor
     */
    public static StunServer udp(InetSocketAddress address) {
        return new StunServer(TransportType.UDP, address);
    }

    /**
     * Returns the transport protocol used to reach the STUN server.
     *
     * @return the transport protocol
     */
    public TransportType transport() {
        return transport;
    }

    /**
     * Returns the resolved STUN server socket address.
     *
     * @return the server address
     */
    public InetSocketAddress address() {
        return address;
    }

    @Override
    public boolean equals(Object other) {
        if (this == other) {
            return true;
        }
        if (!(other instanceof StunServer)) {
            return false;
        }
        StunServer that = (StunServer) other;
        return transport == that.transport && address.equals(that.address);
    }

    @Override
    public int hashCode() {
        return Objects.hash(transport, address);
    }

    @Override
    public String toString() {
        return "StunServer[" + transport + " " + address + "]";
    }
}
