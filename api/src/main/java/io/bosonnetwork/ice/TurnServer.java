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
 * TURN server configuration and local socket binding supplied to {@link IceAgent#gatherCandidates}.
 *
 * <p>For UDP TURN ({@code clientTransport == TransportType.UDP}), {@link #localAddress()} must be
 * a bound local UDP socket distinct from any entry in the host {@link LocalSocket} list. For TCP
 * TURN ({@code clientTransport == TransportType.TCP}), {@link #localAddress()} specifies the local
 * interface IP (port may be {@code 0}); {@code rice-proto} will emit a
 * {@link PollEventType#ALLOCATE_SOCKET} event requesting an outbound TCP connection to
 * {@link #serverAddress()}.
 */
public final class TurnServer {
    private final TransportType clientTransport;
    private final TransportType allocationTransport;
    private final InetSocketAddress localAddress;
    private final InetSocketAddress serverAddress;
    private final String username;
    private final String password;
    private final boolean ipv4;
    private final boolean ipv6;

    private TurnServer(Builder builder) {
        this.clientTransport = builder.clientTransport;
        this.allocationTransport = builder.allocationTransport;
        this.localAddress = builder.localAddress;
        this.serverAddress = builder.serverAddress;
        this.username = builder.username;
        this.password = builder.password;
        this.ipv4 = builder.ipv4;
        this.ipv6 = builder.ipv6;
    }

    /**
     * Starts building a TURN server configuration.
     *
     * @param clientTransport transport between the client and the TURN server (UDP or TCP)
     * @param localAddress local socket address (distinct UDP socket for UDP TURN, or local interface IP for TCP TURN)
     * @param serverAddress resolved TURN server socket address
     * @param username TURN long-term credential username
     * @param password TURN long-term credential password
     * @return a new builder
     */
    public static Builder builder(TransportType clientTransport, InetSocketAddress localAddress,
            InetSocketAddress serverAddress, String username, String password) {
        return new Builder(clientTransport, localAddress, serverAddress, username, password);
    }

    /**
     * Returns the transport protocol between the local client and the TURN server.
     *
     * @return the client-to-TURN transport
     */
    public TransportType clientTransport() {
        return clientTransport;
    }

    /**
     * Returns the transport protocol requested for the relayed allocation on the TURN server.
     *
     * @return the relayed allocation transport (defaults to {@link TransportType#UDP})
     */
    public TransportType allocationTransport() {
        return allocationTransport;
    }

    /**
     * Returns the local socket address associated with this TURN allocation.
     *
     * @return the local socket address
     */
    public InetSocketAddress localAddress() {
        return localAddress;
    }

    /**
     * Returns the resolved TURN server socket address.
     *
     * @return the server address
     */
    public InetSocketAddress serverAddress() {
        return serverAddress;
    }

    /**
     * Returns the TURN credential username.
     *
     * @return the username
     */
    public String username() {
        return username;
    }

    /**
     * Returns the TURN credential password.
     *
     * @return the password
     */
    public String password() {
        return password;
    }

    /**
     * Returns whether an IPv4 relayed address is requested.
     *
     * @return {@code true} if IPv4 allocation is requested
     */
    public boolean ipv4() {
        return ipv4;
    }

    /**
     * Returns whether an IPv6 relayed address is requested.
     *
     * @return {@code true} if IPv6 allocation is requested
     */
    public boolean ipv6() {
        return ipv6;
    }

    @Override
    public boolean equals(Object other) {
        if (this == other) {
            return true;
        }
        if (!(other instanceof TurnServer)) {
            return false;
        }
        TurnServer that = (TurnServer) other;
        return clientTransport == that.clientTransport
                && allocationTransport == that.allocationTransport
                && ipv4 == that.ipv4
                && ipv6 == that.ipv6
                && localAddress.equals(that.localAddress)
                && serverAddress.equals(that.serverAddress)
                && username.equals(that.username)
                && password.equals(that.password);
    }

    @Override
    public int hashCode() {
        return Objects.hash(clientTransport, allocationTransport, localAddress, serverAddress,
                username, password, ipv4, ipv6);
    }

    @Override
    public String toString() {
        return "TurnServer[" + clientTransport + " " + localAddress + " -> " + serverAddress + "]";
    }

    /** Builder for immutable {@link TurnServer} instances. */
    public static final class Builder {
        private final TransportType clientTransport;
        private final InetSocketAddress localAddress;
        private final InetSocketAddress serverAddress;
        private final String username;
        private final String password;
        private TransportType allocationTransport = TransportType.UDP;
        private boolean ipv4 = true;
        private boolean ipv6 = false;

        private Builder(TransportType clientTransport, InetSocketAddress localAddress,
                InetSocketAddress serverAddress, String username, String password) {
            if (clientTransport == null) {
                throw new IllegalArgumentException("clientTransport must not be null");
            }
            if (localAddress == null || localAddress.isUnresolved()) {
                throw new IllegalArgumentException("localAddress must be non-null and resolved");
            }
            if (serverAddress == null || serverAddress.isUnresolved()) {
                throw new IllegalArgumentException("serverAddress must be non-null and resolved");
            }
            if (username == null) {
                throw new IllegalArgumentException("username must not be null");
            }
            if (password == null) {
                throw new IllegalArgumentException("password must not be null");
            }
            this.clientTransport = clientTransport;
            this.localAddress = localAddress;
            this.serverAddress = serverAddress;
            this.username = username;
            this.password = password;
        }

        /**
         * Sets the relayed allocation transport requested from the TURN server.
         *
         * @param allocationTransport the relayed transport (defaults to {@link TransportType#UDP})
         * @return this builder
         */
        public Builder allocationTransport(TransportType allocationTransport) {
            if (allocationTransport == null) {
                throw new IllegalArgumentException("allocationTransport must not be null");
            }
            this.allocationTransport = allocationTransport;
            return this;
        }

        /**
         * Enables or disables requesting an IPv4 relayed address (default {@code true}).
         *
         * @param ipv4 whether to request IPv4
         * @return this builder
         */
        public Builder ipv4(boolean ipv4) {
            this.ipv4 = ipv4;
            return this;
        }

        /**
         * Enables or disables requesting an IPv6 relayed address (default {@code false}).
         *
         * @param ipv6 whether to request IPv6
         * @return this builder
         */
        public Builder ipv6(boolean ipv6) {
            this.ipv6 = ipv6;
            return this;
        }

        /**
         * Builds the immutable {@link TurnServer} configuration.
         *
         * @return the built TURN server configuration
         * @throws IllegalArgumentException if both {@code ipv4} and {@code ipv6} are {@code false}
         */
        public TurnServer build() {
            if (!ipv4 && !ipv6) {
                throw new IllegalArgumentException("At least one of ipv4 or ipv6 must be enabled");
            }
            return new TurnServer(this);
        }
    }
}
