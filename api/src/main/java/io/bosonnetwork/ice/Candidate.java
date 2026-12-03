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
 * Immutable RFC 8445 ICE candidate.
 */
public final class Candidate {
    private final int componentId;
    private final CandidateType type;
    private final TransportType transport;
    private final TcpType tcpType;
    private final long priority;
    private final InetSocketAddress address;
    private final InetSocketAddress baseAddress;
    private final InetSocketAddress relatedAddress;
    private final String foundation;

    /* Called from JNI. */
    Candidate(int componentId, int candidateType, int transport, int tcpType, long priority,
            InetSocketAddress address, InetSocketAddress baseAddress,
            InetSocketAddress relatedAddress, String foundation) {
        this.componentId = componentId;
        this.type = CandidateType.fromCode(candidateType);
        this.transport = TransportType.fromCode(transport);
        this.tcpType = TcpType.fromCode(tcpType);
        this.priority = priority;
        this.address = address;
        this.baseAddress = baseAddress != null ? baseAddress : address;
        this.relatedAddress = relatedAddress;
        this.foundation = foundation;
    }

    private Candidate(Builder builder) {
        this.componentId = builder.componentId;
        this.type = builder.type;
        this.transport = builder.transport;
        this.tcpType = builder.tcpType;
        this.priority = builder.priority;
        this.address = builder.address;
        this.baseAddress = builder.baseAddress != null ? builder.baseAddress : builder.address;
        this.relatedAddress = builder.relatedAddress;
        this.foundation = builder.foundation;
    }

    /**
     * Starts building a {@link Candidate}.
     *
     * @param componentId 1-based ICE component identifier (typically {@code 1})
     * @param type candidate type
     * @param transport transport protocol
     * @param foundation non-empty candidate foundation (1..32 ASCII ICE characters: {@code A-Z}, {@code a-z}, {@code 0-9}, {@code +}, {@code -})
     * @param address resolved candidate socket address
     * @return a new builder
     */
    public static Builder builder(int componentId, CandidateType type, TransportType transport,
            String foundation, InetSocketAddress address) {
        return new Builder(componentId, type, transport, foundation, address);
    }

    /**
     * Parses an SDP candidate attribute string (with or without leading {@code a=candidate:} or
     * {@code candidate:}) using {@code rice-proto}'s RFC 8445 parser.
     *
     * @param sdp the SDP candidate string
     * @return the parsed candidate
     * @throws IceException if parsing fails ({@link IceError#CANDIDATE_PARSE})
     */
    public static Candidate parseSdp(String sdp) {
        if (sdp == null || sdp.isEmpty()) {
            throw new IllegalArgumentException("sdp must not be null or empty");
        }
        String normalized = sdp;
        if (normalized.startsWith("candidate:")) {
            normalized = "a=" + normalized;
        } else if (!normalized.startsWith("a=candidate:")) {
            normalized = "a=candidate:" + normalized;
        }
        return Native.candidateParseSdp(normalized);
    }

    /**
     * Serializes this candidate to an SDP {@code a=candidate:...} attribute string.
     *
     * @return the formatted SDP candidate string
     */
    public String toSdpString() {
        return Native.candidateToSdp(
                componentId,
                type.code(),
                transport.code(),
                tcpType == null ? -1 : tcpType.code(),
                priority,
                Native.addressBytes(address),
                address.getPort(),
                Native.scopeId(address),
                Native.addressBytes(baseAddress),
                baseAddress.getPort(),
                Native.scopeId(baseAddress),
                relatedAddress == null ? null : Native.addressBytes(relatedAddress),
                relatedAddress == null ? 0 : relatedAddress.getPort(),
                relatedAddress == null ? 0 : Native.scopeId(relatedAddress),
                foundation);
    }

    /**
     * Returns the 1-based component identifier.
     *
     * @return the component identifier
     */
    public int componentId() {
        return componentId;
    }

    /**
     * Returns the candidate type.
     *
     * @return the candidate type
     */
    public CandidateType type() {
        return type;
    }

    /**
     * Returns the candidate transport protocol.
     *
     * @return the transport protocol
     */
    public TransportType transport() {
        return transport;
    }

    /**
     * Returns the TCP candidate role, or {@code null} for UDP candidates.
     *
     * @return the TCP role or {@code null}
     */
    public TcpType tcpType() {
        return tcpType;
    }

    /**
     * Returns the unsigned 32-bit candidate priority ({@code 0..0xFFFFFFFFL}).
     *
     * @return the candidate priority
     */
    public long priority() {
        return priority;
    }

    /**
     * Returns the candidate transport address.
     *
     * @return the candidate address
     */
    public InetSocketAddress address() {
        return address;
    }

    /**
     * Returns the local base address from which packets are sent for this candidate.
     *
     * @return the base address
     */
    public InetSocketAddress baseAddress() {
        return baseAddress;
    }

    /**
     * Returns the optional related address (e.g. local base for reflexive/relayed candidates), or {@code null}.
     *
     * @return the related address or {@code null}
     */
    public InetSocketAddress relatedAddress() {
        return relatedAddress;
    }

    /**
     * Returns the candidate foundation string.
     *
     * @return the foundation
     */
    public String foundation() {
        return foundation;
    }

    @Override
    public boolean equals(Object other) {
        if (this == other) {
            return true;
        }
        if (!(other instanceof Candidate)) {
            return false;
        }
        Candidate that = (Candidate) other;
        return componentId == that.componentId
                && type == that.type
                && transport == that.transport
                && tcpType == that.tcpType
                && priority == that.priority
                && address.equals(that.address)
                && baseAddress.equals(that.baseAddress)
                && Objects.equals(relatedAddress, that.relatedAddress)
                && foundation.equals(that.foundation);
    }

    @Override
    public int hashCode() {
        return Objects.hash(componentId, type, transport, tcpType, priority,
                address, baseAddress, relatedAddress, foundation);
    }

    @Override
    public String toString() {
        return "Candidate[component=" + componentId + ", type=" + type + ", transport=" + transport
                + ", priority=" + priority + ", address=" + address + ", foundation=" + foundation + "]";
    }

    /** Builder for immutable {@link Candidate} instances. */
    public static final class Builder {
        private final int componentId;
        private final CandidateType type;
        private final TransportType transport;
        private final String foundation;
        private final InetSocketAddress address;
        private long priority;
        private InetSocketAddress baseAddress;
        private InetSocketAddress relatedAddress;
        private TcpType tcpType;

        private Builder(int componentId, CandidateType type, TransportType transport,
                String foundation, InetSocketAddress address) {
            if (componentId <= 0) {
                throw new IllegalArgumentException("componentId must be positive");
            }
            if (type == null) {
                throw new IllegalArgumentException("type must not be null");
            }
            if (transport == null) {
                throw new IllegalArgumentException("transport must not be null");
            }
            if (foundation == null || foundation.isEmpty() || foundation.length() > 32) {
                throw new IllegalArgumentException("foundation must be 1..32 ASCII ICE characters");
            }
            for (int i = 0; i < foundation.length(); i++) {
                char c = foundation.charAt(i);
                boolean ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
                        || (c >= '0' && c <= '9') || c == '+' || c == '/';
                if (!ok) {
                    throw new IllegalArgumentException("foundation contains invalid ICE character: " + c);
                }
            }
            if (address == null || address.isUnresolved()) {
                throw new IllegalArgumentException("address must be non-null and resolved");
            }
            this.componentId = componentId;
            this.type = type;
            this.transport = transport;
            this.foundation = foundation;
            this.address = address;
        }

        /**
         * Sets the unsigned 32-bit candidate priority ({@code 0..0xFFFFFFFFL}).
         *
         * @param priority unsigned 32-bit priority
         * @return this builder
         */
        public Builder priority(long priority) {
            if (priority < 0 || priority > 0xFFFFFFFFL) {
                throw new IllegalArgumentException("priority must be in 0..0xFFFFFFFFL");
            }
            this.priority = priority;
            return this;
        }

        /**
         * Sets the base socket address.
         *
         * @param baseAddress resolved base address
         * @return this builder
         */
        public Builder baseAddress(InetSocketAddress baseAddress) {
            if (baseAddress != null && baseAddress.isUnresolved()) {
                throw new IllegalArgumentException("baseAddress must be resolved");
            }
            this.baseAddress = baseAddress;
            return this;
        }

        /**
         * Sets the optional related socket address.
         *
         * @param relatedAddress resolved related address, or {@code null}
         * @return this builder
         */
        public Builder relatedAddress(InetSocketAddress relatedAddress) {
            if (relatedAddress != null && relatedAddress.isUnresolved()) {
                throw new IllegalArgumentException("relatedAddress must be resolved");
            }
            this.relatedAddress = relatedAddress;
            return this;
        }

        /**
         * Sets the RFC 6544 TCP candidate role.
         *
         * @param tcpType the TCP role, or {@code null}
         * @return this builder
         */
        public Builder tcpType(TcpType tcpType) {
            this.tcpType = tcpType;
            return this;
        }

        /**
         * Builds the immutable {@link Candidate}.
         *
         * @return the built candidate
         */
        public Candidate build() {
            return new Candidate(this);
        }
    }
}
