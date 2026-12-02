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

/**
 * Immutable configuration for constructing an {@link IceAgent}.
 */
public final class IceConfig {
    private final boolean controlling;
    private final boolean trickleIce;
    private final boolean hasTimingAdvance;
    private final long timingAdvanceNanos;
    private final boolean hasRetransmits;
    private final long rtoInitialNanos;
    private final long rtoMaxNanos;
    private final int rtoRetransmits;
    private final long rtoFinalTimeoutNanos;

    private IceConfig(Builder builder) {
        this.controlling = builder.controlling;
        this.trickleIce = builder.trickleIce;
        this.hasTimingAdvance = builder.hasTimingAdvance;
        this.timingAdvanceNanos = builder.timingAdvanceNanos;
        this.hasRetransmits = builder.hasRetransmits;
        this.rtoInitialNanos = builder.rtoInitialNanos;
        this.rtoMaxNanos = builder.rtoMaxNanos;
        this.rtoRetransmits = builder.rtoRetransmits;
        this.rtoFinalTimeoutNanos = builder.rtoFinalTimeoutNanos;
    }

    /**
     * Creates a new {@link Builder} with RFC 8445 defaults (controlled, non-trickle, 50 ms Ta).
     *
     * @return a new builder
     */
    public static Builder builder() {
        return new Builder();
    }

    /**
     * Returns whether the agent starts in the ICE controlling role.
     *
     * @return {@code true} if initially controlling
     */
    public boolean controlling() {
        return controlling;
    }

    /**
     * Returns whether RFC 8838 trickle ICE is enabled.
     *
     * @return {@code true} if trickle ICE is enabled
     */
    public boolean trickleIce() {
        return trickleIce;
    }

    boolean hasTimingAdvance() {
        return hasTimingAdvance;
    }

    /**
     * Returns the configured pacing interval (Ta) in nanoseconds, or {@code -1} if using default.
     *
     * @return timing advance in nanoseconds, or {@code -1}
     */
    public long timingAdvanceNanos() {
        return hasTimingAdvance ? timingAdvanceNanos : -1L;
    }

    boolean hasRetransmits() {
        return hasRetransmits;
    }

    long rtoInitialNanos() {
        return rtoInitialNanos;
    }

    long rtoMaxNanos() {
        return rtoMaxNanos;
    }

    int rtoRetransmits() {
        return rtoRetransmits;
    }

    long rtoFinalTimeoutNanos() {
        return rtoFinalTimeoutNanos;
    }

    /** Builder for immutable {@link IceConfig} instances. */
    public static final class Builder {
        private boolean controlling;
        private boolean trickleIce;
        private boolean hasTimingAdvance;
        private long timingAdvanceNanos;
        private boolean hasRetransmits;
        private long rtoInitialNanos;
        private long rtoMaxNanos;
        private int rtoRetransmits;
        private long rtoFinalTimeoutNanos;

        private Builder() {
        }

        /**
         * Sets the initial ICE controlling role (the role may flip during tie-breaking).
         *
         * @param controlling {@code true} for controlling (typically offerer), {@code false} for controlled
         * @return this builder
         */
        public Builder controlling(boolean controlling) {
            this.controlling = controlling;
            return this;
        }

        /**
         * Enables or disables RFC 8838 trickle ICE candidate provisioning.
         *
         * @param trickleIce {@code true} to allow incremental candidate arrival
         * @return this builder
         */
        public Builder trickleIce(boolean trickleIce) {
            this.trickleIce = trickleIce;
            return this;
        }

        /**
         * Sets the minimum interval (Ta) between consecutive STUN check transmissions.
         *
         * @param timingAdvanceNanos pacing interval in nanoseconds (nonnegative)
         * @return this builder
         * @throws IllegalArgumentException if {@code timingAdvanceNanos < 0}
         */
        public Builder timingAdvanceNanos(long timingAdvanceNanos) {
            if (timingAdvanceNanos < 0) {
                throw new IllegalArgumentException("timingAdvanceNanos must be nonnegative");
            }
            this.hasTimingAdvance = true;
            this.timingAdvanceNanos = timingAdvanceNanos;
            return this;
        }

        /**
         * Configures default STUN request retransmission timeouts.
         *
         * @param initialNanos initial RTO in nanoseconds
         * @param maxNanos maximum RTO cap in nanoseconds
         * @param retransmits total number of transmissions
         * @param finalTimeoutNanos wait duration after final transmission in nanoseconds
         * @return this builder
         * @throws IllegalArgumentException if any argument is negative
         */
        public Builder requestRetransmits(long initialNanos, long maxNanos,
                int retransmits, long finalTimeoutNanos) {
            if (initialNanos < 0 || maxNanos < 0 || retransmits < 0 || finalTimeoutNanos < 0) {
                throw new IllegalArgumentException("retransmit parameters must be nonnegative");
            }
            this.hasRetransmits = true;
            this.rtoInitialNanos = initialNanos;
            this.rtoMaxNanos = maxNanos;
            this.rtoRetransmits = retransmits;
            this.rtoFinalTimeoutNanos = finalTimeoutNanos;
            return this;
        }

        /**
         * Builds the immutable {@link IceConfig}.
         *
         * @return the built configuration
         */
        public IceConfig build() {
            return new IceConfig(this);
        }
    }
}
