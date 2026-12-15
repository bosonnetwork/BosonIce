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
 * Reusable mutable outcome holder populated by
 * {@link IceAgent#handleRecv(int, int, TransportType, java.net.InetSocketAddress,
 * java.net.InetSocketAddress, java.nio.ByteBuffer, java.nio.ByteBuffer, long, RecvOutcome)}.
 *
 * <p>Instances avoid per-packet {@link RecvResult} allocations and support zero-copy in-place
 * unwrapping when the application payload is a contiguous slice of the caller's input
 * {@code packet} buffer (for example, direct UDP or TURN ChannelData packets). Instances are not
 * thread-safe and should be owned by the caller's I/O thread.
 */
public final class RecvOutcome {
    private boolean handledAsIce;
    private boolean hasMoreData;
    private boolean inPlace;
    private int dataOffset;
    private int dataLength;

    /** Creates an empty outcome holder. */
    public RecvOutcome() {
    }

    /** Clears all fields back to their initial empty state. */
    public void reset() {
        this.handledAsIce = false;
        this.hasMoreData = false;
        this.inPlace = false;
        this.dataOffset = 0;
        this.dataLength = 0;
    }

    void set(boolean handledAsIce, boolean hasMoreData, boolean inPlace, int dataOffset, int dataLength) {
        this.handledAsIce = handledAsIce;
        this.hasMoreData = hasMoreData;
        this.inPlace = inPlace;
        this.dataOffset = dataOffset;
        this.dataLength = dataLength;
    }

    /**
     * Returns whether the incoming packet was handled as STUN/TURN/ICE signaling.
     * When {@code true}, callers should invoke {@link IceAgent#poll(long)} and
     * {@link IceAgent#pollTransmit} promptly.
     *
     * @return {@code true} if ICE/STUN/TURN signaling state changed
     */
    public boolean handledAsIce() {
        return handledAsIce;
    }

    /**
     * Returns whether additional unwrapped application payloads remain buffered in the stream
     * and should be drained using {@link IceAgent#pollRecv}.
     *
     * @return {@code true} if more application packets are buffered
     */
    public boolean hasMoreData() {
        return hasMoreData;
    }

    /**
     * Returns whether the unwrapped application payload resides in-place within the caller's
     * input {@code packet} buffer rather than having been copied into {@code dataOut}.
     *
     * <p>When {@code true} and {@link #dataLength()} is positive, the payload bytes occupy
     * {@code [dataOffset(), dataOffset() + dataLength())} in the {@code packet} buffer passed to
     * {@code handleRecv}, and {@code dataOut} was not modified.
     *
     * @return {@code true} if payload bytes remain in-place inside the input {@code packet} buffer
     */
    public boolean isInPlace() {
        return inPlace;
    }

    /**
     * Returns the absolute buffer index where the unwrapped application payload begins.
     *
     * <p>When {@link #dataLength()} is positive and {@link #isInPlace()} is {@code true}, this is
     * an absolute position within the input {@code packet} buffer. When {@link #dataLength()} is
     * positive and {@link #isInPlace()} is {@code false}, this is the starting position written in
     * {@code dataOut}. When {@link #dataLength()} is {@code 0}, this returns {@code 0}.
     *
     * @return absolute starting index of the unwrapped payload bytes, or {@code 0} when empty
     */
    public int dataOffset() {
        return dataOffset;
    }

    /**
     * Returns the number of unwrapped application payload bytes available from this call, or
     * {@code 0} if none were produced.
     *
     * @return application payload byte length
     */
    public int dataLength() {
        return dataLength;
    }

    @Override
    public String toString() {
        return "RecvOutcome[handledAsIce=" + handledAsIce + ", hasMoreData=" + hasMoreData
                + ", inPlace=" + inPlace + ", dataOffset=" + dataOffset
                + ", dataLength=" + dataLength + "]";
    }
}
