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

import java.util.Objects;

/**
 * Outcome of feeding one received network packet into {@link IceAgent#handleRecv}.
 */
public final class RecvResult {
    private final boolean handledAsIce;
    private final boolean hasMoreData;
    private final int dataLength;

    /* Called from JNI. */
    RecvResult(boolean handledAsIce, boolean hasMoreData, int dataLength) {
        this.handledAsIce = handledAsIce;
        this.hasMoreData = hasMoreData;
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
     * Returns the number of unwrapped application payload bytes written directly into
     * {@code dataOut} during this call, or {@code 0} if none were written.
     *
     * @return application payload bytes written into {@code dataOut}
     */
    public int dataLength() {
        return dataLength;
    }

    @Override
    public boolean equals(Object other) {
        if (this == other) {
            return true;
        }
        if (!(other instanceof RecvResult)) {
            return false;
        }
        RecvResult that = (RecvResult) other;
        return handledAsIce == that.handledAsIce
                && hasMoreData == that.hasMoreData
                && dataLength == that.dataLength;
    }

    @Override
    public int hashCode() {
        return Objects.hash(handledAsIce, hasMoreData, dataLength);
    }

    @Override
    public String toString() {
        return "RecvResult[handledAsIce=" + handledAsIce + ", hasMoreData=" + hasMoreData
                + ", dataLength=" + dataLength + "]";
    }
}
