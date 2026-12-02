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
 * Metadata for one buffered unwrapped application packet drained by {@link IceAgent#pollRecv}.
 */
public final class PendingPacket {
    private final int componentId;
    private final int length;

    /* Called from JNI. */
    PendingPacket(int componentId, int length) {
        this.componentId = componentId;
        this.length = length;
    }

    /**
     * Returns the 1-based component identifier that received the packet.
     *
     * @return the component identifier
     */
    public int componentId() {
        return componentId;
    }

    /**
     * Returns the number of payload bytes written into the caller's output buffer.
     *
     * @return payload length in bytes
     */
    public int length() {
        return length;
    }

    @Override
    public boolean equals(Object other) {
        if (this == other) {
            return true;
        }
        if (!(other instanceof PendingPacket)) {
            return false;
        }
        PendingPacket that = (PendingPacket) other;
        return componentId == that.componentId && length == that.length;
    }

    @Override
    public int hashCode() {
        return Objects.hash(componentId, length);
    }

    @Override
    public String toString() {
        return "PendingPacket[component=" + componentId + ", length=" + length + "]";
    }
}
