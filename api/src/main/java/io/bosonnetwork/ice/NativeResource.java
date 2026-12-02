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
 * Owns a native allocation. All native calls and disposal share a monitor. Close owners
 * explicitly; further native operations on a disposed owner throw {@link IllegalStateException}.
 */
abstract class NativeResource implements AutoCloseable {
    final Object lock = new Object();
    private long handle;

    NativeResource(long handle) {
        if (handle == 0) {
            throw new IllegalStateException("Could not create native resource");
        }
        this.handle = handle;
    }

    final long pointer() {
        if (handle == 0) {
            throw new IllegalStateException("Native resource is closed");
        }
        return handle;
    }

    /**
     * Returns whether native memory has been released. This is distinct from the ICE
     * protocol closed state triggered by {@link IceAgent#initiateClose(long)}.
     *
     * @return {@code true} if native memory has been freed
     */
    public final boolean isDisposed() {
        synchronized (lock) {
            return handle == 0;
        }
    }

    /**
     * Idempotently frees the native allocation. This does not send TURN deallocation
     * messages; call {@link IceAgent#initiateClose(long)} and drain {@code poll}/{@code pollTransmit}
     * first when graceful TURN teardown is desired.
     */
    @Override
    public final void close() {
        synchronized (lock) {
            if (handle != 0) {
                Native.free(handle);
                handle = 0;
            }
        }
    }
}
