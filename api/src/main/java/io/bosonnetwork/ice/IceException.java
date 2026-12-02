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
 * An ICE, STUN, or TURN operation failure mapped from native {@code rice-proto} error codes.
 */
public final class IceException extends RuntimeException {
    private static final long serialVersionUID = 1L;

    /** @serial The mapped native error code. */
    private final IceError error;

    /** @serial Required buffer capacity in bytes for {@link IceError#BUFFER_TOO_SHORT}, or 0. */
    private final int requiredCapacity;

    /**
     * Creates an exception from a native error code and optional required buffer size.
     *
     * @param code the native error code
     * @param requiredCapacity required output capacity in bytes when {@code error == BUFFER_TOO_SHORT}, otherwise 0
     */
    public IceException(int code, int requiredCapacity) {
        super(formatMessage(code, requiredCapacity));
        this.error = IceError.fromCode(code);
        this.requiredCapacity = requiredCapacity;
    }

    /**
     * Creates an exception from a native error code.
     *
     * @param code the native error code
     */
    public IceException(int code) {
        this(code, 0);
    }

    private static String formatMessage(int code, int requiredCapacity) {
        IceError mapped = IceError.fromCode(code);
        if (mapped == IceError.BUFFER_TOO_SHORT && requiredCapacity > 0) {
            return "boson-ice: " + mapped + " (" + code + ", required=" + requiredCapacity + ")";
        }
        return "boson-ice: " + mapped + " (" + code + ")";
    }

    /**
     * Returns the mapped native error enum.
     *
     * @return the mapped native error
     */
    public IceError error() {
        return error;
    }

    /**
     * Returns the required output buffer capacity in bytes when {@link #error()} is
     * {@link IceError#BUFFER_TOO_SHORT}, or {@code 0} when not applicable.
     *
     * @return required capacity in bytes, or {@code 0}
     */
    public int requiredCapacity() {
        return requiredCapacity;
    }
}
