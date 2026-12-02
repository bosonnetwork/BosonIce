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

/** Error codes mapped from {@code rice-proto} and native buffer/argument checks. */
public enum IceError {
    /** Unspecified native failure. */
    FAILED(-1),
    /** Resource already exists. */
    ALREADY_EXISTS(-2),
    /** Operation is already in progress. */
    ALREADY_IN_PROGRESS(-3),
    /** Operation is not in progress. */
    NOT_IN_PROGRESS(-4),
    /** Requested stream, component, selected pair, or TURN allocation was not found. */
    RESOURCE_NOT_FOUND(-5),
    /** Malformed input data. */
    MALFORMED(-6),
    /** Data does not belong to this implementation. */
    WRONG_IMPLEMENTATION(-7),
    /** Underlying connection has been closed. */
    CONNECTION_CLOSED(-8),
    /** STUN message parsing failed. */
    STUN_PARSE(-9),
    /** STUN message serialization failed. */
    STUN_WRITE(-10),
    /** Candidate SDP attribute parsing failed. */
    CANDIDATE_PARSE(-11),
    /** Incoming data violated protocol rules. */
    PROTOCOL_VIOLATION(-12),
    /** Caller output buffer is too small; inspect {@link IceException#requiredCapacity()}. */
    BUFFER_TOO_SHORT(-13),
    /** Invalid argument passed to native code. */
    INVALID_ARGUMENT(-14),
    /** Unrecognized native error code. */
    UNKNOWN(Integer.MIN_VALUE);

    private final int code;

    IceError(int code) {
        this.code = code;
    }

    /**
     * Returns the native error code associated with this enum value.
     *
     * @return the numeric native error code
     */
    public int code() {
        return code;
    }

    /**
     * Maps a native error code to an {@link IceError}.
     *
     * @param code the numeric native error code
     * @return the matching error constant, or {@link #UNKNOWN}
     */
    public static IceError fromCode(int code) {
        for (IceError value : values()) {
            if (value.code == code) {
                return value;
            }
        }
        return UNKNOWN;
    }
}
