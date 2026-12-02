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

/** RFC 6544 TCP candidate role. */
public enum TcpType {
    /** Candidate initiates an outgoing TCP connection. */
    ACTIVE(0),
    /** Candidate listens for an incoming TCP connection. */
    PASSIVE(1),
    /** Candidate supports simultaneous-open TCP connection establishment. */
    SO(2);

    private final int code;

    TcpType(int code) {
        this.code = code;
    }

    int code() {
        return code;
    }

    static TcpType fromCode(int code) {
        switch (code) {
            case -1:
                return null;
            case 0:
                return ACTIVE;
            case 1:
                return PASSIVE;
            case 2:
                return SO;
            default:
                throw new IllegalArgumentException("Unknown TcpType code: " + code);
        }
    }
}
