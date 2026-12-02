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

/** Type of an ICE candidate as defined by RFC 8445. */
public enum CandidateType {
    /** Candidate bound to a local network interface. */
    HOST(0),
    /** Candidate discovered via a STUN or TURN server. */
    SERVER_REFLEXIVE(1),
    /** Candidate discovered dynamically from an incoming connectivity check. */
    PEER_REFLEXIVE(2),
    /** Candidate allocated on a TURN relay server. */
    RELAYED(3);

    private final int code;

    CandidateType(int code) {
        this.code = code;
    }

    int code() {
        return code;
    }

    static CandidateType fromCode(int code) {
        switch (code) {
            case 0:
                return HOST;
            case 1:
                return SERVER_REFLEXIVE;
            case 2:
                return PEER_REFLEXIVE;
            case 3:
                return RELAYED;
            default:
                throw new IllegalArgumentException("Unknown CandidateType code: " + code);
        }
    }
}
