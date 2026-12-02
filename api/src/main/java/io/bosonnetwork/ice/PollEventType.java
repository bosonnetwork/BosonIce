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

/** Event kind produced by {@link IceAgent#poll(long)}. */
public enum PollEventType {
    /** No immediate action; wait until {@link PollEvent#waitUntilNanos()} or external I/O. */
    WAIT_UNTIL(0),
    /** Request to open a socket for the 5-tuple in {@link PollEvent#transport()}, {@link PollEvent#from()}, and {@link PollEvent#to()}. */
    ALLOCATE_SOCKET(1),
    /** Notification that the 5-tuple socket is no longer referenced and may be closed. */
    REMOVE_SOCKET(2),
    /** A local candidate was gathered and registered on the stream. */
    GATHERED_CANDIDATE(3),
    /** Candidate gathering completed for a stream component. */
    GATHERING_COMPLETE(4),
    /** A component transitioned to a new {@link ComponentState}. */
    COMPONENT_STATE_CHANGE(5),
    /** A candidate pair was selected and activated for a stream component. */
    SELECTED_PAIR(6),
    /** The agent has finished closing and will make no further progress. */
    CLOSED(7);

    private final int code;

    PollEventType(int code) {
        this.code = code;
    }

    int code() {
        return code;
    }

    static PollEventType fromCode(int code) {
        switch (code) {
            case 0:
                return WAIT_UNTIL;
            case 1:
                return ALLOCATE_SOCKET;
            case 2:
                return REMOVE_SOCKET;
            case 3:
                return GATHERED_CANDIDATE;
            case 4:
                return GATHERING_COMPLETE;
            case 5:
                return COMPONENT_STATE_CHANGE;
            case 6:
                return SELECTED_PAIR;
            case 7:
                return CLOSED;
            default:
                throw new IllegalArgumentException("Unknown PollEventType code: " + code);
        }
    }
}
