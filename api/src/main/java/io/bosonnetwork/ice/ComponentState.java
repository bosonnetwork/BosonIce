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

/** Connection state of an ICE component within a stream. */
public enum ComponentState {
    /** Initial state before connectivity checks begin. */
    NEW(0),
    /** Connectivity checks are in progress. */
    CONNECTING(1),
    /** A candidate pair has been selected and is ready for data exchange. */
    CONNECTED(2),
    /** Connectivity checks failed to find a usable pair. */
    FAILED(3);

    private final int code;

    ComponentState(int code) {
        this.code = code;
    }

    int code() {
        return code;
    }

    static ComponentState fromCode(int code) {
        switch (code) {
            case 0:
                return NEW;
            case 1:
                return CONNECTING;
            case 2:
                return CONNECTED;
            case 3:
                return FAILED;
            default:
                throw new IllegalArgumentException("Unknown ComponentState code: " + code);
        }
    }
}
