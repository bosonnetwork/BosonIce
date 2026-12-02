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
 * Selected ICE candidate pair (local and remote candidates) with optional TURN relay details.
 */
public final class SelectedPair {
    private final Candidate local;
    private final Candidate remote;
    private final SelectedTurn localTurn;

    /* Called from JNI and PollEvent. */
    SelectedPair(Candidate local, Candidate remote, SelectedTurn localTurn) {
        this.local = local;
        this.remote = remote;
        this.localTurn = localTurn;
    }

    /**
     * Returns the selected local candidate.
     *
     * @return the local candidate
     */
    public Candidate local() {
        return local;
    }

    /**
     * Returns the selected remote candidate.
     *
     * @return the remote candidate
     */
    public Candidate remote() {
        return remote;
    }

    /**
     * Returns the TURN relay tuple if the local candidate is relayed, or {@code null} for direct pairs.
     *
     * @return the local TURN connection details, or {@code null}
     */
    public SelectedTurn localTurn() {
        return localTurn;
    }

    @Override
    public boolean equals(Object other) {
        if (this == other) {
            return true;
        }
        if (!(other instanceof SelectedPair)) {
            return false;
        }
        SelectedPair that = (SelectedPair) other;
        return Objects.equals(local, that.local)
                && Objects.equals(remote, that.remote)
                && Objects.equals(localTurn, that.localTurn);
    }

    @Override
    public int hashCode() {
        return Objects.hash(local, remote, localTurn);
    }

    @Override
    public String toString() {
        return "SelectedPair[local=" + local + ", remote=" + remote
                + (localTurn != null ? ", localTurn=" + localTurn : "") + "]";
    }
}
