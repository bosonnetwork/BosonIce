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

import java.net.InetSocketAddress;

/**
 * Immutable snapshot of one event produced by {@link IceAgent#poll(long)}.
 */
public final class PollEvent {
    private final PollEventType type;
    private final int streamId;
    private final int componentId;
    private final TransportType transport;
    private final ComponentState componentState;
    private final long waitUntilNanos;
    private final InetSocketAddress from;
    private final InetSocketAddress to;
    private final Candidate localCandidate;
    private final Candidate remoteCandidate;
    private final SelectedTurn selectedTurn;

    /* Called from JNI. */
    PollEvent(int kind, int streamId, int componentId, int transport, int componentState,
            long waitUntilNanos, InetSocketAddress from, InetSocketAddress to,
            Candidate localCandidate, Candidate remoteCandidate, SelectedTurn selectedTurn) {
        this.type = PollEventType.fromCode(kind);
        this.streamId = streamId;
        this.componentId = componentId;
        this.transport = (this.type == PollEventType.ALLOCATE_SOCKET
                || this.type == PollEventType.REMOVE_SOCKET)
                ? TransportType.fromCode(transport) : null;
        this.componentState = (this.type == PollEventType.COMPONENT_STATE_CHANGE)
                ? ComponentState.fromCode(componentState) : null;
        this.waitUntilNanos = waitUntilNanos;
        this.from = from;
        this.to = to;
        this.localCandidate = localCandidate;
        this.remoteCandidate = remoteCandidate;
        this.selectedTurn = selectedTurn;
    }

    /**
     * Returns the event kind.
     *
     * @return the event type
     */
    public PollEventType type() {
        return type;
    }

    /**
     * Returns the stream identifier for stream-scoped events, or {@code 0}.
     *
     * @return the stream identifier
     */
    public int streamId() {
        return streamId;
    }

    /**
     * Returns the 1-based component identifier for component-scoped events, or {@code 0}.
     *
     * @return the component identifier
     */
    public int componentId() {
        return componentId;
    }

    /**
     * Returns the socket transport for {@link PollEventType#ALLOCATE_SOCKET} and
     * {@link PollEventType#REMOVE_SOCKET}, or {@code null} otherwise.
     *
     * @return the socket transport or {@code null}
     */
    public TransportType transport() {
        return transport;
    }

    /**
     * Returns the new component state for {@link PollEventType#COMPONENT_STATE_CHANGE},
     * or {@code null} otherwise.
     *
     * @return the new component state or {@code null}
     */
    public ComponentState componentState() {
        return componentState;
    }

    /**
     * Returns the next wakeup timestamp in the caller's monotonic nanosecond epoch for
     * {@link PollEventType#WAIT_UNTIL}, or {@code 0} otherwise.
     *
     * @return wakeup deadline in nanoseconds
     */
    public long waitUntilNanos() {
        return waitUntilNanos;
    }

    /**
     * Returns the local address for {@link PollEventType#ALLOCATE_SOCKET} and
     * {@link PollEventType#REMOVE_SOCKET}, or {@code null} otherwise.
     *
     * @return the local address or {@code null}
     */
    public InetSocketAddress from() {
        return from;
    }

    /**
     * Returns the remote address for {@link PollEventType#ALLOCATE_SOCKET} and
     * {@link PollEventType#REMOVE_SOCKET}, or {@code null} otherwise.
     *
     * @return the remote address or {@code null}
     */
    public InetSocketAddress to() {
        return to;
    }

    /**
     * Returns the gathered local candidate for {@link PollEventType#GATHERED_CANDIDATE},
     * or the local side of {@link PollEventType#SELECTED_PAIR}, or {@code null}.
     *
     * @return the local candidate or {@code null}
     */
    public Candidate candidate() {
        return localCandidate;
    }

    /**
     * Returns the selected pair for {@link PollEventType#SELECTED_PAIR}, or {@code null} otherwise.
     *
     * @return the selected pair or {@code null}
     */
    public SelectedPair selectedPair() {
        if (type != PollEventType.SELECTED_PAIR || localCandidate == null || remoteCandidate == null) {
            return null;
        }
        return new SelectedPair(localCandidate, remoteCandidate, selectedTurn);
    }

    @Override
    public String toString() {
        switch (type) {
            case WAIT_UNTIL:
                return "PollEvent[WAIT_UNTIL until=" + waitUntilNanos + "]";
            case ALLOCATE_SOCKET:
            case REMOVE_SOCKET:
                return "PollEvent[" + type + " stream=" + streamId + " comp=" + componentId
                        + " " + transport + " " + from + " -> " + to + "]";
            case GATHERED_CANDIDATE:
                return "PollEvent[GATHERED_CANDIDATE stream=" + streamId + " " + localCandidate + "]";
            case GATHERING_COMPLETE:
                return "PollEvent[GATHERING_COMPLETE stream=" + streamId + " comp=" + componentId + "]";
            case COMPONENT_STATE_CHANGE:
                return "PollEvent[COMPONENT_STATE_CHANGE stream=" + streamId + " comp=" + componentId
                        + " state=" + componentState + "]";
            case SELECTED_PAIR:
                return "PollEvent[SELECTED_PAIR stream=" + streamId + " comp=" + componentId
                        + " local=" + localCandidate + " remote=" + remoteCandidate + "]";
            case CLOSED:
                return "PollEvent[CLOSED]";
            default:
                return "PollEvent[" + type + "]";
        }
    }
}
