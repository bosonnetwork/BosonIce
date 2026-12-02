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

/**
 * Socket-independent Java JNI bindings for Rust {@code rice-proto} (RFC 8445 ICE,
 * RFC 8489 STUN, and RFC 8656 TURN over UDP and TCP).
 *
 * <p>This package owns no sockets, threads, or clocks. Callers drive network I/O
 * and supply monotonic nanosecond timestamps to {@link io.bosonnetwork.ice.IceAgent}.
 *
 * <p>Note on upstream {@code rice-proto 0.4.3} scope: RFC 7675 consent freshness
 * and in-place ICE restarts are not implemented upstream (callers should maintain
 * path liveness via upper-layer keepalives such as QUIC PING and create a fresh
 * {@link io.bosonnetwork.ice.IceAgent} for network handover). For ICE-TCP peer
 * candidates, upstream {@code TcpBuffer} has a split-read framing quirk; UDP host,
 * server-reflexive, TURN-UDP, and TURN-TCP allocations are unaffected.
 */
package io.bosonnetwork.ice;
