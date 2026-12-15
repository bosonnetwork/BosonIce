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

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Queue;
import org.junit.jupiter.api.Test;

class IceAgentTest {
    private static final long ONE_MS = 1_000_000L;

    private static InetSocketAddress addr(String ip, int port) {
        try {
            return new InetSocketAddress(InetAddress.getByName(ip), port);
        } catch (Exception error) {
            throw new AssertionError(error);
        }
    }

    @Test
    void versionAndRandomCredentials() {
        assertEquals("0.4.3", IceAgent.version());
        String s = IceAgent.randomString(16);
        assertEquals(16, s.length());
        assertEquals("", IceAgent.randomString(0));

        IceCredentials c1 = IceCredentials.random();
        IceCredentials c2 = IceCredentials.random();
        assertEquals(8, c1.ufrag().length());
        assertEquals(24, c1.password().length());
        assertNotEquals(c1, c2);
    }

    @Test
    void candidateSdpRoundTrip() {
        Candidate host = Candidate.builder(1, CandidateType.HOST, TransportType.UDP, "f1", addr("192.0.2.10", 5000))
                .priority(2130706431L)
                .build();
        String sdp = host.toSdpString();
        assertTrue(sdp.startsWith("a=candidate:f1 1 UDP 2130706431 192.0.2.10 5000 typ host"));

        Candidate parsed = Candidate.parseSdp(sdp);
        assertEquals(1, parsed.componentId());
        assertEquals(CandidateType.HOST, parsed.type());
        assertEquals(TransportType.UDP, parsed.transport());
        assertEquals(2130706431L, parsed.priority());
        assertEquals(addr("192.0.2.10", 5000), parsed.address());
        assertEquals("f1", parsed.foundation());
        assertNull(parsed.tcpType());
        assertNull(parsed.relatedAddress());

        // Documented alternative forms: "candidate:..." and bare value without prefix.
        assertEquals(parsed, Candidate.parseSdp(sdp.substring("a=".length())));
        assertEquals(parsed, Candidate.parseSdp(sdp.substring("a=candidate:".length())));

        Candidate srflx = Candidate.builder(1, CandidateType.SERVER_REFLEXIVE, TransportType.UDP,
                "f2", addr("203.0.113.5", 41000))
                .priority(1694498815L)
                .relatedAddress(addr("192.0.2.10", 5000))
                .build();
        Candidate parsedSrflx = Candidate.parseSdp(srflx.toSdpString());
        assertEquals(CandidateType.SERVER_REFLEXIVE, parsedSrflx.type());
        assertEquals(addr("203.0.113.5", 41000), parsedSrflx.address());
        assertEquals(addr("192.0.2.10", 5000), parsedSrflx.relatedAddress());

        Candidate ipv6 = Candidate.builder(1, CandidateType.HOST, TransportType.UDP,
                "f6", addr("2001:db8::1", 6000))
                .priority(2130706430L)
                .build();
        Candidate parsedV6 = Candidate.parseSdp(ipv6.toSdpString());
        assertEquals(addr("2001:db8::1", 6000), parsedV6.address());

        IceException ex = assertThrows(IceException.class, () -> Candidate.parseSdp("not-a-candidate"));
        assertEquals(IceError.CANDIDATE_PARSE, ex.error());
    }

    @Test
    void fullInMemoryDirectUdpHandshakeAndQuicDataExchange() {
        InetSocketAddress addrA = addr("192.0.2.1", 5000);
        InetSocketAddress addrB = addr("198.51.100.2", 6000);

        try (IceAgent agentA = new IceAgent(IceConfig.builder().controlling(true).build());
             IceAgent agentB = new IceAgent(IceConfig.builder().controlling(false).build())) {

            assertTrue(agentA.isControlling());
            assertFalse(agentB.isControlling());

            int streamA = agentA.addStream();
            int compA = agentA.addComponent(streamA);
            int streamB = agentB.addStream();
            int compB = agentB.addComponent(streamB);

            assertEquals(1, compA);
            assertEquals(1, compB);
            assertEquals(ComponentState.NEW, agentA.componentState(streamA, compA));
            assertNull(agentA.selectedPair(streamA, compA));

            IceCredentials credsA = IceCredentials.random();
            IceCredentials credsB = IceCredentials.random();
            agentA.setLocalCredentials(streamA, credsA);
            agentB.setLocalCredentials(streamB, credsB);
            assertEquals(credsA, agentA.localCredentials(streamA));
            assertNull(agentA.remoteCredentials(streamA));

            agentA.setRemoteCredentials(streamA, credsB);
            agentB.setRemoteCredentials(streamB, credsA);
            assertEquals(credsB, agentA.remoteCredentials(streamA));

            agentA.gatherCandidates(streamA, compA,
                    List.of(LocalSocket.udp(addrA)), Collections.emptyList(), Collections.emptyList());
            agentB.gatherCandidates(streamB, compB,
                    List.of(LocalSocket.udp(addrB)), Collections.emptyList(), Collections.emptyList());

            // Calling gatherCandidates twice on the same component must fail with ALREADY_IN_PROGRESS.
            IceException regather = assertThrows(IceException.class,
                    () -> agentA.gatherCandidates(streamA, compA,
                            List.of(LocalSocket.udp(addrA)), Collections.emptyList(), Collections.emptyList()));
            assertEquals(IceError.ALREADY_IN_PROGRESS, regather.error());

            long now = 0L;
            List<Candidate> candsA = collectGathered(agentA, now);
            List<Candidate> candsB = collectGathered(agentB, now);
            assertEquals(1, candsA.size());
            assertEquals(1, candsB.size());
            assertEquals(addrA, candsA.get(0).address());
            assertEquals(addrB, candsB.get(0).address());

            for (Candidate c : candsB) {
                agentA.addRemoteCandidate(streamA, c);
            }
            for (Candidate c : candsA) {
                agentB.addRemoteCandidate(streamB, c);
            }
            agentA.endOfLocalCandidates(streamA);
            agentA.endOfRemoteCandidates(streamA);
            agentB.endOfLocalCandidates(streamB);
            agentB.endOfRemoteCandidates(streamB);

            now = driveUntilConnected(agentA, streamA, compA, agentB, streamB, compB, now);

            assertEquals(ComponentState.CONNECTED, agentA.componentState(streamA, compA));
            assertEquals(ComponentState.CONNECTED, agentB.componentState(streamB, compB));

            SelectedPair pairA = agentA.selectedPair(streamA, compA);
            SelectedPair pairB = agentB.selectedPair(streamB, compB);
            assertNotNull(pairA);
            assertNotNull(pairB);
            assertEquals(addrA, pairA.local().address());
            assertEquals(addrB, pairA.remote().address());
            assertNull(pairA.localTurn());
            assertEquals(addrB, pairB.local().address());
            assertEquals(addrA, pairB.remote().address());
            assertNull(pairB.localTurn());

            // Exchange QUIC-shaped short-header (0x40) and long-header (0xC0) packets bidirectionally.
            byte[] quicInitial = new byte[1200];
            quicInitial[0] = (byte) 0xC3; // QUIC v1 Initial fixed bit
            for (int i = 1; i < quicInitial.length; i++) {
                quicInitial[i] = (byte) (i & 0xff);
            }
            assertRoundTripData(agentA, streamA, compA, agentB, streamB, compB, quicInitial, now);

            byte[] quicShort = new byte[64];
            quicShort[0] = 0x41; // QUIC 1-RTT short header fixed bit
            System.arraycopy("boson-channel-ping".getBytes(StandardCharsets.UTF_8), 0, quicShort, 1, 18);
            assertRoundTripData(agentB, streamB, compB, agentA, streamA, compA, quicShort, now + ONE_MS);

            // Graceful protocol close reaches CLOSED.
            agentA.initiateClose(now + 2 * ONE_MS);
            assertTrue(pollUntilClosed(agentA, now + 2 * ONE_MS));
        }
    }

    @Test
    void trickleIceAndRoleConflictTieBreaking() {
        InetSocketAddress addrA = addr("192.0.2.11", 5100);
        InetSocketAddress addrB = addr("198.51.100.22", 6100);

        // Both agents intentionally start controlling=true to exercise RFC 8445 tie-breaking.
        try (IceAgent agentA = new IceAgent(IceConfig.builder().controlling(true).trickleIce(true).build());
             IceAgent agentB = new IceAgent(IceConfig.builder().controlling(true).trickleIce(true).build())) {

            int streamA = agentA.addStream();
            int compA = agentA.addComponent(streamA);
            int streamB = agentB.addStream();
            int compB = agentB.addComponent(streamB);

            IceCredentials credsA = IceCredentials.random();
            IceCredentials credsB = IceCredentials.random();
            agentA.setLocalCredentials(streamA, credsA);
            agentA.setRemoteCredentials(streamA, credsB);
            agentB.setLocalCredentials(streamB, credsB);
            agentB.setRemoteCredentials(streamB, credsA);

            agentA.gatherCandidates(streamA, compA,
                    List.of(LocalSocket.udp(addrA)), Collections.emptyList(), Collections.emptyList());
            agentB.gatherCandidates(streamB, compB,
                    List.of(LocalSocket.udp(addrB)), Collections.emptyList(), Collections.emptyList());

            long now = 0L;
            List<Candidate> candsA = collectGathered(agentA, now);
            List<Candidate> candsB = collectGathered(agentB, now);

            // Start with an unreachable remote candidate first, then trickle the real one later.
            Candidate bogus = Candidate.builder(1, CandidateType.HOST, TransportType.UDP,
                    "bogus", addr("192.0.2.250", 9999)).priority(1000L).build();
            agentA.addRemoteCandidate(streamA, bogus);

            // Advance a couple of ticks before trickling real candidates.
            ByteBuffer tmp = ByteBuffer.allocateDirect(2048);
            agentA.poll(now);
            tmp.clear();
            agentA.pollTransmit(tmp, now);
            now += 60 * ONE_MS;

            agentA.addRemoteCandidate(streamA, candsB.get(0));
            agentB.addRemoteCandidate(streamB, candsA.get(0));
            agentA.endOfLocalCandidates(streamA);
            agentA.endOfRemoteCandidates(streamA);
            agentB.endOfLocalCandidates(streamB);
            agentB.endOfRemoteCandidates(streamB);

            now = driveUntilConnected(agentA, streamA, compA, agentB, streamB, compB, now);
            assertEquals(ComponentState.CONNECTED, agentA.componentState(streamA, compA));
            assertEquals(ComponentState.CONNECTED, agentB.componentState(streamB, compB));
            assertNotEquals(agentA.isControlling(), agentB.isControlling(),
                    "Tie-breaker must resolve dual-controlling conflict");

            byte[] payload = "trickle-ok".getBytes(StandardCharsets.UTF_8);
            assertRoundTripData(agentA, streamA, compA, agentB, streamB, compB, payload, now);
        }
    }

    @Test
    void bufferTooShortPreservesPacketsAcrossRetries() {
        InetSocketAddress addrA = addr("192.0.2.31", 5200);
        InetSocketAddress addrB = addr("198.51.100.32", 6200);

        try (IceAgent agentA = new IceAgent(IceConfig.builder().controlling(true).build());
             IceAgent agentB = new IceAgent(IceConfig.builder().controlling(false).build())) {

            int streamA = agentA.addStream();
            int compA = agentA.addComponent(streamA);
            int streamB = agentB.addStream();
            int compB = agentB.addComponent(streamB);

            IceCredentials credsA = IceCredentials.random();
            IceCredentials credsB = IceCredentials.random();
            agentA.setLocalCredentials(streamA, credsA);
            agentA.setRemoteCredentials(streamA, credsB);
            agentB.setLocalCredentials(streamB, credsB);
            agentB.setRemoteCredentials(streamB, credsA);

            agentA.gatherCandidates(streamA, compA,
                    List.of(LocalSocket.udp(addrA)), Collections.emptyList(), Collections.emptyList());
            agentB.gatherCandidates(streamB, compB,
                    List.of(LocalSocket.udp(addrB)), Collections.emptyList(), Collections.emptyList());

            long now = 0L;
            List<Candidate> candsA = collectGathered(agentA, now);
            List<Candidate> candsB = collectGathered(agentB, now);
            agentA.addRemoteCandidate(streamA, candsB.get(0));
            agentB.addRemoteCandidate(streamB, candsA.get(0));
            agentA.endOfLocalCandidates(streamA);
            agentA.endOfRemoteCandidates(streamA);
            agentB.endOfLocalCandidates(streamB);
            agentB.endOfRemoteCandidates(streamB);

            // Trigger first STUN check on agentA and test pollTransmit BUFFER_TOO_SHORT retry.
            long initialNow = now;
            agentA.poll(initialNow);
            ByteBuffer tiny = ByteBuffer.allocateDirect(4);
            IceException txShort = assertThrows(IceException.class, () -> agentA.pollTransmit(tiny, initialNow));
            assertEquals(IceError.BUFFER_TOO_SHORT, txShort.error());
            assertTrue(txShort.requiredCapacity() > 4);
            assertEquals(0, tiny.position());

            ByteBuffer exact = ByteBuffer.allocateDirect(txShort.requiredCapacity());
            TransmitInfo tx = agentA.pollTransmit(exact, initialNow);
            assertNotNull(tx);
            assertEquals(txShort.requiredCapacity(), tx.length());
            assertEquals(tx.length(), exact.position());

            // Deliver that preserved STUN packet to B, then finish handshake.
            exact.flip();
            RecvResult r0 = agentB.handleRecv(streamB, compB, tx.transport(), tx.from(), tx.to(),
                    exact, null, initialNow);
            assertTrue(r0.handledAsIce());
            assertEquals(0, r0.dataLength());

            long connectedNow = driveUntilConnected(agentA, streamA, compA, agentB, streamB, compB, initialNow);

            // Test sendData BUFFER_TOO_SHORT does not advance payload position.
            byte[] msg = "preserve-me-across-buffer-resize".getBytes(StandardCharsets.UTF_8);
            ByteBuffer payloadBuf = ByteBuffer.allocateDirect(msg.length);
            payloadBuf.put(msg).flip();
            ByteBuffer smallOut = ByteBuffer.allocateDirect(8);
            IceException sendShort = assertThrows(IceException.class,
                    () -> agentA.sendData(streamA, compA, payloadBuf, smallOut, connectedNow));
            assertEquals(IceError.BUFFER_TOO_SHORT, sendShort.error());
            assertEquals(msg.length, sendShort.requiredCapacity());
            assertEquals(0, payloadBuf.position());
            assertEquals(0, smallOut.position());

            ByteBuffer wireBuf = ByteBuffer.allocateDirect(sendShort.requiredCapacity());
            TransmitInfo sent = agentA.sendData(streamA, compA, payloadBuf, wireBuf, connectedNow);
            assertEquals(msg.length, sent.length());
            assertEquals(msg.length, payloadBuf.position());
            wireBuf.flip();

            // Feed into B with too-small dataOut so payload queues in pending_recv, then retry pollRecv.
            ByteBuffer smallDataOut = ByteBuffer.allocateDirect(4);
            RecvResult recv = agentB.handleRecv(streamB, compB, sent.transport(), sent.from(), sent.to(),
                    wireBuf, smallDataOut, connectedNow);
            assertEquals(0, recv.dataLength());
            assertTrue(recv.hasMoreData());
            assertEquals(0, smallDataOut.position());

            IceException recvShort = assertThrows(IceException.class,
                    () -> agentB.pollRecv(streamB, smallDataOut));
            assertEquals(IceError.BUFFER_TOO_SHORT, recvShort.error());
            assertEquals(msg.length, recvShort.requiredCapacity());

            ByteBuffer exactDataOut = ByteBuffer.allocateDirect(recvShort.requiredCapacity());
            PendingPacket drained = agentB.pollRecv(streamB, exactDataOut);
            assertNotNull(drained);
            assertEquals(compB, drained.componentId());
            assertEquals(msg.length, drained.length());
            exactDataOut.flip();
            byte[] got = new byte[drained.length()];
            exactDataOut.get(got);
            assertArrayEquals(msg, got);

            assertNull(agentB.pollRecv(streamB, exactDataOut));
        }
    }

    @Test
    void turnTcpAllocateSocketHandshakeAndFailurePath() {
        InetSocketAddress localIf = addr("192.0.2.50", 0);
        InetSocketAddress turnServer = addr("203.0.113.77", 3478);
        InetSocketAddress connectedLocal = addr("192.0.2.50", 54321);

        // 1. Success path: AllocateSocket -> allocatedSocket(connectedLocal) -> TCP TURN ALLOCATE transmit.
        try (IceAgent agent = new IceAgent(IceConfig.builder().controlling(true).build())) {
            int stream = agent.addStream();
            int comp = agent.addComponent(stream);
            TurnServer turn = TurnServer.builder(TransportType.TCP, localIf, turnServer, "u", "p").build();

            agent.gatherCandidates(stream, comp,
                    Collections.emptyList(), Collections.emptyList(), List.of(turn));

            PollEvent alloc = agent.poll(0L);
            assertEquals(PollEventType.ALLOCATE_SOCKET, alloc.type());
            assertEquals(stream, alloc.streamId());
            assertEquals(comp, alloc.componentId());
            assertEquals(TransportType.TCP, alloc.transport());
            assertEquals(addr("192.0.2.50", 9), alloc.from());
            assertEquals(turnServer, alloc.to());

            agent.allocatedSocket(stream, comp, alloc.transport(), alloc.from(), alloc.to(), connectedLocal, ONE_MS);
            agent.poll(ONE_MS);

            ByteBuffer out = ByteBuffer.allocateDirect(2048);
            TransmitInfo tx = agent.pollTransmit(out, ONE_MS);
            assertNotNull(tx, "Expected initial TCP TURN ALLOCATE request");
            assertEquals(TransportType.TCP, tx.transport());
            assertEquals(connectedLocal, tx.from());
            assertEquals(turnServer, tx.to());
            assertTrue(tx.length() >= 20);
        }

        // 2. Failure path: allocatedSocket(null) completes gathering cleanly without crashing.
        try (IceAgent agent = new IceAgent(IceConfig.builder().controlling(true).build())) {
            int stream = agent.addStream();
            int comp = agent.addComponent(stream);
            TurnServer turn = TurnServer.builder(TransportType.TCP, localIf, turnServer, "u", "p").build();

            agent.gatherCandidates(stream, comp,
                    Collections.emptyList(), Collections.emptyList(), List.of(turn));

            PollEvent alloc = agent.poll(0L);
            assertEquals(PollEventType.ALLOCATE_SOCKET, alloc.type());
            agent.allocatedSocket(stream, comp, alloc.transport(), alloc.from(), alloc.to(), null, ONE_MS);

            boolean sawComplete = false;
            for (int i = 0; i < 16; i++) {
                PollEvent ev = agent.poll(ONE_MS);
                if (ev.type() == PollEventType.GATHERING_COMPLETE) {
                    sawComplete = true;
                    break;
                }
                if (ev.type() == PollEventType.WAIT_UNTIL) {
                    break;
                }
            }
            assertTrue(sawComplete, "Gathering should complete after TCP socket allocation failure");
        }
    }

    @Test
    void validationAndDisposalGuards() {
        IceAgent agent = new IceAgent(IceConfig.builder()
                .controlling(true)
                .timingAdvanceNanos(25 * ONE_MS)
                .requestRetransmits(100 * ONE_MS, 500 * ONE_MS, 3, 200 * ONE_MS)
                .build());
        assertEquals(25 * ONE_MS, agent.timingAdvanceNanos());
        agent.setTimingAdvanceNanos(40 * ONE_MS);
        assertEquals(40 * ONE_MS, agent.timingAdvanceNanos());

        int stream = agent.addStream();
        int comp = agent.addComponent(stream);

        // Heap ByteBuffer rejected.
        ByteBuffer heap = ByteBuffer.allocate(64);
        ByteBuffer direct = ByteBuffer.allocateDirect(64);
        assertThrows(IllegalArgumentException.class, () -> agent.pollTransmit(heap, 0L));
        assertThrows(IllegalArgumentException.class, () -> agent.sendData(stream, comp, heap, direct, 0L));
        assertThrows(IllegalArgumentException.class, () -> agent.sendData(stream, comp, direct, heap, 0L));
        assertThrows(IllegalArgumentException.class, () -> agent.pollTransmit(direct.asReadOnlyBuffer(), 0L));
        assertThrows(IllegalArgumentException.class, () -> agent.poll(-1L));

        // sendData before CONNECTED fails with RESOURCE_NOT_FOUND.
        direct.put((byte) 0x40).flip();
        ByteBuffer out = ByteBuffer.allocateDirect(64);
        IceException noPair = assertThrows(IceException.class,
                () -> agent.sendData(stream, comp, direct, out, 0L));
        assertEquals(IceError.RESOURCE_NOT_FOUND, noPair.error());

        // Unknown stream/component throws RESOURCE_NOT_FOUND.
        IceException missing = assertThrows(IceException.class, () -> agent.componentState(99, 1));
        assertEquals(IceError.RESOURCE_NOT_FOUND, missing.error());

        // Disposal guards.
        assertFalse(agent.isDisposed());
        agent.close();
        assertTrue(agent.isDisposed());
        agent.close(); // idempotent
        assertThrows(IllegalStateException.class, () -> agent.poll(0L));
        assertThrows(IllegalStateException.class, agent::isControlling);
    }

    private static List<Candidate> collectGathered(IceAgent agent, long now) {
        List<Candidate> gathered = new ArrayList<>();
        for (int i = 0; i < 64; i++) {
            PollEvent ev = agent.poll(now);
            if (ev.type() == PollEventType.GATHERED_CANDIDATE) {
                gathered.add(ev.candidate());
            } else if (ev.type() == PollEventType.GATHERING_COMPLETE) {
                break;
            } else if (ev.type() == PollEventType.WAIT_UNTIL) {
                break;
            }
        }
        return gathered;
    }

    private static final class Packet {
        final TransportType transport;
        final InetSocketAddress from;
        final InetSocketAddress to;
        final byte[] bytes;

        Packet(TransportType transport, InetSocketAddress from, InetSocketAddress to, byte[] bytes) {
            this.transport = transport;
            this.from = from;
            this.to = to;
            this.bytes = bytes;
        }
    }

    private static long driveUntilConnected(IceAgent agentA, int streamA, int compA,
            IceAgent agentB, int streamB, int compB, long startNanos) {
        long now = startNanos;
        ByteBuffer txBuf = ByteBuffer.allocateDirect(4096);
        ByteBuffer rxBuf = ByteBuffer.allocateDirect(4096);
        ByteBuffer dataBuf = ByteBuffer.allocateDirect(4096);
        Queue<Packet> toA = new ArrayDeque<>();
        Queue<Packet> toB = new ArrayDeque<>();

        for (int iter = 0; iter < 500; iter++) {
            long waitA = drainPoll(agentA, now);
            long waitB = drainPoll(agentB, now);

            drainTransmits(agentA, now, txBuf, toB);
            drainTransmits(agentB, now, txBuf, toA);

            boolean delivered = false;
            while (!toB.isEmpty()) {
                Packet p = toB.poll();
                rxBuf.clear();
                rxBuf.put(p.bytes).flip();
                dataBuf.clear();
                agentB.handleRecv(streamB, compB, p.transport, p.from, p.to, rxBuf, dataBuf, now);
                delivered = true;
            }
            while (!toA.isEmpty()) {
                Packet p = toA.poll();
                rxBuf.clear();
                rxBuf.put(p.bytes).flip();
                dataBuf.clear();
                agentA.handleRecv(streamA, compA, p.transport, p.from, p.to, rxBuf, dataBuf, now);
                delivered = true;
            }

            if (agentA.componentState(streamA, compA) == ComponentState.CONNECTED
                    && agentB.componentState(streamB, compB) == ComponentState.CONNECTED
                    && agentA.selectedPair(streamA, compA) != null
                    && agentB.selectedPair(streamB, compB) != null) {
                return now;
            }

            if (!delivered) {
                long next = Math.min(waitA, waitB);
                now = next > now ? next : now + 10 * ONE_MS;
            }
        }
        throw new AssertionError("ICE pair did not converge to CONNECTED (A="
                + agentA.componentState(streamA, compA) + ", B="
                + agentB.componentState(streamB, compB) + ")");
    }

    private static long drainPoll(IceAgent agent, long now) {
        for (int i = 0; i < 64; i++) {
            PollEvent ev = agent.poll(now);
            if (ev.type() == PollEventType.WAIT_UNTIL) {
                return ev.waitUntilNanos();
            }
            if (ev.type() == PollEventType.CLOSED) {
                return now + 1_000_000_000L;
            }
        }
        return now + 10 * ONE_MS;
    }

    private static void drainTransmits(IceAgent agent, long now, ByteBuffer buf, Queue<Packet> dest) {
        for (int i = 0; i < 64; i++) {
            buf.clear();
            TransmitInfo tx = agent.pollTransmit(buf, now);
            if (tx == null) {
                return;
            }
            buf.flip();
            byte[] copy = new byte[tx.length()];
            buf.get(copy);
            dest.add(new Packet(tx.transport(), tx.from(), tx.to(), copy));
        }
    }

    private static void assertRoundTripData(IceAgent sender, int sStream, int sComp,
            IceAgent receiver, int rStream, int rComp, byte[] payload, long now) {
        ByteBuffer in = ByteBuffer.allocateDirect(payload.length);
        in.put(payload).flip();
        ByteBuffer wire = ByteBuffer.allocateDirect(payload.length + 128);
        TransmitInfo tx = sender.sendData(sStream, sComp, in, wire, now);
        assertEquals(payload.length, in.position());
        assertTrue(tx.length() >= payload.length);
        wire.flip();

        ByteBuffer out = ByteBuffer.allocateDirect(payload.length + 128);
        RecvResult res = receiver.handleRecv(rStream, rComp, tx.transport(), tx.from(), tx.to(),
                wire, out, now);
        assertFalse(res.handledAsIce());
        assertFalse(res.hasMoreData());
        assertEquals(payload.length, res.dataLength());
        out.flip();
        byte[] received = new byte[res.dataLength()];
        out.get(received);
        assertArrayEquals(payload, received);
    }

    @Test
    void zeroCapacityDirectByteBufferHandledWithoutError() {
        try (IceAgent agent = new IceAgent(IceConfig.builder().controlling(true).build())) {
            int streamId = agent.addStream();
            int compId = agent.addComponent(streamId);

            ByteBuffer emptyDirect = ByteBuffer.allocateDirect(0);
            assertNull(agent.pollTransmit(emptyDirect, 0L));
            assertNull(agent.pollRecv(streamId, emptyDirect));

            RecvResult res = agent.handleRecv(streamId, compId, TransportType.UDP,
                    addr("198.51.100.2", 6000), addr("192.0.2.1", 5000),
                    emptyDirect, emptyDirect, 0L);
            assertFalse(res.handledAsIce());
            assertEquals(0, res.dataLength());

            // Non-direct zero-capacity buffers must still be rejected.
            ByteBuffer emptyHeap = ByteBuffer.allocate(0);
            assertThrows(IllegalArgumentException.class, () -> agent.pollTransmit(emptyHeap, 0L));
            assertThrows(IllegalArgumentException.class, () -> agent.pollRecv(streamId, emptyHeap));
        }
    }

    @Test
    void candidateBuilderValidatesFoundationIceGrammar() {
        InetSocketAddress a = addr("192.0.2.10", 5000);
        String exact32 = "AbCdEf0123456789+/AbCdEf01234567";
        assertEquals(32, exact32.length());
        Candidate ok = Candidate.builder(1, CandidateType.HOST, TransportType.UDP, exact32, a)
                .priority(2130706431L)
                .build();
        assertEquals(exact32, ok.foundation());
        assertEquals(exact32, Candidate.parseSdp(ok.toSdpString()).foundation());

        Candidate slashOk = Candidate.parseSdp("a=candidate:aa+/ 1 UDP 2130706431 192.0.2.10 5000 typ host");
        assertEquals("aa+/", slashOk.foundation());

        assertThrows(IllegalArgumentException.class,
                () -> Candidate.builder(1, CandidateType.HOST, TransportType.UDP, "aa+-", a));
        IceException hyphenRejected = assertThrows(IceException.class,
                () -> Candidate.parseSdp("a=candidate:aa+- 1 UDP 2130706431 192.0.2.10 5000 typ host"));
        assertEquals(IceError.CANDIDATE_PARSE, hyphenRejected.error());

        String ascii33 = "a".repeat(33);
        assertThrows(IllegalArgumentException.class,
                () -> Candidate.builder(1, CandidateType.HOST, TransportType.UDP, ascii33, a));

        assertThrows(IllegalArgumentException.class,
                () -> Candidate.builder(1, CandidateType.HOST, TransportType.UDP, "f\u20AC", a));

        assertThrows(IllegalArgumentException.class,
                () -> Candidate.builder(1, CandidateType.HOST, TransportType.UDP, "bad space", a));
    }

    @Test
    void handleRecvRejectsOverlappingDirectBuffersAndAllowsDisjointSlices() {
        try (IceAgent agent = new IceAgent(IceConfig.builder().controlling(true).build())) {
            int streamId = agent.addStream();
            int compId = agent.addComponent(streamId);

            ByteBuffer shared = ByteBuffer.allocateDirect(64);
            shared.position(0).limit(32);
            ByteBuffer sameSlice = shared.duplicate();
            sameSlice.position(16).limit(48);

            // Identical buffer
            assertThrows(IllegalArgumentException.class, () -> agent.handleRecv(
                    streamId, compId, TransportType.UDP,
                    addr("198.51.100.2", 6000), addr("192.0.2.1", 5000),
                    shared, shared, 0L));

            // Partially overlapping slices of the same direct buffer
            assertThrows(IllegalArgumentException.class, () -> agent.handleRecv(
                    streamId, compId, TransportType.UDP,
                    addr("198.51.100.2", 6000), addr("192.0.2.1", 5000),
                    shared, sameSlice, 0L));

            // Disjoint slices of the same parent direct buffer must succeed
            ByteBuffer inSlice = shared.duplicate();
            inSlice.position(0).limit(16);
            ByteBuffer outSlice = shared.duplicate();
            outSlice.position(16).limit(64);
            RecvResult res = agent.handleRecv(
                    streamId, compId, TransportType.UDP,
                    addr("198.51.100.2", 6000), addr("192.0.2.1", 5000),
                    inSlice, outSlice, 0L);
            assertFalse(res.handledAsIce());
            assertEquals(0, res.dataLength());
        }
    }

    @Test
    void bufferedRecvPayloadsPreservedDuringGracefulClose() {
        InetSocketAddress addrA = addr("192.0.2.1", 5000);
        InetSocketAddress addrB = addr("198.51.100.2", 6000);

        try (IceAgent agentA = new IceAgent(IceConfig.builder().controlling(true).build());
             IceAgent agentB = new IceAgent(IceConfig.builder().controlling(false).build())) {

            int streamA = agentA.addStream();
            int compA = agentA.addComponent(streamA);
            int streamB = agentB.addStream();
            int compB = agentB.addComponent(streamB);

            IceCredentials credsA = IceCredentials.random();
            IceCredentials credsB = IceCredentials.random();
            agentA.setLocalCredentials(streamA, credsA);
            agentA.setRemoteCredentials(streamA, credsB);
            agentB.setLocalCredentials(streamB, credsB);
            agentB.setRemoteCredentials(streamB, credsA);

            agentA.gatherCandidates(streamA, compA,
                    List.of(LocalSocket.udp(addrA)), Collections.emptyList(), Collections.emptyList());
            agentB.gatherCandidates(streamB, compB,
                    List.of(LocalSocket.udp(addrB)), Collections.emptyList(), Collections.emptyList());

            long now = 0L;
            List<Candidate> candsA = new ArrayList<>();
            List<Candidate> candsB = new ArrayList<>();
            for (int i = 0; i < 16; i++) {
                PollEvent ev = agentA.poll(now);
                if (ev.type() == PollEventType.GATHERED_CANDIDATE) {
                    candsA.add(ev.candidate());
                } else if (ev.type() == PollEventType.WAIT_UNTIL) {
                    break;
                }
            }
            for (int i = 0; i < 16; i++) {
                PollEvent ev = agentB.poll(now);
                if (ev.type() == PollEventType.GATHERED_CANDIDATE) {
                    candsB.add(ev.candidate());
                } else if (ev.type() == PollEventType.WAIT_UNTIL) {
                    break;
                }
            }
            for (Candidate c : candsB) {
                agentA.addRemoteCandidate(streamA, c);
            }
            for (Candidate c : candsA) {
                agentB.addRemoteCandidate(streamB, c);
            }
            agentA.endOfLocalCandidates(streamA);
            agentA.endOfRemoteCandidates(streamA);
            agentB.endOfLocalCandidates(streamB);
            agentB.endOfRemoteCandidates(streamB);

            ByteBuffer txBuf = ByteBuffer.allocateDirect(4096);
            ByteBuffer rxBuf = ByteBuffer.allocateDirect(4096);
            ByteBuffer dataBuf = ByteBuffer.allocateDirect(4096);
            Queue<Packet> toA = new ArrayDeque<>();
            Queue<Packet> toB = new ArrayDeque<>();

            for (int iter = 0; iter < 200; iter++) {
                long waitA = drainPoll(agentA, now);
                long waitB = drainPoll(agentB, now);
                drainTransmits(agentA, now, txBuf, toB);
                drainTransmits(agentB, now, txBuf, toA);
                boolean delivered = false;
                while (!toA.isEmpty()) {
                    Packet p = toA.poll();
                    rxBuf.clear();
                    rxBuf.put(p.bytes).flip();
                    dataBuf.clear();
                    agentA.handleRecv(streamA, compA, p.transport, p.from, p.to, rxBuf, dataBuf, now);
                    delivered = true;
                }
                while (!toB.isEmpty()) {
                    Packet p = toB.poll();
                    rxBuf.clear();
                    rxBuf.put(p.bytes).flip();
                    dataBuf.clear();
                    agentB.handleRecv(streamB, compB, p.transport, p.from, p.to, rxBuf, dataBuf, now);
                    delivered = true;
                }
                if (agentA.componentState(streamA, compA) == ComponentState.CONNECTED
                        && agentB.componentState(streamB, compB) == ComponentState.CONNECTED) {
                    break;
                }
                if (!delivered) {
                    long next = Math.min(waitA, waitB);
                    now = next > now ? next : now + 10 * ONE_MS;
                }
            }
            assertEquals(ComponentState.CONNECTED, agentB.componentState(streamB, compB));

            // Send an application payload and buffer it on B by passing dataOut == null.
            byte[] payload = "keep-me-across-initiate-close".getBytes(StandardCharsets.UTF_8);
            ByteBuffer in = ByteBuffer.allocateDirect(payload.length);
            in.put(payload).flip();
            ByteBuffer wire = ByteBuffer.allocateDirect(256);
            TransmitInfo tx = agentA.sendData(streamA, compA, in, wire, now);
            wire.flip();
            RecvResult queued = agentB.handleRecv(streamB, compB, tx.transport(), tx.from(), tx.to(),
                    wire, null, now);
            assertTrue(queued.hasMoreData());

            // Initiate graceful close on B, then verify queued payload is still readable via pollRecv().
            agentB.initiateClose(now + ONE_MS);
            ByteBuffer drained = ByteBuffer.allocateDirect(256);
            PendingPacket pkt = agentB.pollRecv(streamB, drained);
            assertNotNull(pkt);
            assertEquals(payload.length, pkt.length());
            drained.flip();
            byte[] got = new byte[pkt.length()];
            drained.get(got);
            assertArrayEquals(payload, got);
        }
    }

    @Test
    void zeroAllocInPlaceRecvAndCachedRouteSend() {
        InetSocketAddress addrA = addr("192.0.2.1", 5000);
        InetSocketAddress addrB = addr("198.51.100.2", 6000);

        try (IceAgent agentA = new IceAgent(IceConfig.builder().controlling(true).build());
             IceAgent agentB = new IceAgent(IceConfig.builder().controlling(false).build())) {

            int streamA = agentA.addStream();
            int compA = agentA.addComponent(streamA);
            int streamB = agentB.addStream();
            int compB = agentB.addComponent(streamB);

            IceCredentials credsA = IceCredentials.random();
            IceCredentials credsB = IceCredentials.random();
            agentA.setLocalCredentials(streamA, credsA);
            agentA.setRemoteCredentials(streamA, credsB);
            agentB.setLocalCredentials(streamB, credsB);
            agentB.setRemoteCredentials(streamB, credsA);

            agentA.gatherCandidates(streamA, compA,
                    List.of(LocalSocket.udp(addrA)), Collections.emptyList(), Collections.emptyList());
            agentB.gatherCandidates(streamB, compB,
                    List.of(LocalSocket.udp(addrB)), Collections.emptyList(), Collections.emptyList());

            long now = 0L;
            List<Candidate> candsA = new ArrayList<>();
            List<Candidate> candsB = new ArrayList<>();
            for (int i = 0; i < 16; i++) {
                PollEvent ev = agentA.poll(now);
                if (ev.type() == PollEventType.GATHERED_CANDIDATE) {
                    candsA.add(ev.candidate());
                } else if (ev.type() == PollEventType.WAIT_UNTIL) {
                    break;
                }
            }
            for (int i = 0; i < 16; i++) {
                PollEvent ev = agentB.poll(now);
                if (ev.type() == PollEventType.GATHERED_CANDIDATE) {
                    candsB.add(ev.candidate());
                } else if (ev.type() == PollEventType.WAIT_UNTIL) {
                    break;
                }
            }
            for (Candidate c : candsA) {
                agentB.addRemoteCandidate(streamB, c);
            }
            for (Candidate c : candsB) {
                agentA.addRemoteCandidate(streamA, c);
            }
            agentA.endOfLocalCandidates(streamA);
            agentA.endOfRemoteCandidates(streamA);
            agentB.endOfLocalCandidates(streamB);
            agentB.endOfRemoteCandidates(streamB);

            ByteBuffer txBuf = ByteBuffer.allocateDirect(4096);
            ByteBuffer rxBuf = ByteBuffer.allocateDirect(4096);
            ByteBuffer dataBuf = ByteBuffer.allocateDirect(4096);
            Queue<Packet> toA = new ArrayDeque<>();
            Queue<Packet> toB = new ArrayDeque<>();
            RecvOutcome handshakeOutcome = new RecvOutcome();

            for (int iter = 0; iter < 200; iter++) {
                long waitA = drainPoll(agentA, now);
                long waitB = drainPoll(agentB, now);
                drainTransmits(agentA, now, txBuf, toB);
                drainTransmits(agentB, now, txBuf, toA);
                boolean delivered = false;
                while (!toA.isEmpty()) {
                    Packet p = toA.poll();
                    rxBuf.clear();
                    rxBuf.put(p.bytes).flip();
                    dataBuf.clear();
                    agentA.handleRecv(streamA, compA, p.transport, p.from, p.to,
                            rxBuf, dataBuf, now, handshakeOutcome);
                    delivered = true;
                }
                while (!toB.isEmpty()) {
                    Packet p = toB.poll();
                    rxBuf.clear();
                    rxBuf.put(p.bytes).flip();
                    dataBuf.clear();
                    agentB.handleRecv(streamB, compB, p.transport, p.from, p.to,
                            rxBuf, dataBuf, now, handshakeOutcome);
                    delivered = true;
                }
                if (agentA.componentState(streamA, compA) == ComponentState.CONNECTED
                        && agentB.componentState(streamB, compB) == ComponentState.CONNECTED) {
                    break;
                }
                if (!delivered) {
                    long next = Math.min(waitA, waitB);
                    now = next > now ? next : now + 10 * ONE_MS;
                }
            }
            assertEquals(ComponentState.CONNECTED, agentA.componentState(streamA, compA));
            assertEquals(ComponentState.CONNECTED, agentB.componentState(streamB, compB));

            TransmitRoute route = new TransmitRoute();
            assertFalse(route.hasRoute());
            assertEquals(-1, route.streamId());
            assertNull(route.transport());

            byte[] msg1 = new byte[1200];
            msg1[0] = 0x41;
            for (int i = 1; i < msg1.length; i++) {
                msg1[i] = (byte) ((i * 13) & 0xff);
            }
            ByteBuffer inBuf = ByteBuffer.allocateDirect(1200);
            inBuf.put(msg1).flip();
            ByteBuffer wireBuf = ByteBuffer.allocateDirect(2048);

            // First cached send populates TransmitRoute at non-zero output position.
            wireBuf.position(32);
            int written1 = agentA.sendData(streamA, compA, inBuf, wireBuf, now, route);
            assertEquals(msg1.length, written1);
            assertEquals(msg1.length, inBuf.position());
            assertEquals(32 + written1, wireBuf.position());
            assertTrue(route.hasRoute());
            assertEquals(streamA, route.streamId());
            assertEquals(TransportType.UDP, route.transport());
            assertEquals(addrA, route.from());
            assertEquals(addrB, route.to());
            assertEquals(written1, route.length());
            InetSocketAddress cachedFrom = route.from();
            InetSocketAddress cachedTo = route.to();

            // Second cached send reuses exact InetSocketAddress references without reallocation.
            byte[] msg2 = "second-cached-route-packet".getBytes(StandardCharsets.UTF_8);
            msg2[0] = 0x42;
            inBuf.clear();
            inBuf.put(msg2).flip();
            wireBuf.clear();
            int written2 = agentA.sendData(streamA, compA, inBuf, wireBuf, now, route);
            assertEquals(msg2.length, written2);
            assertSame(cachedFrom, route.from());
            assertSame(cachedTo, route.to());
            assertEquals(written2, route.length());

            final long ts = now;
            // BUFFER_TOO_SHORT throws with required length and leaves positions and cached route intact.
            inBuf.clear();
            inBuf.put(msg1).flip();
            ByteBuffer tinyOut = ByteBuffer.allocateDirect(16);
            IceException tooShort = assertThrows(IceException.class,
                    () -> agentA.sendData(streamA, compA, inBuf, tinyOut, ts, route));
            assertEquals(IceError.BUFFER_TOO_SHORT, tooShort.error());
            assertEquals(msg1.length, tooShort.requiredCapacity());
            assertEquals(0, inBuf.position());
            assertEquals(0, tinyOut.position());
            assertSame(cachedFrom, route.from());
            assertSame(cachedTo, route.to());

            // Reusing the same TransmitRoute on a different IceAgent refreshes addresses automatically.
            inBuf.clear();
            inBuf.put(msg2).flip();
            wireBuf.clear();
            int writtenB = agentB.sendData(streamB, compB, inBuf, wireBuf, now, route);
            assertEquals(msg2.length, writtenB);
            assertEquals(addrB, route.from());
            assertEquals(addrA, route.to());

            // Reset forces route refresh on the next send.
            route.reset();
            assertFalse(route.hasRoute());
            inBuf.clear();
            inBuf.put(msg1).flip();
            wireBuf.clear();
            int writtenAfterReset = agentA.sendData(streamA, compA, inBuf, wireBuf, now, route);
            assertEquals(msg1.length, writtenAfterReset);
            assertEquals(addrA, route.from());
            assertEquals(addrB, route.to());

            // In-place RX at non-zero buffer position leaves dataOut untouched and slices packet in place.
            rxBuf.clear();
            rxBuf.position(48);
            rxBuf.put(msg1);
            rxBuf.limit(48 + msg1.length).position(48);
            dataBuf.clear();
            RecvOutcome outcome = new RecvOutcome();
            agentB.handleRecv(streamB, compB, TransportType.UDP, addrA, addrB,
                    rxBuf, dataBuf, now, outcome);
            assertFalse(outcome.handledAsIce());
            assertFalse(outcome.hasMoreData());
            assertTrue(outcome.isInPlace());
            assertEquals(48, outcome.dataOffset());
            assertEquals(msg1.length, outcome.dataLength());
            assertEquals(48 + msg1.length, rxBuf.position());
            assertEquals(0, dataBuf.position());
            byte[] got1 = new byte[outcome.dataLength()];
            rxBuf.limit(outcome.dataOffset() + outcome.dataLength()).position(outcome.dataOffset());
            rxBuf.get(got1);
            assertArrayEquals(msg1, got1);

            // Second packet with fresh equal InetSocketAddress exercises cached RX address path and null dataOut.
            rxBuf.clear();
            rxBuf.put(msg2).flip();
            agentB.handleRecv(streamB, compB, TransportType.UDP, addr("192.0.2.1", 5000), addrB,
                    rxBuf, null, now, outcome);
            assertFalse(outcome.handledAsIce());
            assertFalse(outcome.hasMoreData());
            assertTrue(outcome.isInPlace());
            assertEquals(0, outcome.dataOffset());
            assertEquals(msg2.length, outcome.dataLength());
            byte[] got2 = new byte[outcome.dataLength()];
            rxBuf.limit(outcome.dataLength()).position(0);
            rxBuf.get(got2);
            assertArrayEquals(msg2, got2);

            // Argument validation.
            rxBuf.clear();
            rxBuf.put(msg2).flip();
            assertThrows(IllegalArgumentException.class,
                    () -> agentB.handleRecv(streamB, compB, TransportType.UDP, addrA, addrB,
                            rxBuf, dataBuf, ts, null));
            assertThrows(IllegalArgumentException.class,
                    () -> agentB.handleRecv(streamB, compB, TransportType.UDP, addrA, addrB,
                            rxBuf, rxBuf, ts, outcome));
            assertThrows(IllegalArgumentException.class,
                    () -> agentA.sendData(streamA, compA, inBuf, wireBuf, ts, null));

            agentA.close();
            inBuf.clear();
            inBuf.put(msg2).flip();
            wireBuf.clear();
            assertThrows(IllegalStateException.class,
                    () -> agentA.sendData(streamA, compA, inBuf, wireBuf, ts, route));
            rxBuf.clear();
            rxBuf.put(msg2).flip();
            assertThrows(IllegalStateException.class,
                    () -> agentA.handleRecv(streamA, compA, TransportType.UDP, addrB, addrA,
                            rxBuf, dataBuf, ts, outcome));
        }
    }

    private static boolean pollUntilClosed(IceAgent agent, long now) {
        for (int i = 0; i < 32; i++) {
            PollEvent ev = agent.poll(now);
            if (ev.type() == PollEventType.CLOSED) {
                return true;
            }
            if (ev.type() == PollEventType.WAIT_UNTIL) {
                now = Math.max(now + 10 * ONE_MS, ev.waitUntilNanos());
            }
        }
        return false;
    }
}
