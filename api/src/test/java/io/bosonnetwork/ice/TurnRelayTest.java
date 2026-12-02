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
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Queue;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.junit.jupiter.api.Test;

/**
 * Deterministic in-memory STUN + TURN-UDP relay test verifying srflx gathering,
 * relayed candidate gathering, TURN-relayed SelectedPair activation, ChannelData /
 * Send-Indication data exchange, and graceful TURN DELETE (Lifetime = 0) + RemoveSocket.
 */
class TurnRelayTest {
    private static final long ONE_MS = 1_000_000L;
    private static final int MAGIC_COOKIE = 0x2112A442;

    private static InetSocketAddress addr(String ip, int port) {
        try {
            return new InetSocketAddress(InetAddress.getByName(ip), port);
        } catch (Exception error) {
            throw new AssertionError(error);
        }
    }

    @Test
    void stunSrflxAndTurnUdpRelayedPairAndTeardown() throws Exception {
        InetSocketAddress turnServerAddr = addr("203.0.113.10", 3478);
        InetSocketAddress relayAddrA = addr("203.0.113.10", 50001);
        InetSocketAddress clientTurnSockA = addr("192.0.2.20", 40001);
        InetSocketAddress peerHostB = addr("198.51.100.30", 45000);

        MiniTurnServer turn = new MiniTurnServer(turnServerAddr, relayAddrA, "boson-realm", "alice", "secret123");

        // Agent A gathers ONLY a TURN-UDP relayed candidate (simulating symmetric NAT / relay-only).
        // Agent B gathers a UDP host candidate reachable by the TURN server.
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

            TurnServer turnCfgA = TurnServer.builder(
                    TransportType.UDP, clientTurnSockA, turnServerAddr, "alice", "secret123").build();
            agentA.gatherCandidates(streamA, compA,
                    Collections.emptyList(), Collections.emptyList(), List.of(turnCfgA));
            agentB.gatherCandidates(streamB, compB,
                    List.of(LocalSocket.udp(peerHostB)), Collections.emptyList(), Collections.emptyList());

            long now = 0L;
            List<Candidate> candsA = new ArrayList<>();
            List<Candidate> candsB = new ArrayList<>();
            boolean doneA = false;
            boolean doneB = false;
            ByteBuffer txBuf = ByteBuffer.allocateDirect(4096);
            ByteBuffer rxBuf = ByteBuffer.allocateDirect(4096);
            ByteBuffer dataBuf = ByteBuffer.allocateDirect(4096);

            // Drive gathering until A gets its RELAYED candidate and B gets its HOST candidate.
            for (int i = 0; i < 100 && (!doneA || !doneB); i++) {
                while (true) {
                    PollEvent ev = agentA.poll(now);
                    if (ev.type() == PollEventType.GATHERED_CANDIDATE) {
                        candsA.add(ev.candidate());
                    } else if (ev.type() == PollEventType.GATHERING_COMPLETE) {
                        doneA = true;
                    } else if (ev.type() == PollEventType.WAIT_UNTIL) {
                        break;
                    }
                }
                while (true) {
                    PollEvent ev = agentB.poll(now);
                    if (ev.type() == PollEventType.GATHERED_CANDIDATE) {
                        candsB.add(ev.candidate());
                    } else if (ev.type() == PollEventType.GATHERING_COMPLETE) {
                        doneB = true;
                    } else if (ev.type() == PollEventType.WAIT_UNTIL) {
                        break;
                    }
                }
                while (true) {
                    txBuf.clear();
                    TransmitInfo tx = agentA.pollTransmit(txBuf, now);
                    if (tx == null) {
                        break;
                    }
                    txBuf.flip();
                    byte[] raw = new byte[tx.length()];
                    txBuf.get(raw);
                    assertEquals(turnServerAddr, tx.to());
                    byte[] reply = turn.handleFromClient(tx.from(), raw);
                    if (reply != null) {
                        rxBuf.clear();
                        rxBuf.put(reply).flip();
                        dataBuf.clear();
                        agentA.handleRecv(streamA, compA, TransportType.UDP, turnServerAddr, tx.from(),
                                rxBuf, dataBuf, now);
                    }
                }
                now += 10 * ONE_MS;
            }

            assertTrue(doneA, "Agent A gathering should complete");
            assertTrue(doneB, "Agent B gathering should complete");
            assertEquals(1, candsA.size());
            assertEquals(CandidateType.RELAYED, candsA.get(0).type());
            assertEquals(relayAddrA, candsA.get(0).address());
            assertEquals(1, candsB.size());

            agentA.addRemoteCandidate(streamA, candsB.get(0));
            agentB.addRemoteCandidate(streamB, candsA.get(0));
            agentA.endOfLocalCandidates(streamA);
            agentA.endOfRemoteCandidates(streamA);
            agentB.endOfLocalCandidates(streamB);
            agentB.endOfRemoteCandidates(streamB);

            // Drive connectivity checks through MiniTurnServer until both sides reach CONNECTED.
            Queue<Packet> toA = new ArrayDeque<>();
            Queue<Packet> toB = new ArrayDeque<>();
            for (int iter = 0; iter < 300; iter++) {
                long waitA = drainPoll(agentA, now, null);
                long waitB = drainPoll(agentB, now, null);

                // A's transmits go to the TURN server (CreatePermission, ChannelBind, Send/ChannelData).
                while (true) {
                    txBuf.clear();
                    TransmitInfo tx = agentA.pollTransmit(txBuf, now);
                    if (tx == null) {
                        break;
                    }
                    txBuf.flip();
                    byte[] raw = new byte[tx.length()];
                    txBuf.get(raw);
                    assertEquals(turnServerAddr, tx.to());
                    turn.handleFromClientRoute(tx.from(), raw, toA, toB);
                }

                // B's transmits go to A's relayed address on the TURN server.
                while (true) {
                    txBuf.clear();
                    TransmitInfo tx = agentB.pollTransmit(txBuf, now);
                    if (tx == null) {
                        break;
                    }
                    txBuf.flip();
                    byte[] raw = new byte[tx.length()];
                    txBuf.get(raw);
                    assertEquals(relayAddrA, tx.to());
                    byte[] wrapped = turn.handleFromPeer(tx.from(), raw);
                    if (wrapped != null) {
                        toA.add(new Packet(turnServerAddr, clientTurnSockA, wrapped));
                    }
                }

                boolean delivered = false;
                while (!toA.isEmpty()) {
                    Packet p = toA.poll();
                    rxBuf.clear();
                    rxBuf.put(p.bytes).flip();
                    dataBuf.clear();
                    agentA.handleRecv(streamA, compA, TransportType.UDP, p.from, p.to, rxBuf, dataBuf, now);
                    delivered = true;
                }
                while (!toB.isEmpty()) {
                    Packet p = toB.poll();
                    rxBuf.clear();
                    rxBuf.put(p.bytes).flip();
                    dataBuf.clear();
                    agentB.handleRecv(streamB, compB, TransportType.UDP, p.from, p.to, rxBuf, dataBuf, now);
                    delivered = true;
                }

                if (agentA.componentState(streamA, compA) == ComponentState.CONNECTED
                        && agentB.componentState(streamB, compB) == ComponentState.CONNECTED
                        && agentA.selectedPair(streamA, compA) != null
                        && agentB.selectedPair(streamB, compB) != null) {
                    break;
                }
                if (!delivered) {
                    long next = Math.min(waitA, waitB);
                    now = next > now ? next : now + 10 * ONE_MS;
                }
            }

            assertEquals(ComponentState.CONNECTED, agentA.componentState(streamA, compA));
            assertEquals(ComponentState.CONNECTED, agentB.componentState(streamB, compB));

            SelectedPair pairA = agentA.selectedPair(streamA, compA);
            assertNotNull(pairA);
            assertEquals(CandidateType.RELAYED, pairA.local().type());
            assertEquals(relayAddrA, pairA.local().address());
            assertNotNull(pairA.localTurn(), "Relayed SelectedPair must expose SelectedTurn");
            assertEquals(TransportType.UDP, pairA.localTurn().transport());
            assertEquals(clientTurnSockA, pairA.localTurn().localAddress());
            assertEquals(turnServerAddr, pairA.localTurn().remoteAddress());

            // Send a QUIC datagram A -> TURN -> B using sendData on the Relayed SelectedPair.
            byte[] quicFromA = new byte[1200];
            quicFromA[0] = (byte) 0xC3;
            for (int i = 1; i < quicFromA.length; i++) {
                quicFromA[i] = (byte) ((i * 7) & 0xff);
            }
            ByteBuffer inA = ByteBuffer.allocateDirect(quicFromA.length);
            inA.put(quicFromA).flip();
            ByteBuffer wireA = ByteBuffer.allocateDirect(quicFromA.length + 128);
            TransmitInfo txA = agentA.sendData(streamA, compA, inA, wireA, now);
            assertEquals(clientTurnSockA, txA.from());
            assertEquals(turnServerAddr, txA.to());
            assertTrue(txA.length() > quicFromA.length, "TURN framing overhead expected");
            wireA.flip();
            byte[] framedA = new byte[txA.length()];
            wireA.get(framedA);

            toA.clear();
            toB.clear();
            turn.handleFromClientRoute(txA.from(), framedA, toA, toB);
            assertEquals(1, toB.size());
            Packet deliveredToB = toB.poll();
            assertEquals(relayAddrA, deliveredToB.from);
            assertEquals(peerHostB, deliveredToB.to);

            rxBuf.clear();
            rxBuf.put(deliveredToB.bytes).flip();
            dataBuf.clear();
            RecvResult resB = agentB.handleRecv(streamB, compB, TransportType.UDP,
                    deliveredToB.from, deliveredToB.to, rxBuf, dataBuf, now);
            assertFalse(resB.handledAsIce());
            assertFalse(resB.hasMoreData());
            assertEquals(quicFromA.length, resB.dataLength());
            dataBuf.flip();
            byte[] gotB = new byte[resB.dataLength()];
            dataBuf.get(gotB);
            assertArrayEquals(quicFromA, gotB);

            // Send a QUIC datagram B -> TURN -> A and verify single-call inline TURN unwrapping on A.
            byte[] quicFromB = "quic-short-header-via-turn-relay".getBytes(StandardCharsets.UTF_8);
            quicFromB[0] = 0x41;
            ByteBuffer inB = ByteBuffer.allocateDirect(quicFromB.length);
            inB.put(quicFromB).flip();
            ByteBuffer wireB = ByteBuffer.allocateDirect(quicFromB.length + 64);
            TransmitInfo txB = agentB.sendData(streamB, compB, inB, wireB, now);
            assertEquals(peerHostB, txB.from());
            assertEquals(relayAddrA, txB.to());
            wireB.flip();
            byte[] rawB = new byte[txB.length()];
            wireB.get(rawB);
            byte[] wrappedForA = turn.handleFromPeer(txB.from(), rawB);
            assertNotNull(wrappedForA);

            rxBuf.clear();
            rxBuf.put(wrappedForA).flip();
            dataBuf.clear();
            RecvResult resA = agentA.handleRecv(streamA, compA, TransportType.UDP,
                    turnServerAddr, clientTurnSockA, rxBuf, dataBuf, now);
            assertFalse(resA.hasMoreData(), "Single TURN datagram should unwrap inline without trailing pollRecv");
            assertEquals(quicFromB.length, resA.dataLength());
            dataBuf.flip();
            byte[] gotA = new byte[resA.dataLength()];
            dataBuf.get(gotA);
            assertArrayEquals(quicFromB, gotA);

            // Graceful close must send TURN Refresh(Lifetime=0) DELETE and emit REMOVE_SOCKET + CLOSED.
            agentA.initiateClose(now + ONE_MS);
            boolean sawRemoveSocket = false;
            boolean sawClosed = false;
            long closeNow = now + ONE_MS;
            for (int i = 0; i < 64 && !sawClosed; i++) {
                List<PollEvent> events = new ArrayList<>();
                long wait = drainPoll(agentA, closeNow, events);
                for (PollEvent ev : events) {
                    if (ev.type() == PollEventType.REMOVE_SOCKET) {
                        sawRemoveSocket = true;
                        assertEquals(clientTurnSockA, ev.from());
                    } else if (ev.type() == PollEventType.CLOSED) {
                        sawClosed = true;
                    }
                }
                while (true) {
                    txBuf.clear();
                    TransmitInfo tx = agentA.pollTransmit(txBuf, closeNow);
                    if (tx == null) {
                        break;
                    }
                    txBuf.flip();
                    byte[] raw = new byte[tx.length()];
                    txBuf.get(raw);
                    byte[] reply = turn.handleFromClient(tx.from(), raw);
                    if (reply != null) {
                        rxBuf.clear();
                        rxBuf.put(reply).flip();
                        dataBuf.clear();
                        agentA.handleRecv(streamA, compA, TransportType.UDP, turnServerAddr, tx.from(),
                                rxBuf, dataBuf, closeNow);
                    }
                }
                closeNow = wait > closeNow ? wait : closeNow + 10 * ONE_MS;
            }
            assertTrue(turn.deleted, "TURN server must receive Refresh(Lifetime=0) DELETE on initiateClose");
            assertTrue(sawRemoveSocket, "Agent must emit REMOVE_SOCKET after TURN DELETE completes");
            assertTrue(sawClosed, "Agent must reach CLOSED state");
        }
    }

    private static long drainPoll(IceAgent agent, long now, List<PollEvent> collector) {
        for (int i = 0; i < 64; i++) {
            PollEvent ev = agent.poll(now);
            if (collector != null) {
                collector.add(ev);
            }
            if (ev.type() == PollEventType.WAIT_UNTIL) {
                return ev.waitUntilNanos();
            }
            if (ev.type() == PollEventType.CLOSED) {
                return now + 1_000_000_000L;
            }
        }
        return now + 10 * ONE_MS;
    }

    private static final class Packet {
        final InetSocketAddress from;
        final InetSocketAddress to;
        final byte[] bytes;

        Packet(InetSocketAddress from, InetSocketAddress to, byte[] bytes) {
            this.from = from;
            this.to = to;
            this.bytes = bytes;
        }
    }

    /** Minimal RFC 8489 / RFC 8656 in-memory UDP TURN server for deterministic unit testing. */
    private static final class MiniTurnServer {
        private final InetSocketAddress serverAddr;
        private final InetSocketAddress relayAddr;
        private final String realm;
        private final String nonce = "boson-test-nonce-1";
        private final byte[] key;
        private final Map<Integer, InetSocketAddress> channels = new HashMap<>();
        private final Map<InetSocketAddress, Integer> peerToChannel = new HashMap<>();
        boolean deleted;

        MiniTurnServer(InetSocketAddress serverAddr, InetSocketAddress relayAddr,
                String realm, String user, String pass) throws Exception {
            this.serverAddr = serverAddr;
            this.relayAddr = relayAddr;
            this.realm = realm;
            MessageDigest md5 = MessageDigest.getInstance("MD5");
            this.key = md5.digest((user + ":" + realm + ":" + pass).getBytes(StandardCharsets.UTF_8));
        }

        void handleFromClientRoute(InetSocketAddress clientAddr, byte[] raw,
                Queue<Packet> toClient, Queue<Packet> toPeer) throws Exception {
            // ChannelData: first two bits == 01 (0x4000..0x7FFF)
            if (raw.length >= 4 && (raw[0] & 0xC0) == 0x40) {
                int channel = ((raw[0] & 0xFF) << 8) | (raw[1] & 0xFF);
                int len = ((raw[2] & 0xFF) << 8) | (raw[3] & 0xFF);
                InetSocketAddress peer = channels.get(channel);
                if (peer != null && raw.length >= 4 + len) {
                    byte[] payload = new byte[len];
                    System.arraycopy(raw, 4, payload, 0, len);
                    toPeer.add(new Packet(relayAddr, peer, payload));
                }
                return;
            }
            int msgType = ((raw[0] & 0xFF) << 8) | (raw[1] & 0xFF);
            if (msgType == 0x0016) { // Send Indication
                Map<Integer, byte[]> attrs = parseAttrs(raw);
                InetSocketAddress peer = decodeXorAddr(attrs.get(0x0012));
                byte[] data = attrs.get(0x0013);
                if (peer != null && data != null) {
                    toPeer.add(new Packet(relayAddr, peer, data));
                }
                return;
            }
            byte[] reply = handleFromClient(clientAddr, raw);
            if (reply != null) {
                toClient.add(new Packet(serverAddr, clientAddr, reply));
            }
        }

        byte[] handleFromPeer(InetSocketAddress peerAddr, byte[] payload) throws Exception {
            Integer ch = peerToChannel.get(peerAddr);
            if (ch != null) {
                ByteBuffer bb = ByteBuffer.allocate(4 + payload.length);
                bb.putShort((short) ch.intValue());
                bb.putShort((short) payload.length);
                bb.put(payload);
                return bb.array();
            }
            byte[] txId = new byte[12];
            txId[0] = 0x55;
            ByteArrayOutputStream attrs = new ByteArrayOutputStream();
            writeAttr(attrs, 0x0012, encodeXorAddr(peerAddr));
            writeAttr(attrs, 0x0013, payload);
            return buildStun(0x0017, txId, attrs.toByteArray(), false);
        }

        byte[] handleFromClient(InetSocketAddress clientAddr, byte[] raw) throws Exception {
            if (raw.length < 20) {
                return null;
            }
            int msgType = ((raw[0] & 0xFF) << 8) | (raw[1] & 0xFF);
            byte[] txId = new byte[12];
            System.arraycopy(raw, 8, txId, 0, 12);
            Map<Integer, byte[]> attrs = parseAttrs(raw);

            if (msgType == 0x0003) { // Allocate Request
                if (!attrs.containsKey(0x0008)) {
                    ByteArrayOutputStream errAttrs = new ByteArrayOutputStream();
                    writeAttr(errAttrs, 0x0009, new byte[]{0, 0, 4, 1, 'U', 'n', 'a', 'u', 't', 'h'});
                    writeAttr(errAttrs, 0x0014, realm.getBytes(StandardCharsets.UTF_8));
                    writeAttr(errAttrs, 0x0015, nonce.getBytes(StandardCharsets.UTF_8));
                    return buildStun(0x0113, txId, errAttrs.toByteArray(), false);
                }
                ByteArrayOutputStream ok = new ByteArrayOutputStream();
                writeAttr(ok, 0x0016, encodeXorAddr(relayAddr));
                writeAttr(ok, 0x000D, intBytes(600));
                writeAttr(ok, 0x0020, encodeXorAddr(clientAddr));
                return buildStun(0x0103, txId, ok.toByteArray(), true);
            }
            if (msgType == 0x0008) { // CreatePermission
                return buildStun(0x0108, txId, new byte[0], true);
            }
            if (msgType == 0x0009) { // ChannelBind
                byte[] chBytes = attrs.get(0x000C);
                InetSocketAddress peer = decodeXorAddr(attrs.get(0x0012));
                if (chBytes != null && chBytes.length >= 2 && peer != null) {
                    int ch = ((chBytes[0] & 0xFF) << 8) | (chBytes[1] & 0xFF);
                    channels.put(ch, peer);
                    peerToChannel.put(peer, ch);
                }
                return buildStun(0x0109, txId, new byte[0], true);
            }
            if (msgType == 0x0004) { // Refresh
                byte[] lt = attrs.get(0x000D);
                int lifetime = (lt != null && lt.length == 4) ? ByteBuffer.wrap(lt).getInt() : 600;
                if (lifetime == 0) {
                    deleted = true;
                }
                ByteArrayOutputStream ok = new ByteArrayOutputStream();
                writeAttr(ok, 0x000D, intBytes(lifetime));
                return buildStun(0x0104, txId, ok.toByteArray(), true);
            }
            return null;
        }

        private byte[] buildStun(int type, byte[] txId, byte[] body, boolean sign) throws Exception {
            int msgLen = body.length + (sign ? 24 : 0);
            ByteBuffer bb = ByteBuffer.allocate(20 + msgLen);
            bb.putShort((short) type);
            bb.putShort((short) msgLen);
            bb.putInt(MAGIC_COOKIE);
            bb.put(txId);
            bb.put(body);
            if (sign) {
                Mac mac = Mac.getInstance("HmacSHA1");
                mac.init(new SecretKeySpec(key, "HmacSHA1"));
                mac.update(bb.array(), 0, 20 + body.length);
                byte[] digest = mac.doFinal();
                bb.putShort((short) 0x0008);
                bb.putShort((short) 20);
                bb.put(digest);
            }
            return bb.array();
        }

        private static Map<Integer, byte[]> parseAttrs(byte[] raw) {
            Map<Integer, byte[]> out = new HashMap<>();
            int msgLen = ((raw[2] & 0xFF) << 8) | (raw[3] & 0xFF);
            int pos = 20;
            int end = Math.min(raw.length, 20 + msgLen);
            while (pos + 4 <= end) {
                int attrType = ((raw[pos] & 0xFF) << 8) | (raw[pos + 1] & 0xFF);
                int attrLen = ((raw[pos + 2] & 0xFF) << 8) | (raw[pos + 3] & 0xFF);
                pos += 4;
                if (pos + attrLen > end) {
                    break;
                }
                byte[] val = new byte[attrLen];
                System.arraycopy(raw, pos, val, 0, attrLen);
                out.putIfAbsent(attrType, val);
                pos += (attrLen + 3) & ~3;
            }
            return out;
        }

        private static void writeAttr(ByteArrayOutputStream out, int type, byte[] value) {
            out.write((type >>> 8) & 0xFF);
            out.write(type & 0xFF);
            out.write((value.length >>> 8) & 0xFF);
            out.write(value.length & 0xFF);
            out.write(value, 0, value.length);
            int pad = (4 - (value.length % 4)) % 4;
            for (int i = 0; i < pad; i++) {
                out.write(0);
            }
        }

        private static byte[] intBytes(int v) {
            return ByteBuffer.allocate(4).putInt(v).array();
        }

        private static byte[] encodeXorAddr(InetSocketAddress addr) {
            byte[] ip = addr.getAddress().getAddress();
            int xPort = addr.getPort() ^ (MAGIC_COOKIE >>> 16);
            ByteBuffer bb = ByteBuffer.allocate(8);
            bb.put((byte) 0);
            bb.put((byte) 1); // IPv4
            bb.putShort((short) xPort);
            byte[] cookie = intBytes(MAGIC_COOKIE);
            for (int i = 0; i < 4; i++) {
                bb.put((byte) (ip[i] ^ cookie[i]));
            }
            return bb.array();
        }

        private static InetSocketAddress decodeXorAddr(byte[] val) throws Exception {
            if (val == null || val.length < 8 || val[1] != 1) {
                return null;
            }
            int xPort = ((val[2] & 0xFF) << 8) | (val[3] & 0xFF);
            int port = xPort ^ (MAGIC_COOKIE >>> 16);
            byte[] cookie = intBytes(MAGIC_COOKIE);
            byte[] ip = new byte[4];
            for (int i = 0; i < 4; i++) {
                ip[i] = (byte) (val[4 + i] ^ cookie[i]);
            }
            return new InetSocketAddress(InetAddress.getByAddress(ip), port);
        }
    }
}
