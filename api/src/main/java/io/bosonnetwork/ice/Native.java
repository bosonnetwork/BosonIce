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

import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.UnknownHostException;
import java.nio.ByteBuffer;

/** JNI entry points and address marshaling helpers for BosonIce. */
final class Native {
    static {
        NativeLoader.load();
    }

    private Native() {
    }

    /* Called from JNI. */
    static InetSocketAddress socketAddress(byte[] ip, int port, int scopeId) {
        try {
            InetAddress address = (ip.length == 16 && scopeId > 0)
                    ? Inet6Address.getByAddress(null, ip, scopeId)
                    : InetAddress.getByAddress(ip);
            return new InetSocketAddress(address, port);
        } catch (UnknownHostException error) {
            throw new IllegalStateException("Invalid IP address bytes from native code", error);
        }
    }

    static void checkSocketAddress(InetSocketAddress address) {
        if (address == null || address.isUnresolved() || address.getAddress() == null) {
            throw new IllegalArgumentException("Socket address must be non-null and resolved");
        }
    }

    static byte[] addressBytes(InetSocketAddress address) {
        checkSocketAddress(address);
        return address.getAddress().getAddress();
    }

    static int scopeId(InetSocketAddress address) {
        InetAddress ip = address.getAddress();
        if (ip instanceof Inet6Address) {
            return ((Inet6Address) ip).getScopeId();
        }
        return 0;
    }

    static void checkDirect(ByteBuffer buffer, String name, boolean allowNull) {
        if (buffer == null) {
            if (!allowNull) {
                throw new IllegalArgumentException(name + " must not be null");
            }
            return;
        }
        if (!buffer.isDirect()) {
            throw new IllegalArgumentException(name + " must be a direct ByteBuffer");
        }
    }

    static void checkWritableDirect(ByteBuffer buffer, String name, boolean allowNull) {
        checkDirect(buffer, name, allowNull);
        if (buffer != null && buffer.isReadOnly()) {
            throw new IllegalArgumentException(name + " must be writable");
        }
    }

    static void checkStatus(int rc) {
        if (rc < 0) {
            throw new IceException(rc);
        }
    }

    static native int bindingAbi();

    static native String bindingVersion();

    static native String version();

    static native boolean init();

    static native void free(long handle);

    static native String randomString(int length);

    static native Candidate candidateParseSdp(String sdp);

    static native String candidateToSdp(int componentId, int candidateType, int transport,
            int tcpType, long priority,
            byte[] addr, int port, int scopeId,
            byte[] baseAddr, int basePort, int baseScopeId,
            byte[] relatedAddr, int relatedPort, int relatedScopeId,
            String foundation);

    static native long agentNew(boolean controlling, boolean trickleIce,
            boolean hasTimingAdvance, long timingAdvanceNanos,
            boolean hasRetransmits, long rtoInitialNanos, long rtoMaxNanos,
            int rtoRetransmits, long rtoFinalTimeoutNanos);

    static native boolean agentControlling(long handle);

    static native long agentTimingAdvanceNanos(long handle);

    static native int agentSetTimingAdvanceNanos(long handle, long nanos);

    static native int agentSetRequestRetransmits(long handle, long initialNanos, long maxNanos,
            int retransmits, long finalTimeoutNanos);

    static native int agentAddStream(long handle);

    static native int agentAddComponent(long handle, int streamId);

    static native int streamSetLocalCredentials(long handle, int streamId, String ufrag, String password);

    static native IceCredentials streamGetLocalCredentials(long handle, int streamId);

    static native int streamSetRemoteCredentials(long handle, int streamId, String ufrag, String password);

    static native IceCredentials streamGetRemoteCredentials(long handle, int streamId);

    static native int componentGatherCandidates(long handle, int streamId, int componentId,
            int[] socketTransports, byte[][] socketAddrs, int[] socketPorts, int[] socketScopes,
            int[] stunTransports, byte[][] stunAddrs, int[] stunPorts, int[] stunScopes,
            int[] turnClientTransports, int[] turnAllocTransports,
            boolean[] turnIpv4, boolean[] turnIpv6,
            byte[][] turnLocalAddrs, int[] turnLocalPorts, int[] turnLocalScopes,
            byte[][] turnServerAddrs, int[] turnServerPorts, int[] turnServerScopes,
            String[] turnUsernames, String[] turnPasswords);

    static native int streamAddLocalCandidate(long handle, int streamId,
            int componentId, int candidateType, int transport, int tcpType, long priority,
            byte[] addr, int port, int scopeId,
            byte[] baseAddr, int basePort, int baseScopeId,
            byte[] relatedAddr, int relatedPort, int relatedScopeId,
            String foundation);

    static native int streamEndOfLocalCandidates(long handle, int streamId);

    static native int streamAddRemoteCandidate(long handle, int streamId,
            int componentId, int candidateType, int transport, int tcpType, long priority,
            byte[] addr, int port, int scopeId,
            byte[] baseAddr, int basePort, int baseScopeId,
            byte[] relatedAddr, int relatedPort, int relatedScopeId,
            String foundation);

    static native int streamEndOfRemoteCandidates(long handle, int streamId);

    static native int streamAllocatedSocket(long handle, int streamId, int componentId,
            int transport,
            byte[] fromAddr, int fromPort, int fromScopeId,
            byte[] toAddr, int toPort, int toScopeId,
            byte[] localAddr, int localPort, int localScopeId,
            long nowNanos);

    static native int componentState(long handle, int streamId, int componentId);

    static native SelectedPair componentSelectedPair(long handle, int streamId, int componentId);

    static native int agentClose(long handle, long nowNanos);

    static native PollEvent agentPoll(long handle, long nowNanos);

    static native TransmitInfo agentPollTransmit(long handle, long nowNanos,
            ByteBuffer out, int outPos, int outLen);

    static native RecvResult streamHandleRecv(long handle, int streamId, int componentId,
            int transport,
            byte[] fromAddr, int fromPort, int fromScopeId,
            byte[] toAddr, int toPort, int toScopeId,
            ByteBuffer packet, int packetPos, int packetLen,
            ByteBuffer dataOut, int dataOutPos, int dataOutLen,
            long nowNanos);

    static native long streamHandleRecvInPlace(long handle, int streamId, int componentId,
            int transport,
            byte[] fromAddr, int fromPort, int fromScopeId,
            byte[] toAddr, int toPort, int toScopeId,
            ByteBuffer packet, int packetPos, int packetLen,
            ByteBuffer dataOut, int dataOutPos, int dataOutLen,
            long nowNanos);

    static native PendingPacket streamPollRecv(long handle, int streamId,
            ByteBuffer dataOut, int dataOutPos, int dataOutLen);

    static native TransmitInfo componentSendData(long handle, int streamId, int componentId,
            ByteBuffer payload, int payloadPos, int payloadLen,
            ByteBuffer packetOut, int packetOutPos, int packetOutLen,
            long nowNanos);

    static native int componentSendDataCached(long handle, int streamId, int componentId,
            ByteBuffer payload, int payloadPos, int payloadLen,
            ByteBuffer packetOut, int packetOutPos, int packetOutLen,
            long nowNanos, long expectedRouteVersion,
            TransmitInfo[] routeInfoOut, long[] routeVersionOut);
}
