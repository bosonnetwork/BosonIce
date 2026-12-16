# BosonIce

Socket-independent Java JNI bindings for Rust [`rice-proto`](https://github.com/ystreet/librice)
`0.4.3` (RFC 8445 ICE, RFC 8489 STUN, and RFC 8656 TURN over UDP and TCP).

BosonIce provides a vanilla Java 11+ wrapper around `rice-proto` with zero Java
runtime dependencies and a strict sans-I/O design. Packet I/O operates on direct
`ByteBuffer`s, including zero-allocation hot-path overloads for in-place receive
unwrapping and cached transmit routing. The native library is built from pure
Rust and C with no OpenSSL, C++, or `ring` dependencies.

## Supported Platforms

| Platform | Artifact / Classifier | Runtime Baseline |
| --- | --- | --- |
| Linux x86_64 | `boson-ice-native` (`linux-x86_64`) | glibc 2.28+, static libgcc |
| Linux ARM64 | `boson-ice-native` (`linux-aarch64`) | glibc 2.28+, static libgcc |
| macOS ARM64 | `boson-ice-native` (`macos-aarch64`) | macOS 11.0+ |
| Windows x86_64 | `boson-ice-native` (`windows-x86_64`) | Windows 10+, static CRT |
| Windows ARM64 | `boson-ice-native` (`windows-aarch64`) | Windows 10+, static CRT |
| Android ARM64 | `boson-ice-android` (AAR, `arm64-v8a`) | Android API 33+, 16 KB page aligned |

All artifacts share the same four-part version (`<rice-proto-version>.<release>`,
e.g. `0.4.3.1`). Upstream `rice-proto` (default TLS features disabled) and all
transitive Rust crates are statically linked, and all non-JNI symbols are hidden
so the library coexists cleanly with other native libraries in the same process.

## Installation

### Desktop JVM (Maven)

Add the Java API artifact together with the native classifier(s) for your target
platform(s). Multiple desktop classifiers can coexist on the same classpath.

```xml
<dependency>
    <groupId>io.bosonnetwork</groupId>
    <artifactId>boson-ice</artifactId>
    <version>0.4.3.1</version>
</dependency>
<dependency>
    <groupId>io.bosonnetwork</groupId>
    <artifactId>boson-ice-native</artifactId>
    <version>0.4.3.1</version>
    <classifier>macos-aarch64</classifier>
    <scope>runtime</scope>
</dependency>
```

### Android (Gradle)

The AAR bundles `jni/arm64-v8a/libboson_ice.so`, R8/ProGuard keep rules for
JNI entry points, and pulls in `boson-ice` transitively:

```groovy
dependencies {
    implementation 'io.bosonnetwork:boson-ice-android:0.4.3.1'
}
```

## Quick Start

Like `rice-proto`, BosonIce drives the ICE/STUN/TURN state machine while your
application owns sockets, event loops, and timers:

```java
long startNanos = System.nanoTime();
IceConfig config = IceConfig.builder()
        .controlling(true)
        .trickleIce(true)
        .build();

try (IceAgent agent = new IceAgent(config)) {
    int streamId = agent.addStream();
    int compId = agent.addComponent(streamId);
    agent.setLocalCredentials(streamId, IceCredentials.random());

    // Begin gathering host and server-reflexive candidates (plus optional TURN servers):
    agent.gatherCandidates(
            streamId,
            compId,
            List.of(LocalSocket.udp(localUdpAddress)),
            List.of(StunServer.udp(stunServerAddress)),
            List.of());

    ByteBuffer outgoing = ByteBuffer.allocateDirect(2048);
    ByteBuffer incoming = ByteBuffer.allocateDirect(2048);
    ByteBuffer dataOut = ByteBuffer.allocateDirect(2048);
    RecvOutcome recvOutcome = new RecvOutcome();
    TransmitRoute txRoute = new TransmitRoute();

    long nowNanos = Math.max(0L, System.nanoTime() - startNanos);

    // 1. Poll ICE events until WAIT_UNTIL (then schedule a timer for event.waitUntilNanos()):
    PollEvent event;
    while ((event = agent.poll(nowNanos)).type() != PollEventType.WAIT_UNTIL) {
        switch (event.type()) {
            case GATHERED_CANDIDATE:
                // Signal event.candidate() (or event.candidate().toSdpString()) to peer.
                break;
            case GATHERING_COMPLETE:
                agent.endOfLocalCandidates(streamId);
                break;
            case SELECTED_PAIR:
                SelectedPair pair = event.selectedPair();
                break;
            case COMPONENT_STATE_CHANGE:
                ComponentState state = event.componentState();
                break;
            case ALLOCATE_SOCKET:
                // For TURN-TCP, open a TCP socket from event.from() to event.to(),
                // then report it via agent.allocatedSocket(...).
                break;
            default:
                break;
        }
    }

    // 2. Drain outgoing STUN/TURN wire packets:
    TransmitInfo tx;
    while ((tx = agent.pollTransmit(outgoing.clear(), nowNanos)) != null) {
        outgoing.flip();
        // Send outgoing[0..limit) on tx.transport() from tx.from() to tx.to().
    }

    // 3. Feed received wire packets (in-place zero-copy unwrap when possible):
    // agent.handleRecv(streamId, compId, TransportType.UDP,
    //         remoteAddr, localAddr, incoming, dataOut.clear(), nowNanos, recvOutcome);
    // If recvOutcome.dataLength() > 0, read [dataOffset, dataOffset + dataLength) from
    // incoming (when recvOutcome.isInPlace()) or dataOut.

    // 4. Send application payloads over the selected pair (cached route):
    // int written = agent.sendData(streamId, compId, payload, outgoing.clear(), nowNanos, txRoute);
    // If written > 0, send outgoing[0..written) using txRoute.transport()/from()/to().
}
```

See the JUnit suite under `api/src/test/java/io/bosonnetwork/ice/` for complete
working examples covering direct UDP handshakes, trickle ICE, SDP candidate
round-trips, TURN UDP/TCP relays, zero-allocation hot paths, graceful close,
and native loader validation.

## Key API Notes

- **Strict sans-I/O and monotonic clock:** BosonIce owns no sockets, threads,
  event loops, or clocks. Callers drive all UDP/TCP I/O and timers and pass
  nonnegative monotonic nanosecond timestamps (`nowNanos >= 0`) derived from a
  captured epoch (for example `Math.max(0L, System.nanoTime() - startNanos)`).
  Do not pass raw `System.nanoTime()` directly because it may be negative.
- **Direct `ByteBuffer` I/O and zero-allocation hot paths:** `pollTransmit`,
  `handleRecv`, `pollRecv`, and `sendData` require direct `ByteBuffer`s and
  operate on `[position, limit)`. Convenience overloads return `TransmitInfo`,
  `RecvResult`, and `PendingPacket`. High-throughput callers can reuse a
  per-thread `RecvOutcome` (in-place zero-copy unwrap for direct UDP and TURN
  ChannelData) and `TransmitRoute` (cached 5-tuple route refreshed only on
  selected-pair switches). Undersized output buffers throw `IceException` with
  `IceError.BUFFER_TOO_SHORT` and `requiredCapacity()` without losing queued
  packets.
- **Resource lifecycle and concurrency:** `IceAgent` owns native memory,
  implements `AutoCloseable`, and synchronizes native calls per agent instance.
  To cleanly release TURN allocations (`Refresh` with lifetime 0), call
  `initiateClose(nowNanos)` and drain `poll()` / `pollTransmit()` until
  `PollEventType.CLOSED`, then call `close()` to free native memory.
- **Native library loading:** On desktop JVMs, the bundled library is extracted
  once into an account-private content-addressed cache (`%LOCALAPPDATA%` on
  Windows, `$XDG_CACHE_HOME` / `~/.cache` on Linux, or `java.io.tmpdir`) and
  verified by SHA-256 and ownership/ACL checks, followed by ABI, binding
  version, and `rice-proto` version checks. Two optional system properties
  override loading behavior:
  - `-Dboson.ice.library=/absolute/path/to/libboson_ice.{so,dylib,dll}`: load
    an explicit library directly.
  - `-Dboson.ice.tmpdir=/path/to/dir`: override the cache base directory.
  - On Android, the loader calls `System.loadLibrary("boson_ice")`.
- **Upstream `rice-proto 0.4.3` notes:**
  - Builds pin a Boson-maintained `rice-proto 0.4.3` revision in
    [native/rice.json](native/rice.json) carrying fixes for TURN-TCP framing,
    multi-TURN gathering, graceful close during gathering, and RFC 8839
    foundations.
  - RFC 7675 consent freshness is not implemented upstream; upper layers (such
    as QUIC) should maintain path liveness and NAT pinholes via their own
    keepalives.
  - In-place ICE restart is not supported on an existing stream/component;
    create a fresh `IceAgent` for network handovers.
  - Upstream's ICE-TCP peer candidate `TcpBuffer` has a split-read framing
    quirk; UDP host, server-reflexive, TURN-UDP, and TURN-TCP allocations are
    unaffected.

## Building from Source

### Host Development Build

Requirements: JDK 11+, Maven 3.9.2+ (or `./mvnw`), Rust 1.85+ (with
`llvm-tools`), CMake 3.22+, and a C compiler.

```sh
rustup component add llvm-tools
mvn verify     # build host native library + Java API, run JNI tests (-Xcheck:jni) and JavaDoc
mvn install    # build and install host artifacts into ~/.m2/repository
```

Useful options:
- `mvn -Dnative.skip=true verify`: skip CMake and reuse the existing
  `native/target/native-install` output during Java-only iteration.
- Note: run `mvn package`, `mvn verify`, or `mvn install` (not plain `mvn test`),
  because the API tests consume the classifier JAR attached during `package`.

### Multi-Platform Distribution Build

Cross-building all six targets uses `native/scripts/build_native.py` (CMake
locally for macOS/Android and inside Docker for Linux/Windows), verifies
exported JNI symbols, embedded binding version, and platform baselines (`glibc
2.28`, `macOS 11.0`, `Android API 33` with 16 KB alignment, `Windows 10` static
CRT), and stages outputs into `.build/staged/` for pure Maven packaging.

One-time cross-build setup (for example on Apple Silicon macOS):

```sh
rustup component add llvm-tools
rustup target add aarch64-linux-android

# Install Android NDK >= 30.0.16248370 (or set ANDROID_NDK_HOME), then build Docker images:
docker buildx build --platform linux/arm64 -f native/docker/Dockerfile.windows \
    -t boson-ice-toolchain:windows-arm64 --load native/docker
docker buildx build --platform linux/arm64 -f native/docker/Dockerfile.linux \
    -t boson-ice-toolchain:linux-arm64 --load native/docker
docker buildx build --platform linux/amd64 -f native/docker/Dockerfile.linux \
    -t boson-ice-toolchain:linux-amd64 --load native/docker
```

Build and package all six platforms:

```sh
# 1. Cross-build all six native libraries into .build/staged/
python3 native/scripts/build_native.py --all

# 2. Package, test (-Xcheck:jni), and install all distribution artifacts locally
mvn -Pdistribution install
```

Pass `-Dgpg.skip=true` for an unsigned local install if no GPG key is
configured, or run `mvn -Pdistribution deploy` to GPG-sign and upload a
validated deployment bundle to Maven Central Portal (`autoPublish=false`).

To build a single target (for example Android ARM64 only):

```sh
python3 native/scripts/build_native.py --target android-arm64
mvn -Pandroid verify
```

To refresh `native/Cargo.lock` or third-party license notices under
`native/notices/` after updating `native/rice.json`:

```sh
python3 native/scripts/build_native.py --update-lock
python3 native/scripts/build_native.py --update-notices
```

## License

BosonIce Java, JNI, and Rust FFI glue sources are licensed under the
[MIT License](LICENSE). Statically linked `rice-proto 0.4.3` (including
`stun-proto` and `turn-client-proto`, dual-licensed under MIT OR Apache-2.0)
and transitive Rust dependency notices are included in [NOTICE](NOTICE) and
packaged inside every native JAR and AAR under `META-INF/boson-ice-native/`.
