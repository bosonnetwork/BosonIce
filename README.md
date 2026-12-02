# BosonIce

Socket-independent Java 11+ JNI bindings for Rust [`rice-proto`](https://github.com/ystreet/librice)
(RFC 8445 ICE, RFC 8489 STUN, and RFC 8656 TURN over UDP and TCP).

## Highlights

- **Zero Java runtime dependencies** (plain Java 11+ classes, Android API 33+ and R8 friendly).
- **Strict sans-I/O:** owns no sockets, threads, event loops, or clocks. Callers drive I/O and
  pass monotonic nanosecond timestamps (`nowNanos >= 0`).
- **Direct `ByteBuffer` packet I/O** with lossless `BUFFER_TOO_SHORT` retry semantics.
- **Pure-Rust native core:** statically links `rice-proto 0.4.3` with default TLS features disabled
  (57 permissive-licensed pure-Rust crates; zero OpenSSL, C++, or ring dependencies).
- **Desktop + Android packaging:** classifier JARs (`macos-aarch64`, `linux-x86_64`, `linux-aarch64`,
  `windows-x86_64`, `windows-aarch64`) and Android API 33+ `arm64-v8a` AAR (16 KB page aligned).

## Building & Testing (Host)

```sh
mvn verify
```

Tests run under `-Xcheck:jni` and validate both the ICE/STUN/TURN state machines and the isolated
native loader ABI/version mismatch fixtures.

## Cross-Building All Six Platforms

```sh
python3 native/scripts/build_native.py --all
mvn -Pdistribution verify -Dgpg.skip=true
```

This builds and verifies `linux-x86_64`, `linux-aarch64` (AlmaLinux 8.10 / glibc 2.28 Docker),
`macos-aarch64` (macOS 11.0), `android-aarch64` (`arm64-v8a`, API 33+, 16 KB page aligned),
`windows-x86_64`, and `windows-aarch64` (Windows 10 static CRT via `cargo-xwin` Docker),
checks exported JNI symbols and platform baselines for every binary, and packages all five
desktop classifier JARs plus the Android AAR.

To build a single target (for example Android ARM64 only):

```sh
python3 native/scripts/build_native.py --target android-arm64
mvn -Pandroid verify
```

## Upstream `rice-proto 0.4.3` Notes

- RFC 7675 consent freshness is not implemented upstream; upper layers (such as QUIC) should
  maintain path liveness and NAT pinholes via their own keepalives.
- In-place ICE restart is not supported on an existing stream/component; create a fresh `IceAgent`
  for network handovers.
- Upstream's ICE-TCP peer candidate `TcpBuffer` has a split-read framing quirk; UDP host,
  server-reflexive, TURN-UDP, and TURN-TCP allocations are unaffected.
