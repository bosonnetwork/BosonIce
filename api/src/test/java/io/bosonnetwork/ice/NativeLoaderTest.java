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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

class NativeLoaderTest {
    @Test
    void classifierDetection() {
        assertEquals("macos-aarch64", NativeLoader.classifier("Mac OS X", "aarch64", "OpenJDK 64-Bit", "OpenJDK"));
        assertEquals("macos-aarch64", NativeLoader.classifier("Darwin", "arm64", "OpenJDK 64-Bit", "OpenJDK"));
        assertEquals("linux-x86_64", NativeLoader.classifier("Linux", "amd64", "OpenJDK 64-Bit", "OpenJDK"));
        assertEquals("linux-aarch64", NativeLoader.classifier("Linux", "aarch64", "OpenJDK 64-Bit", "OpenJDK"));
        assertEquals("windows-x86_64", NativeLoader.classifier("Windows 11", "amd64", "OpenJDK 64-Bit", "OpenJDK"));
        assertEquals("windows-aarch64", NativeLoader.classifier("Windows 11", "aarch64", "OpenJDK 64-Bit", "OpenJDK"));
        assertEquals("android-aarch64", NativeLoader.classifier("Linux", "aarch64", "Dalvik", "Android Runtime"));

        assertThrows(UnsatisfiedLinkError.class,
                () -> NativeLoader.classifier("Mac OS X", "x86_64", "OpenJDK", "OpenJDK"));
        assertThrows(UnsatisfiedLinkError.class,
                () -> NativeLoader.classifier("Linux", "riscv64", "OpenJDK", "OpenJDK"));
    }

    @Test
    void linkerDispatch() {
        List<String> calls = new ArrayList<>();
        NativeLoader.Linker recording = new NativeLoader.Linker() {
            @Override
            public void load(String path) {
                calls.add("load:" + path);
            }

            @Override
            public void loadLibrary(String name) {
                calls.add("loadLibrary:" + name);
            }
        };

        NativeLoader.loadLibrary("/tmp/custom.so", null, recording);
        assertEquals(List.of("load:" + new File("/tmp/custom.so").getAbsolutePath()), calls);

        calls.clear();
        NativeLoader.loadLibrary(null, "android-aarch64", recording);
        assertEquals(List.of("loadLibrary:boson_ice"), calls);

        assertThrows(UnsatisfiedLinkError.class, () -> NativeLoader.loadLibrary("", null, recording));
    }

    @Test
    void loaderFixturesRejectMismatchedArtifacts() throws Exception {
        String fixtureDirProp = System.getProperty("boson.ice.test.libraries");
        if (fixtureDirProp == null || fixtureDirProp.isEmpty()) {
            return;
        }
        Path fixtureDir = Path.of(fixtureDirProp);
        if (!Files.isDirectory(fixtureDir)) {
            return;
        }

        assertStubRejected(fixtureDir, "loader_abi", "Binding ABI mismatch");
        assertStubRejected(fixtureDir, "loader_version", "Binding version mismatch");
        assertStubRejected(fixtureDir, "loader_upstream", "Binding requires rice-proto");
        assertStubRejected(fixtureDir, "loader_legacy", "no binding ABI metadata");
    }

    private static void assertStubRejected(Path fixtureDir, String baseName, String expectedFragment)
            throws IOException, InterruptedException {
        Path lib = fixtureDir.resolve(System.mapLibraryName(baseName));
        assertTrue(Files.isRegularFile(lib), "Missing loader fixture: " + lib);

        String javaBin = Path.of(System.getProperty("java.home"), "bin", "java").toString();
        String classpath = System.getProperty("java.class.path");

        ProcessBuilder pb = new ProcessBuilder(
                javaBin,
                "-Xcheck:jni",
                "-Dboson.ice.library=" + lib.toAbsolutePath(),
                "-cp", classpath,
                ProbeMain.class.getName());
        pb.redirectErrorStream(true);
        Process process = pb.start();
        String output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        int code = process.waitFor();
        assertNotEquals(0, code, "Expected failure for " + baseName + ", output=" + output);
        assertTrue(output.contains(expectedFragment),
                "Expected '" + expectedFragment + "' for " + baseName + ", got:\n" + output);
    }

    public static final class ProbeMain {
        public static void main(String[] args) {
            IceAgent.version();
        }
    }
}
