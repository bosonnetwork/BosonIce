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
 * Immutable RFC 8445 ICE username fragment and password pair for an ICE stream.
 */
public final class IceCredentials {
    private static final int DEFAULT_UFRAG_LENGTH = 8;
    private static final int DEFAULT_PASSWORD_LENGTH = 24;

    private final String ufrag;
    private final String password;

    /**
     * Creates an ICE credential pair.
     *
     * @param ufrag the non-empty ICE username fragment
     * @param password the non-empty ICE password
     * @throws IllegalArgumentException if {@code ufrag} or {@code password} is null or empty
     */
    public IceCredentials(String ufrag, String password) {
        if (ufrag == null || ufrag.isEmpty()) {
            throw new IllegalArgumentException("ufrag must not be null or empty");
        }
        if (password == null || password.isEmpty()) {
            throw new IllegalArgumentException("password must not be null or empty");
        }
        this.ufrag = ufrag;
        this.password = password;
    }

    /**
     * Generates a random RFC 8445-compliant credential pair using {@code rice-proto}'s
     * random ICE character generator.
     *
     * @return a newly generated credential pair
     */
    public static IceCredentials random() {
        return new IceCredentials(
                IceAgent.randomString(DEFAULT_UFRAG_LENGTH),
                IceAgent.randomString(DEFAULT_PASSWORD_LENGTH));
    }

    /**
     * Returns the ICE username fragment.
     *
     * @return the username fragment
     */
    public String ufrag() {
        return ufrag;
    }

    /**
     * Returns the ICE password.
     *
     * @return the password
     */
    public String password() {
        return password;
    }

    @Override
    public boolean equals(Object other) {
        if (this == other) {
            return true;
        }
        if (!(other instanceof IceCredentials)) {
            return false;
        }
        IceCredentials that = (IceCredentials) other;
        return ufrag.equals(that.ufrag) && password.equals(that.password);
    }

    @Override
    public int hashCode() {
        return Objects.hash(ufrag, password);
    }

    @Override
    public String toString() {
        return "IceCredentials[ufrag=" + ufrag + "]";
    }
}
