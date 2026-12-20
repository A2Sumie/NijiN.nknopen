// SPDX-License-Identifier: Apache-2.0
package org.nknopen.android.proto;

import java.io.Closeable;
import java.io.IOException;

/**
 * Reliable full-duplex byte stream carrying NKNS v1 frames
 * (Android USB CDC-ACM host, in-process virtual Z8 mock, or host streams).
 */
public interface ByteStreamTransport extends Closeable {

    /**
     * Reads up to {@code len} bytes into {@code buf} starting at {@code off}.
     * Returns the number of bytes read (&gt; 0), or 0 on timeout.
     * Throws {@link IOException} on EOF, disconnect, or transport failure.
     */
    int read(byte[] buf, int off, int len, int timeoutMs) throws IOException;

    /**
     * Writes all {@code len} bytes from {@code buf} starting at {@code off}.
     * Throws {@link IOException} on timeout, disconnect, or transport failure.
     */
    void write(byte[] buf, int off, int len, int timeoutMs) throws IOException;

    @Override
    void close() throws IOException;

    /** Short human-readable transport description for telemetry and manifests. */
    String describe();
}
