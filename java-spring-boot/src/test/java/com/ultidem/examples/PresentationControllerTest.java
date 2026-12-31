package com.ultidem.examples;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * The two rules in {@link PresentationController} that are hand-ported from
 * {@code @ultidem/sdk} rather than delegated to the verifier sidecar: the
 * canonical-origin rule and the presentation-body ceiling.
 */
class PresentationControllerTest {

  // --- canonicalOrigin -------------------------------------------------------

  @Test
  void httpsOrigins() {
    assertEquals("https://app.example.com", PresentationController.canonicalOrigin("https://App.Example.com/x"));
    assertEquals("https://app.example.com", PresentationController.canonicalOrigin("https://app.example.com:443/"));
    assertEquals("https://app.example.com:8443", PresentationController.canonicalOrigin("https://app.example.com:8443"));
  }

  @Test
  void httpAllowedForLoopbackAndOnion() {
    assertEquals("http://localhost:4004", PresentationController.canonicalOrigin("http://localhost:4004"));
    assertEquals("http://127.0.0.1:4004", PresentationController.canonicalOrigin("http://127.0.0.1:4004"));
    assertEquals("http://[::1]:4004", PresentationController.canonicalOrigin("http://[::1]:4004"));
    assertEquals("http://localhost", PresentationController.canonicalOrigin("http://localhost:80"));
    assertEquals("http://abcdefghij234567.onion",
        PresentationController.canonicalOrigin("http://abcdefghij234567.onion"));
  }

  /**
   * Plain http anywhere but loopback and .onion earns no Ultidem pseudonym, so
   * a site configured that way must refuse to start rather than fail at its
   * users' first sign-in.
   */
  @ParameterizedTest
  @ValueSource(strings = {
      "http://app.example.com",
      "http://app.example.com:4004",
      "http://192.168.1.10:4004",
      "http://onion", // ".onion" is a suffix rule, not a substring one
      "http://evil.example/.onion",
      "ftp://app.example.com",
      "https://user:pw@app.example.com",
      "not a url",
      "",
  })
  void rejectsNonOrigins(String baseUrl) {
    assertThrows(IllegalArgumentException.class, () -> PresentationController.canonicalOrigin(baseUrl));
  }

  // --- readLimited -----------------------------------------------------------
  //
  // The ceiling is enforced on the bytes actually READ: Content-Length is
  // attacker-authored and a chunked body has none, so neither bounds what the
  // process buffers.

  /** A stream that hands back short reads, the way a socket does. */
  private static final class ChunkedStream extends InputStream {
    private final byte[] data;
    private final int chunk;
    private int pos;

    ChunkedStream(byte[] data, int chunk) {
      this.data = data;
      this.chunk = chunk;
    }

    int consumed() {
      return pos;
    }

    @Override
    public int read() {
      return pos < data.length ? data[pos++] & 0xff : -1;
    }

    @Override
    public int read(byte[] into, int off, int len) {
      if (pos >= data.length) {
        return -1;
      }
      int take = Math.min(Math.min(len, chunk), data.length - pos);
      System.arraycopy(data, pos, into, off, take);
      pos += take;
      return take;
    }
  }

  private static byte[] bytes(int count) {
    byte[] out = new byte[count];
    java.util.Arrays.fill(out, (byte) 'x');
    return out;
  }

  @Test
  void bodyUnderTheLimit() throws IOException {
    byte[] body = "{\"nonce\":\"abc\"}".getBytes(StandardCharsets.UTF_8);
    assertArrayEquals(body, PresentationController.readLimited(new ByteArrayInputStream(body), 1024));
  }

  @Test
  void emptyBody() throws IOException {
    assertArrayEquals(new byte[0],
        PresentationController.readLimited(new ByteArrayInputStream(new byte[0]), 1024));
  }

  @Test
  void bodyOfExactlyTheLimit() throws IOException {
    assertArrayEquals(bytes(1024),
        PresentationController.readLimited(new ByteArrayInputStream(bytes(1024)), 1024));
    assertArrayEquals(bytes(1024),
        PresentationController.readLimited(new ChunkedStream(bytes(1024), 7), 1024));
  }

  @Test
  void oneByteOverTheLimit() throws IOException {
    assertNull(PresentationController.readLimited(new ByteArrayInputStream(bytes(1025)), 1024));
    assertNull(PresentationController.readLimited(new ChunkedStream(bytes(1025), 7), 1024));
  }

  @Test
  void neverBuffersPastTheLimit() throws IOException {
    // A 10 MB body against a 1 KB ceiling: what matters is that the reader
    // stops, rather than materialising 10 MB and measuring it afterwards.
    ChunkedStream stream = new ChunkedStream(bytes(10 * 1024 * 1024), 4096);
    assertNull(PresentationController.readLimited(stream, 1024));
    assertTrue(stream.consumed() <= 1024 + 4096, "consumed " + stream.consumed());
  }

  @Test
  void defaultLimitIsTheWireContractCeiling() throws IOException {
    assertEquals(80 * 1024, PresentationController.PRESENTATION_BODY_LIMIT);
    assertNull(PresentationController.readLimited(
        new ByteArrayInputStream(bytes(PresentationController.PRESENTATION_BODY_LIMIT + 1)),
        PresentationController.PRESENTATION_BODY_LIMIT));
  }
}
