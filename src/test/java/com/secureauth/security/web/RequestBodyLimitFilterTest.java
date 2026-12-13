package com.secureauth.security.web;

import static org.assertj.core.api.Assertions.assertThat;

import com.secureauth.config.properties.RequestLimitsProperties;
import jakarta.servlet.ReadListener;
import jakarta.servlet.ServletInputStream;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

class RequestBodyLimitFilterTest {

    private static final int LIMIT = 32;
    private static final RequestLimitsProperties PROPERTIES =
            new RequestLimitsProperties(LIMIT, 8, 256, 8);

    @Test
    void acceptsBodyBelowLimit() throws Exception {
        byte[] body = "small-body".getBytes(StandardCharsets.UTF_8);

        Result result = run(request(body));

        assertThat(result.response().getStatus()).isEqualTo(200);
        assertThat(result.servlet().invocations()).isEqualTo(1);
        assertThat(result.servlet().body()).isEqualTo(body);
    }

    @Test
    void acceptsBodyExactlyAtLimit() throws Exception {
        byte[] body = bodyOfSize(LIMIT);

        Result result = run(request(body));

        assertThat(result.response().getStatus()).isEqualTo(200);
        assertThat(result.servlet().invocations()).isEqualTo(1);
        assertThat(result.servlet().body()).hasSize(LIMIT);
    }

    @Test
    void rejectsBodyAboveLimitBeforeInvokingDownstream() throws Exception {
        Result result = run(request(bodyOfSize(LIMIT + 1)));

        assertThat(result.response().getStatus()).isEqualTo(413);
        assertThat(result.response().getContentType()).startsWith("application/problem+json");
        assertThat(result.response().getContentAsString()).contains("exceeds the allowed size");
        assertThat(result.servlet().invocations()).isZero();
    }

    @Test
    void rejectsChunkedBodyUsingBoundedReads() throws Exception {
        CountingServletInputStream stream = new CountingServletInputStream(LIMIT * 4);
        UnknownLengthRequest request = new UnknownLengthRequest(
                baseRequest("application/json"), stream);

        Result result = run(request);

        assertThat(result.response().getStatus()).isEqualTo(413);
        assertThat(result.servlet().invocations()).isZero();
        assertThat(stream.bytesRead()).isEqualTo(LIMIT + 1);
    }

    @Test
    void rejectsBodyWhenContentLengthUnderstatesActualBytes() throws Exception {
        byte[] body = bodyOfSize(LIMIT + 8);
        MockHttpServletRequest base = request(body);
        UnderstatedLengthRequest request = new UnderstatedLengthRequest(base, 4);

        Result result = run(request);

        assertThat(result.response().getStatus()).isEqualTo(413);
        assertThat(result.servlet().invocations()).isZero();
    }

    @Test
    void rejectsDeclaredOversizedBodyWithoutReadingIt() throws Exception {
        NoReadRequest request = new NoReadRequest(baseRequest("application/json"), LIMIT + 1);

        Result result = run(request);

        assertThat(result.response().getStatus()).isEqualTo(413);
        assertThat(result.servlet().invocations()).isZero();
        assertThat(request.readAttempted()).isFalse();
    }

    @Test
    void acceptsRequestWithoutBody() throws Exception {
        MockHttpServletRequest request = baseRequest("application/json");
        request.setContent(new byte[0]);

        Result result = run(request);

        assertThat(result.response().getStatus()).isEqualTo(200);
        assertThat(result.servlet().invocations()).isEqualTo(1);
        assertThat(result.servlet().body()).isEmpty();
    }

    @Test
    void doesNotBufferMultipartRequests() throws Exception {
        byte[] body = "multipart-body".getBytes(StandardCharsets.UTF_8);
        MockHttpServletRequest request = request(body);
        request.setContentType("multipart/form-data; boundary=test");

        Result result = run(request);

        assertThat(result.response().getStatus()).isEqualTo(200);
        assertThat(result.servlet().invocations()).isEqualTo(1);
        assertThat(result.servlet().body()).isEqualTo(body);
    }

    @Test
    void rejectsOversizedMultipartWithDeclaredLength() throws Exception {
        MockHttpServletRequest request = request(bodyOfSize(LIMIT + 1));
        request.setContentType("multipart/form-data; boundary=test");

        Result result = run(request);

        assertThat(result.response().getStatus()).isEqualTo(413);
        assertThat(result.servlet().invocations()).isZero();
    }

    private static Result run(HttpServletRequest request) throws Exception {
        CapturingServlet servlet = new CapturingServlet();
        MockHttpServletResponse response = new MockHttpServletResponse();
        new RequestBodyLimitFilter(PROPERTIES).doFilter(
                request, response, new MockFilterChain(servlet));
        return new Result(servlet, response);
    }

    private static MockHttpServletRequest request(byte[] body) {
        MockHttpServletRequest request = baseRequest("application/json");
        request.setContent(body);
        return request;
    }

    private static MockHttpServletRequest baseRequest(String contentType) {
        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/api/test");
        request.setContentType(contentType);
        return request;
    }

    private static byte[] bodyOfSize(int size) {
        byte[] body = new byte[size];
        Arrays.fill(body, (byte) 'a');
        return body;
    }

    private record Result(CapturingServlet servlet, MockHttpServletResponse response) {
    }

    private static final class CapturingServlet extends HttpServlet {

        private int invocations;
        private byte[] body = new byte[0];

        @Override
        protected void service(HttpServletRequest request, HttpServletResponse response)
                throws IOException {
            invocations += 1;
            body = request.getInputStream().readAllBytes();
            response.setStatus(200);
        }

        int invocations() {
            return invocations;
        }

        byte[] body() {
            return body;
        }
    }

    private static final class UnknownLengthRequest extends HttpServletRequestWrapper {

        private final ServletInputStream stream;

        private UnknownLengthRequest(HttpServletRequest request, ServletInputStream stream) {
            super(request);
            this.stream = stream;
        }

        @Override
        public int getContentLength() {
            return -1;
        }

        @Override
        public long getContentLengthLong() {
            return -1;
        }

        @Override
        public ServletInputStream getInputStream() {
            return stream;
        }
    }

    private static final class UnderstatedLengthRequest extends HttpServletRequestWrapper {

        private final int declaredLength;

        private UnderstatedLengthRequest(HttpServletRequest request, int declaredLength) {
            super(request);
            this.declaredLength = declaredLength;
        }

        @Override
        public int getContentLength() {
            return declaredLength;
        }

        @Override
        public long getContentLengthLong() {
            return declaredLength;
        }
    }

    private static final class NoReadRequest extends HttpServletRequestWrapper {

        private final long declaredLength;
        private boolean readAttempted;

        private NoReadRequest(HttpServletRequest request, long declaredLength) {
            super(request);
            this.declaredLength = declaredLength;
        }

        @Override
        public int getContentLength() {
            return (int) declaredLength;
        }

        @Override
        public long getContentLengthLong() {
            return declaredLength;
        }

        @Override
        public ServletInputStream getInputStream() {
            readAttempted = true;
            throw new AssertionError("Oversized declared bodies must not be read");
        }

        boolean readAttempted() {
            return readAttempted;
        }
    }

    private static final class CountingServletInputStream extends ServletInputStream {

        private final long capacity;
        private long bytesRead;

        private CountingServletInputStream(long capacity) {
            this.capacity = capacity;
        }

        @Override
        public int read() {
            if (bytesRead >= capacity) {
                return -1;
            }
            bytesRead += 1;
            return 'a';
        }

        @Override
        public int read(byte[] buffer, int offset, int length) {
            if (bytesRead >= capacity) {
                return -1;
            }
            int count = (int) Math.min(length, capacity - bytesRead);
            Arrays.fill(buffer, offset, offset + count, (byte) 'a');
            bytesRead += count;
            return count;
        }

        @Override
        public boolean isFinished() {
            return bytesRead >= capacity;
        }

        @Override
        public boolean isReady() {
            return true;
        }

        @Override
        public void setReadListener(ReadListener readListener) {
            throw new UnsupportedOperationException();
        }

        long bytesRead() {
            return bytesRead;
        }
    }
}
