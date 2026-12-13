package com.secureauth.security.web;

import com.secureauth.config.properties.RequestLimitsProperties;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ReadListener;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletInputStream;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;
import jakarta.servlet.http.HttpServletResponse;
import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Bounds request bodies before Spring Security, MVC, or Jackson can consume them.
 *
 * <p>Content-Length is checked first so an obviously oversized request is rejected
 * without reading. The actual stream is then consumed only up to {@code maxBodyBytes + 1}
 * bytes, which covers chunked transfer encoding and clients that understate
 * Content-Length. Bodies within the limit are replayed from a bounded in-memory copy so
 * normal JSON parsing and error handling continue to work.</p>
 *
 * <p>Multipart requests are not buffered because doing so would hide their parts from
 * Spring's multipart resolver. Their declared length is still checked here; undeclared or
 * chunked multipart bodies are bounded by Spring's multipart max-request-size setting
 * (configured to the same default in {@code application.yml}). No endpoint currently
 * consumes multipart data.</p>
 */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE + 10)
public class RequestBodyLimitFilter extends OncePerRequestFilter {

    private static final int READ_BUFFER_SIZE = 8_192;

    private final int maxBodyBytes;

    public RequestBodyLimitFilter(RequestLimitsProperties properties) {
        this.maxBodyBytes = properties.maxBodyBytes();
    }

    @Override
    protected void doFilterInternal(
            HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
            throws ServletException, IOException {
        long declaredLength = request.getContentLengthLong();
        if (declaredLength > maxBodyBytes) {
            reject(response);
            return;
        }

        if (isMultipart(request)) {
            filterChain.doFilter(request, response);
            return;
        }

        byte[] body;
        try {
            body = readAtMost(request.getInputStream());
        } catch (BodyTooLargeException ex) {
            reject(response);
            return;
        }

        if (body.length == 0) {
            filterChain.doFilter(request, response);
            return;
        }

        filterChain.doFilter(new CachedBodyRequest(request, body), response);
    }

    private byte[] readAtMost(ServletInputStream input) throws IOException {
        ByteArrayOutputStream output = new ByteArrayOutputStream(Math.min(maxBodyBytes, READ_BUFFER_SIZE));
        byte[] buffer = new byte[READ_BUFFER_SIZE];
        int total = 0;

        while (true) {
            int remaining = maxBodyBytes - total;
            int read = input.read(buffer, 0, Math.min(buffer.length, remaining + 1));
            if (read == -1) {
                return output.toByteArray();
            }
            if (read == 0) {
                continue;
            }
            total += read;
            if (total > maxBodyBytes) {
                throw new BodyTooLargeException();
            }
            output.write(buffer, 0, read);
        }
    }

    private static boolean isMultipart(HttpServletRequest request) {
        String contentType = request.getContentType();
        return contentType != null
                && contentType.toLowerCase(Locale.ROOT).startsWith("multipart/");
    }

    private static void reject(HttpServletResponse response) throws IOException {
        SecurityProblemWriter.write(
                response,
                HttpStatus.PAYLOAD_TOO_LARGE.value(),
                HttpStatus.PAYLOAD_TOO_LARGE.getReasonPhrase(),
                "Request body exceeds the allowed size");
    }

    private static final class BodyTooLargeException extends IOException {
    }

    private static final class CachedBodyRequest extends HttpServletRequestWrapper {

        private final byte[] body;

        private CachedBodyRequest(HttpServletRequest request, byte[] body) {
            super(request);
            this.body = body;
        }

        @Override
        public int getContentLength() {
            return body.length;
        }

        @Override
        public long getContentLengthLong() {
            return body.length;
        }

        @Override
        public ServletInputStream getInputStream() {
            return new ByteArrayServletInputStream(body);
        }

        @Override
        public BufferedReader getReader() throws IOException {
            String encoding = getCharacterEncoding();
            Charset charset = encoding == null ? StandardCharsets.UTF_8 : Charset.forName(encoding);
            return new BufferedReader(new InputStreamReader(getInputStream(), charset));
        }
    }

    private static final class ByteArrayServletInputStream extends ServletInputStream {

        private final ByteArrayInputStream delegate;

        private ByteArrayServletInputStream(byte[] body) {
            this.delegate = new ByteArrayInputStream(body);
        }

        @Override
        public int read() {
            return delegate.read();
        }

        @Override
        public int read(byte[] buffer, int offset, int length) {
            return delegate.read(buffer, offset, length);
        }

        @Override
        public boolean isFinished() {
            return delegate.available() == 0;
        }

        @Override
        public boolean isReady() {
            return true;
        }

        @Override
        public void setReadListener(ReadListener readListener) {
            throw new UnsupportedOperationException("Non-blocking reads are not supported");
        }
    }
}
