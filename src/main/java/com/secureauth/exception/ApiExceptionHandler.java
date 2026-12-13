package com.secureauth.exception;

import com.secureauth.security.revocation.RevocationStoreUnavailableException;
import jakarta.servlet.http.HttpServletRequest;
import java.net.URI;
import java.util.LinkedHashMap;
import java.util.Map;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.ProblemDetail;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.validation.FieldError;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.multipart.MaxUploadSizeExceededException;

/**
 * Translates authentication failures into non-cacheable problem responses. Details never
 * echo passwords, tokens, or rejected field values.
 *
 * <p>Ordered ahead of Spring Boot's built-in problem-details advice so unreadable or
 * constraint-violating bodies keep the API's stable {@code code} contract rather than
 * falling through to the framework default.</p>
 */
@Order(Ordered.HIGHEST_PRECEDENCE)
@RestControllerAdvice
public class ApiExceptionHandler {

    @ExceptionHandler(RateLimitExceededException.class)
    public ResponseEntity<ProblemDetail> handleRateLimited(
            RateLimitExceededException ex, HttpServletRequest request) {
        return ResponseEntity.status(ex.getStatus())
                .cacheControl(CacheControl.noStore())
                .header(HttpHeaders.RETRY_AFTER, Long.toString(ex.getRetryAfterSeconds()))
                .body(problem(ex, request));
    }

    @ExceptionHandler(ApiProblemException.class)
    public ResponseEntity<ProblemDetail> handleApiProblem(
            ApiProblemException ex, HttpServletRequest request) {
        ProblemDetail body = problem(ex, request);
        if (ex instanceof RegistrationValidationException validation) {
            body.setProperty("field", validation.getField());
        }
        return ResponseEntity.status(ex.getStatus())
                .cacheControl(CacheControl.noStore())
                .body(body);
    }

    @ExceptionHandler(RevocationStoreUnavailableException.class)
    public ResponseEntity<ProblemDetail> handleRevocationUnavailable(
            RevocationStoreUnavailableException ex, HttpServletRequest request) {
        return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE)
                .cacheControl(CacheControl.noStore())
                .header(HttpHeaders.RETRY_AFTER, "5")
                .body(problem(
                        HttpStatus.SERVICE_UNAVAILABLE,
                        "revocation_unavailable",
                        "Security state is temporarily unavailable",
                        request));
    }

    @ExceptionHandler(MethodArgumentNotValidException.class)
    public ResponseEntity<ProblemDetail> handleValidation(
            MethodArgumentNotValidException ex, HttpServletRequest request) {
        ProblemDetail problem = problem(
                HttpStatus.BAD_REQUEST, "validation_error", "Request validation failed", request);
        Map<String, String> errors = new LinkedHashMap<>();
        for (FieldError fieldError : ex.getBindingResult().getFieldErrors()) {
            errors.putIfAbsent(fieldError.getField(), fieldError.getDefaultMessage());
        }
        problem.setProperty("errors", errors);
        return ResponseEntity.badRequest()
                .cacheControl(CacheControl.noStore())
                .body(problem);
    }

    @ExceptionHandler(HttpMessageNotReadableException.class)
    public ResponseEntity<ProblemDetail> handleUnreadable(
            HttpMessageNotReadableException ex, HttpServletRequest request) {
        return ResponseEntity.badRequest()
                .cacheControl(CacheControl.noStore())
                .body(problem(
                        HttpStatus.BAD_REQUEST,
                        "invalid_request",
                        "Request body is invalid",
                        request));
    }

    @ExceptionHandler(MaxUploadSizeExceededException.class)
    public ResponseEntity<ProblemDetail> handleUploadTooLarge(
            MaxUploadSizeExceededException ex, HttpServletRequest request) {
        return ResponseEntity.status(HttpStatus.PAYLOAD_TOO_LARGE)
                .cacheControl(CacheControl.noStore())
                .body(problem(
                        HttpStatus.PAYLOAD_TOO_LARGE,
                        "request_too_large",
                        "Request body exceeds the allowed size",
                        request));
    }

    private ProblemDetail problem(ApiProblemException ex, HttpServletRequest request) {
        return problem(
                ex.getStatus(),
                ex.getCode(),
                ex.getMessage() == null ? ex.getStatus().getReasonPhrase() : ex.getMessage(),
                request);
    }

    private ProblemDetail problem(
            HttpStatusCode status, String code, String detail, HttpServletRequest request) {
        ProblemDetail problem = ProblemDetail.forStatusAndDetail(status, detail);
        HttpStatus httpStatus = HttpStatus.resolve(status.value());
        problem.setTitle(httpStatus == null ? "Error" : httpStatus.getReasonPhrase());
        problem.setInstance(URI.create(request.getRequestURI()));
        problem.setProperty("code", code);
        return problem;
    }
}
