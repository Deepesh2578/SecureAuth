package com.secureauth.common;

import com.secureauth.config.properties.ForwardedHeaderPolicy;
import com.secureauth.config.properties.SecurityProperties;
import jakarta.servlet.http.HttpServletRequest;
import java.util.ArrayList;
import java.util.List;
import org.springframework.security.web.util.matcher.IpAddressMatcher;
import org.springframework.stereotype.Component;

/**
 * Resolves the client address without trusting forwarded headers by default.
 *
 * <p>Forwarded headers are used only when the direct socket peer matches an explicitly
 * configured trusted proxy address or CIDR. The chain is walked from the nearest hop to
 * the farthest, so client-supplied entries appended to the left of a proxy-maintained
 * chain cannot override the address reported by the nearest untrusted hop.</p>
 */
@Component
public class ClientIpResolver {

    private static final int MAX_FORWARDED_HEADER_LENGTH = 8192;
    private static final int MAX_FORWARDED_HOPS = 20;
    private static final String UNKNOWN = "unknown";

    private final List<IpAddressMatcher> trustedProxies;
    private final ForwardedHeaderPolicy forwardedHeaderPolicy;

    public ClientIpResolver(SecurityProperties properties) {
        List<IpAddressMatcher> matchers = new ArrayList<>();
        for (String trustedProxy : properties.trustedProxies()) {
            try {
                matchers.add(new IpAddressMatcher(trustedProxy));
            } catch (IllegalArgumentException ex) {
                throw new IllegalArgumentException(
                        "secureauth.security.trusted-proxies contains an invalid address or CIDR: "
                                + trustedProxy,
                        ex);
            }
        }
        this.trustedProxies = List.copyOf(matchers);
        this.forwardedHeaderPolicy = properties.forwardedHeaderPolicy();
    }

    public String resolve(HttpServletRequest request) {
        String remoteAddress = normalizeAddress(request.getRemoteAddr());
        if (remoteAddress == null) {
            return UNKNOWN;
        }
        if (trustedProxies.isEmpty() || !isTrusted(remoteAddress)) {
            return remoteAddress;
        }

        List<String> forwarded = forwardedAddresses(request);
        if (forwarded.isEmpty()) {
            return remoteAddress;
        }

        List<String> chain = new ArrayList<>(forwarded.size() + 1);
        chain.addAll(forwarded);
        chain.add(remoteAddress);

        // Walk from the direct peer towards the original client. Return the first
        // address that is not itself a trusted proxy.
        for (int index = chain.size() - 1; index >= 0; index--) {
            String candidate = chain.get(index);
            if (index == 0 || !isTrusted(candidate)) {
                return candidate;
            }
        }
        return remoteAddress;
    }

    private boolean isTrusted(String address) {
        for (IpAddressMatcher matcher : trustedProxies) {
            if (matcher.matches(address)) {
                return true;
            }
        }
        return false;
    }

    private List<String> forwardedAddresses(HttpServletRequest request) {
        String forwarded = request.getHeader("Forwarded");
        String xForwardedFor = request.getHeader("X-Forwarded-For");
        boolean hasForwarded = forwarded != null && !forwarded.isBlank();
        boolean hasXForwardedFor = xForwardedFor != null && !xForwardedFor.isBlank();

        return switch (forwardedHeaderPolicy) {
            case X_FORWARDED_FOR ->
                    hasXForwardedFor ? parseXForwardedFor(xForwardedFor) : List.of();
            case FORWARDED -> hasForwarded ? parseForwarded(forwarded) : List.of();
            case REJECT_AMBIGUOUS -> resolveUnambiguousChain(
                    forwarded, hasForwarded, xForwardedFor, hasXForwardedFor);
        };
    }

    /**
     * Resolves the forwarding chain only when it is unambiguous. When both headers are
     * present they must parse to the same validated chain; a conflicting or malformed
     * combination returns an empty list so the caller falls back to the socket peer.
     */
    private static List<String> resolveUnambiguousChain(
            String forwarded,
            boolean hasForwarded,
            String xForwardedFor,
            boolean hasXForwardedFor) {
        if (hasForwarded && hasXForwardedFor) {
            List<String> forwardedChain = parseForwarded(forwarded);
            List<String> xForwardedForChain = parseXForwardedFor(xForwardedFor);
            if (forwardedChain.isEmpty()
                    || xForwardedForChain.isEmpty()
                    || !forwardedChain.equals(xForwardedForChain)) {
                return List.of();
            }
            return forwardedChain;
        }
        if (hasForwarded) {
            return parseForwarded(forwarded);
        }
        if (hasXForwardedFor) {
            return parseXForwardedFor(xForwardedFor);
        }
        return List.of();
    }

    private static List<String> parseForwarded(String header) {
        if (header.length() > MAX_FORWARDED_HEADER_LENGTH) {
            return List.of();
        }
        List<String> elements = splitOutsideQuotes(header, ',');
        if (elements.isEmpty() || elements.size() > MAX_FORWARDED_HOPS) {
            return List.of();
        }

        List<String> addresses = new ArrayList<>();
        for (String element : elements) {
            String forValue = null;
            for (String parameter : splitOutsideQuotes(element, ';')) {
                int equals = parameter.indexOf('=');
                if (equals <= 0) {
                    continue;
                }
                if ("for".equalsIgnoreCase(parameter.substring(0, equals).strip())) {
                    forValue = parameter.substring(equals + 1).strip();
                    break;
                }
            }
            if (forValue == null) {
                return List.of();
            }
            String address = normalizeAddress(forValue);
            if (address == null) {
                return List.of();
            }
            addresses.add(address);
        }
        return List.copyOf(addresses);
    }

    private static List<String> parseXForwardedFor(String header) {
        if (header.length() > MAX_FORWARDED_HEADER_LENGTH) {
            return List.of();
        }
        String[] parts = header.split(",", -1);
        if (parts.length > MAX_FORWARDED_HOPS) {
            return List.of();
        }

        List<String> addresses = new ArrayList<>();
        for (String part : parts) {
            String address = normalizeAddress(part);
            if (address == null) {
                return List.of();
            }
            addresses.add(address);
        }
        return List.copyOf(addresses);
    }

    /**
     * Accepts a bare IP literal or a forwarded {@code for} value with an optional port.
     * Hostnames, obfuscated identifiers, CIDR values and malformed values are rejected.
     */
    static String normalizeAddress(String raw) {
        if (raw == null) {
            return null;
        }
        String value = raw.strip();
        if (value.isEmpty() || "unknown".equalsIgnoreCase(value) || value.startsWith("_")) {
            return null;
        }
        if (value.startsWith("\"") && value.endsWith("\"") && value.length() >= 2) {
            value = value.substring(1, value.length() - 1).strip();
        }

        if (value.startsWith("[")) {
            int closingBracket = value.indexOf(']');
            if (closingBracket < 0) {
                return null;
            }
            String host = value.substring(1, closingBracket);
            String suffix = value.substring(closingBracket + 1);
            if (!suffix.isEmpty()
                    && (!suffix.startsWith(":") || !isPort(suffix.substring(1)))) {
                return null;
            }
            return validateIp(host);
        }

        int firstColon = value.indexOf(':');
        int lastColon = value.lastIndexOf(':');
        if (firstColon >= 0 && firstColon == lastColon) {
            // Exactly one colon: IPv4 with a port, because IPv6 literals have at least two.
            String host = value.substring(0, firstColon);
            String port = value.substring(firstColon + 1);
            if (!isPort(port)) {
                return null;
            }
            return validateIp(host);
        }

        return validateIp(value);
    }

    private static String validateIp(String value) {
        if (value == null || value.isEmpty() || value.indexOf('/') >= 0) {
            return null;
        }
        try {
            new IpAddressMatcher(value);
            return value;
        } catch (IllegalArgumentException ex) {
            return null;
        }
    }

    private static boolean isPort(String value) {
        if (value == null || value.isEmpty() || value.length() > 5) {
            return false;
        }
        for (int index = 0; index < value.length(); index++) {
            if (!Character.isDigit(value.charAt(index))) {
                return false;
            }
        }
        return true;
    }

    /**
     * Splits a header while respecting quoted strings. A malformed unbalanced quote
     * causes the header to be discarded.
     */
    private static List<String> splitOutsideQuotes(String value, char delimiter) {
        List<String> parts = new ArrayList<>();
        StringBuilder current = new StringBuilder();
        boolean quoted = false;
        boolean escaped = false;

        for (int index = 0; index < value.length(); index++) {
            char character = value.charAt(index);
            if (escaped) {
                current.append(character);
                escaped = false;
            } else if (quoted && character == '\\') {
                current.append(character);
                escaped = true;
            } else if (character == '"') {
                quoted = !quoted;
                current.append(character);
            } else if (character == delimiter && !quoted) {
                parts.add(current.toString());
                current.setLength(0);
            } else {
                current.append(character);
            }
        }

        if (quoted) {
            return List.of();
        }
        parts.add(current.toString());
        return parts;
    }
}
