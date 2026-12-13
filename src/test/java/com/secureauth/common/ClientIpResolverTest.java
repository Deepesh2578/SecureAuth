package com.secureauth.common;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.secureauth.config.properties.ForwardedHeaderPolicy;
import com.secureauth.config.properties.SecurityProperties;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;

class ClientIpResolverTest {

    @Test
    void ignoresForwardedHeadersWhenNoProxyIsTrusted() {
        ClientIpResolver resolver = resolver();

        MockHttpServletRequest request = request("198.51.100.10");
        request.addHeader("X-Forwarded-For", "203.0.113.7");

        assertThat(resolver.resolve(request)).isEqualTo("198.51.100.10");
    }

    @Test
    void ignoresForwardedHeadersFromUntrustedPeer() {
        ClientIpResolver resolver = resolver("10.0.0.0/8");

        MockHttpServletRequest request = request("198.51.100.10");
        request.addHeader("X-Forwarded-For", "203.0.113.7");

        assertThat(resolver.resolve(request)).isEqualTo("198.51.100.10");
    }

    @Test
    void walksProxyChainFromRightToLeft() {
        ClientIpResolver resolver = resolver("10.0.0.0/8", "192.0.2.0/24");

        MockHttpServletRequest request = request("10.1.2.3");
        request.addHeader("X-Forwarded-For", "203.0.113.7, 192.0.2.10");

        assertThat(resolver.resolve(request)).isEqualTo("203.0.113.7");
    }

    @Test
    void ignoresClientSuppliedEntriesLeftOfTheNearestUntrustedHop() {
        ClientIpResolver resolver = resolver("10.0.0.0/8");

        MockHttpServletRequest request = request("10.1.2.3");
        request.addHeader("X-Forwarded-For", "203.0.113.99, 198.51.100.23");

        assertThat(resolver.resolve(request)).isEqualTo("198.51.100.23");
    }

    @Test
    void parsesStandardForwardedHeader() {
        ClientIpResolver resolver = resolver("10.0.0.0/8");

        MockHttpServletRequest request = request("10.1.2.3");
        request.addHeader("Forwarded", "for=203.0.113.7;proto=https, for=10.4.5.6");

        assertThat(resolver.resolve(request)).isEqualTo("203.0.113.7");
    }

    @Test
    void handlesIpv6AndPorts() {
        ClientIpResolver resolver = resolver("2001:db8:ffff::/48");

        MockHttpServletRequest request = request("2001:db8:ffff::1");
        request.addHeader("X-Forwarded-For", "2001:db8:1::5, [2001:db8:ffff::2]:4711");

        assertThat(resolver.resolve(request)).isEqualTo("2001:db8:1::5");
    }

    @Test
    void fallsBackToPeerForMalformedOrObfuscatedValues() {
        ClientIpResolver resolver = resolver("10.0.0.0/8");

        MockHttpServletRequest request = request("10.1.2.3");
        request.addHeader("X-Forwarded-For", "unknown");

        assertThat(resolver.resolve(request)).isEqualTo("10.1.2.3");
    }

    @Test
    void rejectsInvalidTrustedProxyConfiguration() {
        assertThatThrownBy(() -> resolver("not-an-ip"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("trusted-proxies");
    }

    @Test
    void conflictingForwardingHeadersFallBackToPeerWithoutTrustingEitherChain() {
        ClientIpResolver resolver = resolver("10.0.0.0/8");

        MockHttpServletRequest request = request("10.1.2.3");
        request.addHeader("X-Forwarded-For", "203.0.113.7");
        request.addHeader("Forwarded", "for=203.0.113.99");

        assertThat(resolver.resolve(request)).isEqualTo("10.1.2.3");
    }

    @Test
    void conflictingChainsContainingTrustedAddressesStillFallBackToPeer() {
        ClientIpResolver resolver = resolver("10.0.0.0/8");

        MockHttpServletRequest request = request("10.1.2.3");
        request.addHeader("X-Forwarded-For", "203.0.113.7, 10.4.5.6");
        request.addHeader("Forwarded", "for=203.0.113.99, for=10.4.5.6");

        assertThat(resolver.resolve(request)).isEqualTo("10.1.2.3");
    }

    @Test
    void agreeingForwardingHeadersAreUsedWithUnchangedChainWalking() {
        ClientIpResolver resolver = resolver("10.0.0.0/8");

        MockHttpServletRequest request = request("10.1.2.3");
        request.addHeader("X-Forwarded-For", "203.0.113.99, 198.51.100.23");
        request.addHeader("Forwarded", "for=203.0.113.99, for=198.51.100.23");

        assertThat(resolver.resolve(request)).isEqualTo("198.51.100.23");
    }

    @Test
    void malformedHeaderMakesTheCombinationAmbiguous() {
        ClientIpResolver resolver = resolver("10.0.0.0/8");

        MockHttpServletRequest request = request("10.1.2.3");
        request.addHeader("X-Forwarded-For", "unknown");
        request.addHeader("Forwarded", "for=203.0.113.7");

        assertThat(resolver.resolve(request)).isEqualTo("10.1.2.3");
    }

    @Test
    void usesOnlyConfiguredXForwardedForWhenBothArePresent() {
        ClientIpResolver resolver =
                resolver(ForwardedHeaderPolicy.X_FORWARDED_FOR, "10.0.0.0/8");

        MockHttpServletRequest request = request("10.1.2.3");
        request.addHeader("X-Forwarded-For", "203.0.113.7");
        request.addHeader("Forwarded", "for=203.0.113.99");

        assertThat(resolver.resolve(request)).isEqualTo("203.0.113.7");
    }

    @Test
    void usesOnlyConfiguredForwardedWhenBothArePresent() {
        ClientIpResolver resolver = resolver(ForwardedHeaderPolicy.FORWARDED, "10.0.0.0/8");

        MockHttpServletRequest request = request("10.1.2.3");
        request.addHeader("X-Forwarded-For", "203.0.113.7");
        request.addHeader("Forwarded", "for=203.0.113.99");

        assertThat(resolver.resolve(request)).isEqualTo("203.0.113.99");
    }

    @Test
    void ignoresUnconfiguredHeaderWhenConfiguredHeaderIsAbsent() {
        ClientIpResolver xForwardedFor =
                resolver(ForwardedHeaderPolicy.X_FORWARDED_FOR, "10.0.0.0/8");
        MockHttpServletRequest forwardedOnly = request("10.1.2.3");
        forwardedOnly.addHeader("Forwarded", "for=203.0.113.99");
        assertThat(xForwardedFor.resolve(forwardedOnly)).isEqualTo("10.1.2.3");

        ClientIpResolver forwarded = resolver(ForwardedHeaderPolicy.FORWARDED, "10.0.0.0/8");
        MockHttpServletRequest xForwardedForOnly = request("10.1.2.3");
        xForwardedForOnly.addHeader("X-Forwarded-For", "203.0.113.7");
        assertThat(forwarded.resolve(xForwardedForOnly)).isEqualTo("10.1.2.3");
    }

    private static ClientIpResolver resolver(String... trustedProxies) {
        return resolver(ForwardedHeaderPolicy.REJECT_AMBIGUOUS, trustedProxies);
    }

    private static ClientIpResolver resolver(
            ForwardedHeaderPolicy policy, String... trustedProxies) {
        return new ClientIpResolver(new SecurityProperties(
                false, List.of(trustedProxies), false, policy));
    }

    private static MockHttpServletRequest request(String remoteAddress) {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setRemoteAddr(remoteAddress);
        return request;
    }
}
