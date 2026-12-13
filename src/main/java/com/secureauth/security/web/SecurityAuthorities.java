package com.secureauth.security.web;

import java.util.Collection;
import java.util.List;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;

public final class SecurityAuthorities {

    public static final String MFA_AUTHENTICATED = "MFA_AUTHENTICATED";
    public static final String ACCESS_TOKEN_AUTHENTICATED = "ACCESS_TOKEN_AUTHENTICATED";
    public static final String MFA_CHALLENGE = "MFA_CHALLENGE";
    public static final String MFA_ENROLLMENT = "MFA_ENROLLMENT";

    private SecurityAuthorities() {
    }

    public static List<GrantedAuthority> from(
            Collection<String> roles, boolean mfaAuthenticated) {
        Collection<GrantedAuthority> authorities =
                new java.util.ArrayList<>(roles.size() + 2);
        for (String role : roles) {
            authorities.add(new SimpleGrantedAuthority(role));
        }
        authorities.add(new SimpleGrantedAuthority(ACCESS_TOKEN_AUTHENTICATED));
        if (mfaAuthenticated) {
            authorities.add(new SimpleGrantedAuthority(MFA_AUTHENTICATED));
        }
        return List.copyOf(authorities);
    }
}
