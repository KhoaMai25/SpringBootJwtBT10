package vn.iotstar.filter;

import com.nimbusds.jwt.JWTClaimsSet;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import org.springframework.lang.NonNull;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.web.servlet.HandlerExceptionResolver;
import vn.iotstar.entity.TokenType;
import vn.iotstar.exceptions.InvalidJwtTokenException;
import vn.iotstar.services.NimbusJwtService;
import vn.iotstar.services.TokenService;

import java.io.IOException;

@Component
@RequiredArgsConstructor
public class NimbusJwtAuthenticationFilter extends OncePerRequestFilter {

    private final NimbusJwtService nimbusJwtService;
    private final TokenService tokenService;
    private final UserDetailsService userDetailsService;
    private final HandlerExceptionResolver handlerExceptionResolver;

    @Override
    protected void doFilterInternal(
            @NonNull HttpServletRequest request,
            @NonNull HttpServletResponse response,
            @NonNull FilterChain filterChain
    ) throws ServletException, IOException {
        final String authHeader = request.getHeader("Authorization");

        if (authHeader == null || !authHeader.startsWith("Bearer ")) {
            filterChain.doFilter(request, response);
            return;
        }

        // Allow /auth/logout and /auth/revoke to inspect & revoke tokens even if near expiry
        String path = request.getServletPath();
        if ("/auth/logout".equals(path) || "/auth/revoke".equals(path) || "/auth/refresh".equals(path)) {
            filterChain.doFilter(request, response);
            return;
        }

        try {
            final String jwt = authHeader.substring(7).trim();

            // 1. Verify signature & expiration using Nimbus JOSE + JWT
            JWTClaimsSet claims = nimbusJwtService.parseAndVerify(jwt);

            // 2. Ensure this is an ACCESS token (refresh tokens cannot call protected APIs directly)
            if (nimbusJwtService.extractTokenType(claims) != TokenType.ACCESS) {
                throw new InvalidJwtTokenException("Chỉ chấp nhận ACCESS token để truy cập API.");
            }

            // 3. Check database revocation/expiration status
            tokenService.validateActiveTokenInDb(jwt, TokenType.ACCESS);

            final String userEmail = nimbusJwtService.extractUsername(claims);
            Authentication authentication = SecurityContextHolder.getContext().getAuthentication();

            if (userEmail != null && authentication == null) {
                UserDetails userDetails = this.userDetailsService.loadUserByUsername(userEmail);
                UsernamePasswordAuthenticationToken authToken = new UsernamePasswordAuthenticationToken(
                        userDetails,
                        null,
                        userDetails.getAuthorities()
                );
                authToken.setDetails(new WebAuthenticationDetailsSource().buildDetails(request));
                SecurityContextHolder.getContext().setAuthentication(authToken);
            }

            filterChain.doFilter(request, response);
        } catch (Exception exception) {
            handlerExceptionResolver.resolveException(request, response, null, exception);
        }
    }
}
