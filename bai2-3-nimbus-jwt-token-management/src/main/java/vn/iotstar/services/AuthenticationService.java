package vn.iotstar.services;

import com.nimbusds.jwt.JWTClaimsSet;
import lombok.RequiredArgsConstructor;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import vn.iotstar.entity.TokenType;
import vn.iotstar.entity.User;
import vn.iotstar.exceptions.InvalidJwtTokenException;
import vn.iotstar.models.AuthTokenResponse;
import vn.iotstar.models.LoginUserModel;
import vn.iotstar.models.RefreshTokenRequest;
import vn.iotstar.models.RegisterUserModel;
import vn.iotstar.repository.UserRepository;

@Service
@RequiredArgsConstructor
public class AuthenticationService {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final AuthenticationManager authenticationManager;
    private final NimbusJwtService nimbusJwtService;
    private final TokenService tokenService;

    @Transactional
    public User signup(RegisterUserModel input) {
        String email = input.getEmail().trim().toLowerCase();
        if (userRepository.existsByEmail(email)) {
            throw new IllegalArgumentException("Email đã tồn tại: " + email);
        }

        User user = new User();
        user.setFullName(input.getFullName().trim());
        user.setEmail(email);
        user.setPassword(passwordEncoder.encode(input.getPassword()));
        user.setRole("ROLE_USER");
        user.setImages(input.getImages() != null && !input.getImages().isBlank()
                ? input.getImages().trim()
                : "/images/avatar.png");

        return userRepository.save(user);
    }

    @Transactional
    public AuthTokenResponse login(LoginUserModel input) {
        String email = input.getEmail().trim().toLowerCase();
        authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(email, input.getPassword())
        );

        User user = userRepository.findByEmail(email).orElseThrow();
        return issueTokenPair(user);
    }

    @Transactional
    public AuthTokenResponse refreshToken(RefreshTokenRequest request) {
        String rawRefreshToken = request.getRefreshToken().trim();

        // 1. Verify Nimbus signature, expiration & token_type == REFRESH
        JWTClaimsSet claims = nimbusJwtService.parseAndVerify(rawRefreshToken);
        if (nimbusJwtService.extractTokenType(claims) != TokenType.REFRESH) {
            throw new InvalidJwtTokenException("Token gửi lên không phải là Refresh Token.");
        }

        // 2. Verify refresh token exists and is active (not revoked/expired) in DB
        tokenService.validateActiveTokenInDb(rawRefreshToken, TokenType.REFRESH);

        String email = nimbusJwtService.extractUsername(claims);
        User user = userRepository.findByEmail(email)
                .orElseThrow(() -> new InvalidJwtTokenException("Không tìm thấy người dùng của refresh token."));

        // 3. Rotate tokens: revoke old refresh token & old active access tokens, then issue new pair
        tokenService.revokeByRawToken(rawRefreshToken);
        tokenService.revokeValidTokensByType(user, TokenType.ACCESS);

        return issueTokenPair(user);
    }

    @Transactional
    public boolean revokeToken(String rawToken) {
        return tokenService.revokeByRawToken(rawToken);
    }

    @Transactional
    public int logout(String rawAccessToken, String rawRefreshToken) {
        int count = 0;
        if (tokenService.revokeByRawToken(rawAccessToken)) {
            count++;
        }
        if (tokenService.revokeByRawToken(rawRefreshToken)) {
            count++;
        }
        return count;
    }

    @Transactional
    public int revokeAllTokens(User user) {
        return tokenService.revokeAllUserTokens(user);
    }

    private AuthTokenResponse issueTokenPair(User user) {
        NimbusJwtService.GeneratedToken access = nimbusJwtService.generateAccessToken(user);
        NimbusJwtService.GeneratedToken refresh = nimbusJwtService.generateRefreshToken(user);

        tokenService.saveToken(user, access);
        tokenService.saveToken(user, refresh);

        return AuthTokenResponse.builder()
                .tokenType("Bearer")
                .accessToken(access.token())
                .refreshToken(refresh.token())
                .expiresIn(nimbusJwtService.getAccessExpirationMs())
                .refreshExpiresIn(nimbusJwtService.getRefreshExpirationMs())
                .build();
    }
}
