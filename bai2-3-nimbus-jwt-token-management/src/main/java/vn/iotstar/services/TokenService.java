package vn.iotstar.services;

import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import vn.iotstar.entity.Token;
import vn.iotstar.entity.TokenType;
import vn.iotstar.entity.User;
import vn.iotstar.exceptions.RevokedJwtTokenException;
import vn.iotstar.models.TokenInfoResponse;
import vn.iotstar.repository.TokenRepository;

import java.time.Instant;
import java.util.List;

@Service
@RequiredArgsConstructor
public class TokenService {

    private final TokenRepository tokenRepository;

    @Transactional
    public Token saveToken(User user, NimbusJwtService.GeneratedToken generated) {
        Token entity = Token.builder()
                .jti(generated.jti())
                .token(generated.token())
                .tokenType(generated.tokenType())
                .revoked(false)
                .expired(false)
                .issuedAt(generated.issuedAt())
                .expiresAt(generated.expiresAt())
                .user(user)
                .build();
        return tokenRepository.save(entity);
    }

    @Transactional(noRollbackFor = RevokedJwtTokenException.class)
    public Token validateActiveTokenInDb(String rawToken, TokenType expectedType) {
        Token stored = tokenRepository.findByToken(rawToken)
                .orElseThrow(() -> new RevokedJwtTokenException("Token không tồn tại trong database."));

        if (stored.getTokenType() != expectedType) {
            throw new RevokedJwtTokenException("Loại token không phù hợp (cần " + expectedType + ").");
        }
        if (stored.isRevoked()) {
            throw new RevokedJwtTokenException("Token đã bị thu hồi (revoked) trong database.");
        }
        if (stored.isExpired() || stored.getExpiresAt().isBefore(Instant.now())) {
            if (!stored.isExpired()) {
                stored.setExpired(true);
                tokenRepository.save(stored);
            }
            throw new RevokedJwtTokenException("Token đã hết hạn trong database.");
        }
        return stored;
    }

    @Transactional
    public boolean revokeByRawToken(String rawToken) {
        if (rawToken == null || rawToken.isBlank()) {
            return false;
        }
        return tokenRepository.findByToken(rawToken.trim())
                .map(t -> {
                    markRevoked(t);
                    tokenRepository.save(t);
                    return true;
                })
                .orElse(false);
    }

    @Transactional
    public void revokeByJtiForUser(String jti, Integer userId) {
        Token stored = tokenRepository.findByJti(jti)
                .orElseThrow(() -> new IllegalArgumentException("Không tìm thấy token với jti = " + jti));
        if (!stored.getUser().getId().equals(userId)) {
            throw new org.springframework.security.access.AccessDeniedException("Bạn không có quyền thu hồi token của người khác.");
        }
        markRevoked(stored);
        tokenRepository.save(stored);
    }

    @Transactional
    public int revokeAllUserTokens(User user) {
        List<Token> validTokens = tokenRepository.findAllValidTokensByUser(user.getId());
        if (validTokens.isEmpty()) {
            return 0;
        }
        Instant now = Instant.now();
        validTokens.forEach(t -> {
            t.setRevoked(true);
            t.setExpired(true);
            t.setRevokedAt(now);
        });
        tokenRepository.saveAll(validTokens);
        return validTokens.size();
    }

    @Transactional
    public int revokeValidTokensByType(User user, TokenType tokenType) {
        List<Token> validTokens = tokenRepository.findAllValidTokensByUserAndType(user.getId(), tokenType);
        if (validTokens.isEmpty()) {
            return 0;
        }
        Instant now = Instant.now();
        validTokens.forEach(t -> {
            t.setRevoked(true);
            t.setExpired(true);
            t.setRevokedAt(now);
        });
        tokenRepository.saveAll(validTokens);
        return validTokens.size();
    }

    @Transactional(readOnly = true)
    public List<TokenInfoResponse> getTokensForUser(Integer userId) {
        return tokenRepository.findByUserIdOrderByIssuedAtDesc(userId).stream()
                .map(t -> TokenInfoResponse.builder()
                        .id(t.getId())
                        .jti(t.getJti())
                        .tokenPreview(maskToken(t.getToken()))
                        .tokenType(t.getTokenType())
                        .revoked(t.isRevoked())
                        .expired(t.isExpired() || t.getExpiresAt().isBefore(Instant.now()))
                        .issuedAt(t.getIssuedAt())
                        .expiresAt(t.getExpiresAt())
                        .revokedAt(t.getRevokedAt())
                        .build())
                .toList();
    }

    private void markRevoked(Token token) {
        token.setRevoked(true);
        token.setExpired(true);
        if (token.getRevokedAt() == null) {
            token.setRevokedAt(Instant.now());
        }
    }

    private String maskToken(String raw) {
        if (raw == null || raw.length() <= 24) {
            return raw;
        }
        return raw.substring(0, 14) + "..." + raw.substring(raw.length() - 10);
    }
}
