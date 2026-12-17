package vn.iotstar.services;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSSigner;
import com.nimbusds.jose.JWSVerifier;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jose.crypto.MACVerifier;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import vn.iotstar.entity.TokenType;
import vn.iotstar.entity.User;
import vn.iotstar.exceptions.ExpiredJwtTokenException;
import vn.iotstar.exceptions.InvalidJwtTokenException;

import java.text.ParseException;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.UUID;

@Service
public class NimbusJwtService {

    public static final String CLAIM_TOKEN_TYPE = "token_type";
    public static final String CLAIM_USER_ID = "uid";
    public static final String CLAIM_ROLE = "role";
    public static final String CLAIM_FULL_NAME = "fullName";

    @Value("${security.jwt.secret-key}")
    private String secretKey;

    @Value("${security.jwt.issuer:iotstar-bt10-nimbus}")
    private String issuer;

    @Value("${security.jwt.access-expiration-time:900000}")
    private long accessExpirationMs;

    @Value("${security.jwt.refresh-expiration-time:604800000}")
    private long refreshExpirationMs;

    public record GeneratedToken(
            String token,
            String jti,
            Instant issuedAt,
            Instant expiresAt,
            TokenType tokenType
    ) {
    }

    public GeneratedToken generateAccessToken(User user) {
        return generateToken(user, TokenType.ACCESS, accessExpirationMs);
    }

    public GeneratedToken generateRefreshToken(User user) {
        return generateToken(user, TokenType.REFRESH, refreshExpirationMs);
    }

    public long getAccessExpirationMs() {
        return accessExpirationMs;
    }

    public long getRefreshExpirationMs() {
        return refreshExpirationMs;
    }

    private GeneratedToken generateToken(User user, TokenType tokenType, long ttlMs) {
        try {
            Instant now = Instant.now();
            Instant exp = now.plusMillis(ttlMs);
            String jti = UUID.randomUUID().toString();

            JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                    .subject(user.getUsername())
                    .issuer(issuer)
                    .jwtID(jti)
                    .issueTime(Date.from(now))
                    .expirationTime(Date.from(exp))
                    .claim(CLAIM_TOKEN_TYPE, tokenType.name())
                    .claim(CLAIM_USER_ID, user.getId())
                    .claim(CLAIM_FULL_NAME, user.getFullName())
                    .claim(CLAIM_ROLE, user.getRole())
                    .build();

            JWSHeader header = new JWSHeader(JWSAlgorithm.HS256);
            SignedJWT signedJWT = new SignedJWT(header, claimsSet);

            JWSSigner signer = new MACSigner(getSecretKeyBytes());
            signedJWT.sign(signer);

            return new GeneratedToken(signedJWT.serialize(), jti, now, exp, tokenType);
        } catch (JOSEException e) {
            throw new IllegalStateException("Không thể ký Nimbus JWT token: " + e.getMessage(), e);
        }
    }

    public JWTClaimsSet parseAndVerify(String rawToken) {
        if (rawToken == null || rawToken.isBlank()) {
            throw new InvalidJwtTokenException("JWT token bị rỗng.");
        }
        try {
            SignedJWT signedJWT = SignedJWT.parse(rawToken);
            JWSVerifier verifier = new MACVerifier(getSecretKeyBytes());
            if (!signedJWT.verify(verifier)) {
                throw new InvalidJwtTokenException("Chữ ký Nimbus JWT không hợp lệ.");
            }

            JWTClaimsSet claims = signedJWT.getJWTClaimsSet();
            Date expirationTime = claims.getExpirationTime();
            if (expirationTime == null || expirationTime.toInstant().isBefore(Instant.now())) {
                throw new ExpiredJwtTokenException("Nimbus JWT token đã hết hạn.");
            }
            return claims;
        } catch (ParseException e) {
            throw new InvalidJwtTokenException("Định dạng Nimbus JWT không hợp lệ.", e);
        } catch (JOSEException e) {
            throw new InvalidJwtTokenException("Lỗi xác thực chữ ký Nimbus JWT.", e);
        }
    }

    public String extractUsername(JWTClaimsSet claims) {
        return claims.getSubject();
    }

    public String extractJti(JWTClaimsSet claims) {
        return claims.getJWTID();
    }

    public TokenType extractTokenType(JWTClaimsSet claims) {
        Object val = claims.getClaim(CLAIM_TOKEN_TYPE);
        if (val == null) {
            throw new InvalidJwtTokenException("Thiếu claim token_type trong JWT.");
        }
        try {
            return TokenType.valueOf(val.toString());
        } catch (IllegalArgumentException e) {
            throw new InvalidJwtTokenException("Giá trị token_type không hợp lệ: " + val);
        }
    }

    private byte[] getSecretKeyBytes() {
        return Base64.getDecoder().decode(secretKey);
    }
}
