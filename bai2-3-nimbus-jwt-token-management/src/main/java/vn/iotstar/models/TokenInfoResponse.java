package vn.iotstar.models;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;
import vn.iotstar.entity.TokenType;

import java.time.Instant;

@AllArgsConstructor
@NoArgsConstructor
@Data
@Builder
public class TokenInfoResponse {
    private Long id;
    private String jti;
    private String tokenPreview;
    private TokenType tokenType;
    private boolean revoked;
    private boolean expired;
    private Instant issuedAt;
    private Instant expiresAt;
    private Instant revokedAt;
}
