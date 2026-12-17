package vn.iotstar.controllers;

import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import vn.iotstar.entity.User;
import vn.iotstar.models.AuthTokenResponse;
import vn.iotstar.models.LoginUserModel;
import vn.iotstar.models.RefreshTokenRequest;
import vn.iotstar.models.RegisterUserModel;
import vn.iotstar.models.RevokeTokenRequest;
import vn.iotstar.services.AuthenticationService;

import java.util.Map;

@RestController
@RequestMapping("/auth")
@RequiredArgsConstructor
public class AuthenticationController {

    private final AuthenticationService authenticationService;

    @PostMapping("/signup")
    public ResponseEntity<User> register(@Valid @RequestBody RegisterUserModel registerUser) {
        User registeredUser = authenticationService.signup(registerUser);
        return ResponseEntity.ok(registeredUser);
    }

    @PostMapping("/login")
    public ResponseEntity<AuthTokenResponse> login(@Valid @RequestBody LoginUserModel loginUser) {
        return ResponseEntity.ok(authenticationService.login(loginUser));
    }

    @PostMapping("/refresh")
    public ResponseEntity<AuthTokenResponse> refresh(@Valid @RequestBody RefreshTokenRequest request) {
        return ResponseEntity.ok(authenticationService.refreshToken(request));
    }

    @PostMapping("/revoke")
    public ResponseEntity<Map<String, Object>> revoke(
            @RequestHeader(value = "Authorization", required = false) String authHeader,
            @RequestBody(required = false) RevokeTokenRequest request) {
        String targetToken = (request != null && request.getToken() != null && !request.getToken().isBlank())
                ? request.getToken()
                : extractBearer(authHeader);

        boolean revoked = authenticationService.revokeToken(targetToken);
        return ResponseEntity.ok(Map.of(
                "revoked", revoked,
                "message", revoked ? "Đã thu hồi token thành công trong database." : "Không tìm thấy token cần thu hồi."
        ));
    }

    @PostMapping("/logout")
    public ResponseEntity<Map<String, Object>> logout(
            @RequestHeader(value = "Authorization", required = false) String authHeader,
            @RequestBody(required = false) RefreshTokenRequest body) {
        String accessToken = extractBearer(authHeader);
        String refreshToken = body != null ? body.getRefreshToken() : null;
        int revokedCount = authenticationService.logout(accessToken, refreshToken);
        return ResponseEntity.ok(Map.of(
                "revokedCount", revokedCount,
                "message", "Đăng xuất thành công và đã thu hồi " + revokedCount + " token trong database."
        ));
    }

    @PostMapping("/revoke-all")
    public ResponseEntity<Map<String, Object>> revokeAll() {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        User currentUser = (User) authentication.getPrincipal();
        int revokedCount = authenticationService.revokeAllTokens(currentUser);
        return ResponseEntity.ok(Map.of(
                "revokedCount", revokedCount,
                "message", "Đã thu hồi toàn bộ " + revokedCount + " token đang hoạt động của " + currentUser.getEmail()
        ));
    }

    private String extractBearer(String authHeader) {
        if (authHeader != null && authHeader.startsWith("Bearer ")) {
            return authHeader.substring(7).trim();
        }
        return null;
    }
}
