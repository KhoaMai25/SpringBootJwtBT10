package vn.iotstar.controllers;

import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import vn.iotstar.entity.User;
import vn.iotstar.models.TokenInfoResponse;
import vn.iotstar.services.TokenService;

import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/tokens")
@RequiredArgsConstructor
public class TokenController {

    private final TokenService tokenService;

    @GetMapping("/me")
    public ResponseEntity<List<TokenInfoResponse>> myTokens() {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        User currentUser = (User) authentication.getPrincipal();
        return ResponseEntity.ok(tokenService.getTokensForUser(currentUser.getId()));
    }

    @PostMapping("/{jti}/revoke")
    public ResponseEntity<Map<String, Object>> revokeByJti(@PathVariable("jti") String jti) {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        User currentUser = (User) authentication.getPrincipal();
        tokenService.revokeByJtiForUser(jti, currentUser.getId());
        return ResponseEntity.ok(Map.of(
                "jti", jti,
                "revoked", true,
                "message", "Đã thu hồi token jti=" + jti + " trong database."
        ));
    }
}
