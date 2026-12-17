package vn.iotstar;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import vn.iotstar.entity.Token;
import vn.iotstar.entity.TokenType;
import vn.iotstar.repository.TokenRepository;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:bt10_bai23_test;MODE=MySQL;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop"
})
class NimbusJwtApplicationTests {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    private TokenRepository tokenRepository;

    @Test
    void signupLoginVerifyNimbusClaimsAndProtectApis() throws Exception {
        // 1. Signup
        mockMvc.perform(post("/auth/signup")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "email": "nimbus.user@hcmute.edu.vn",
                                  "password": "secret123",
                                  "fullName": "Sinh Viên Nimbus"
                                }
                                """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.email").value("nimbus.user@hcmute.edu.vn"));

        // 2. Login -> returns Nimbus Access + Refresh tokens stored in DB
        MvcResult loginResult = mockMvc.perform(post("/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "email": "nimbus.user@hcmute.edu.vn",
                                  "password": "secret123"
                                }
                                """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.tokenType").value("Bearer"))
                .andExpect(jsonPath("$.accessToken").isNotEmpty())
                .andExpect(jsonPath("$.refreshToken").isNotEmpty())
                .andReturn();

        JsonNode body = objectMapper.readTree(loginResult.getResponse().getContentAsString());
        String accessToken = body.get("accessToken").asText();
        String refreshToken = body.get("refreshToken").asText();

        // Verify Nimbus SignedJWT structure & claims
        SignedJWT parsedAccess = SignedJWT.parse(accessToken);
        assertThat(parsedAccess.getHeader().getAlgorithm().getName()).isEqualTo("HS256");
        assertThat(parsedAccess.getJWTClaimsSet().getSubject()).isEqualTo("nimbus.user@hcmute.edu.vn");
        assertThat(parsedAccess.getJWTClaimsSet().getStringClaim("token_type")).isEqualTo("ACCESS");
        assertThat(parsedAccess.getJWTClaimsSet().getJWTID()).isNotBlank();

        // Both tokens persisted in DB as active
        Token storedAccess = tokenRepository.findByToken(accessToken).orElseThrow();
        Token storedRefresh = tokenRepository.findByToken(refreshToken).orElseThrow();
        assertThat(storedAccess.getTokenType()).isEqualTo(TokenType.ACCESS);
        assertThat(storedAccess.isRevoked()).isFalse();
        assertThat(storedRefresh.getTokenType()).isEqualTo(TokenType.REFRESH);
        assertThat(storedRefresh.isRevoked()).isFalse();

        // 3. Access /users/me with ACCESS token -> 200 OK
        mockMvc.perform(get("/users/me")
                        .header("Authorization", "Bearer " + accessToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.email").value("nimbus.user@hcmute.edu.vn"))
                .andExpect(jsonPath("$.fullName").value("Sinh Viên Nimbus"));

        // 4. Refresh token cannot be used directly as Bearer for /users/me -> 401
        mockMvc.perform(get("/users/me")
                        .header("Authorization", "Bearer " + refreshToken))
                .andExpect(status().isUnauthorized());

        // 5. Inspect DB tokens via /tokens/me
        mockMvc.perform(get("/tokens/me")
                        .header("Authorization", "Bearer " + accessToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.length()").value(2));
    }

    @Test
    void refreshTokenRotationRevokesOldPairAndIssuesNewPair() throws Exception {
        MvcResult loginResult = mockMvc.perform(post("/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"email":"trungnh@hcmute.edu.vn","password":"123456"}
                                """))
                .andExpect(status().isOk())
                .andReturn();

        JsonNode loginJson = objectMapper.readTree(loginResult.getResponse().getContentAsString());
        String oldAccess = loginJson.get("accessToken").asText();
        String oldRefresh = loginJson.get("refreshToken").asText();

        // Call /auth/refresh
        MvcResult refreshResult = mockMvc.perform(post("/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"refreshToken\":\"" + oldRefresh + "\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.accessToken").isNotEmpty())
                .andExpect(jsonPath("$.refreshToken").isNotEmpty())
                .andReturn();

        JsonNode refreshJson = objectMapper.readTree(refreshResult.getResponse().getContentAsString());
        String newAccess = refreshJson.get("accessToken").asText();
        String newRefresh = refreshJson.get("refreshToken").asText();

        assertThat(newAccess).isNotEqualTo(oldAccess);
        assertThat(newRefresh).isNotEqualTo(oldRefresh);

        // Old access token must be rejected (revoked in DB)
        mockMvc.perform(get("/users/me")
                        .header("Authorization", "Bearer " + oldAccess))
                .andExpect(status().isUnauthorized());

        // Old refresh token cannot be reused (rotation protection)
        mockMvc.perform(post("/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"refreshToken\":\"" + oldRefresh + "\"}"))
                .andExpect(status().isUnauthorized());

        // New access token works cleanly
        mockMvc.perform(get("/users/me")
                        .header("Authorization", "Bearer " + newAccess))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.email").value("trungnh@hcmute.edu.vn"));
    }

    @Test
    void revokeLogoutAndRevokeAllInvalidateTokensInDatabase() throws Exception {
        MvcResult loginResult = mockMvc.perform(post("/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"email":"admin@hcmute.edu.vn","password":"123456"}
                                """))
                .andExpect(status().isOk())
                .andReturn();

        JsonNode loginJson = objectMapper.readTree(loginResult.getResponse().getContentAsString());
        String accessToken = loginJson.get("accessToken").asText();
        String refreshToken = loginJson.get("refreshToken").asText();

        // Revoke access token explicitly
        mockMvc.perform(post("/auth/revoke")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"token\":\"" + accessToken + "\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.revoked").value(true));

        // Revoked access token returns 401
        mockMvc.perform(get("/users/me")
                        .header("Authorization", "Bearer " + accessToken))
                .andExpect(status().isUnauthorized());

        // Refresh token still active -> obtain fresh pair
        MvcResult refreshed = mockMvc.perform(post("/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"refreshToken\":\"" + refreshToken + "\"}"))
                .andExpect(status().isOk())
                .andReturn();
        JsonNode refreshedJson = objectMapper.readTree(refreshed.getResponse().getContentAsString());
        String freshAccess = refreshedJson.get("accessToken").asText();
        String freshRefresh = refreshedJson.get("refreshToken").asText();

        // Logout revokes both access and refresh
        mockMvc.perform(post("/auth/logout")
                        .header("Authorization", "Bearer " + freshAccess)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"refreshToken\":\"" + freshRefresh + "\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.revokedCount").value(2));

        // Neither access nor refresh works after logout
        mockMvc.perform(get("/users/me")
                        .header("Authorization", "Bearer " + freshAccess))
                .andExpect(status().isUnauthorized());

        mockMvc.perform(post("/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"refreshToken\":\"" + freshRefresh + "\"}"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void tamperedSignatureAndBadCredentialsReturn401() throws Exception {
        mockMvc.perform(post("/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"email":"admin@hcmute.edu.vn","password":"wrong"}
                                """))
                .andExpect(status().isUnauthorized());

        mockMvc.perform(get("/users/me")
                        .header("Authorization", "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJmYWtlIn0.bad_sig"))
                .andExpect(status().isUnauthorized());
    }
}
