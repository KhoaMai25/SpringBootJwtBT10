package vn.iotstar.repository;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;
import vn.iotstar.entity.Token;
import vn.iotstar.entity.TokenType;

import java.util.List;
import java.util.Optional;

@Repository
public interface TokenRepository extends JpaRepository<Token, Long> {

    Optional<Token> findByToken(String token);

    Optional<Token> findByJti(String jti);

    @Query("""
            select t from Token t
            where t.user.id = :userId and t.revoked = false and t.expired = false
            """)
    List<Token> findAllValidTokensByUser(@Param("userId") Integer userId);

    @Query("""
            select t from Token t
            where t.user.id = :userId and t.tokenType = :tokenType and t.revoked = false and t.expired = false
            """)
    List<Token> findAllValidTokensByUserAndType(@Param("userId") Integer userId,
                                                @Param("tokenType") TokenType tokenType);

    List<Token> findByUserIdOrderByIssuedAtDesc(Integer userId);
}
