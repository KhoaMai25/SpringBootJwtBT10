package vn.iotstar;

import org.springframework.boot.CommandLineRunner;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.Bean;
import org.springframework.security.crypto.password.PasswordEncoder;
import vn.iotstar.entity.User;
import vn.iotstar.repository.UserRepository;

@SpringBootApplication
public class NimbusJwtApplication {

    public static void main(String[] args) {
        SpringApplication.run(NimbusJwtApplication.class, args);
    }

    @Bean
    CommandLineRunner seedUsers(UserRepository userRepository, PasswordEncoder passwordEncoder) {
        return args -> {
            if (userRepository.findByEmail("trungnh@hcmute.edu.vn").isEmpty()) {
                User user = new User();
                user.setFullName("Nguyễn Hữu Trung");
                user.setEmail("trungnh@hcmute.edu.vn");
                user.setImages("/images/avatar.png");
                user.setRole("ROLE_USER");
                user.setPassword(passwordEncoder.encode("123456"));
                userRepository.save(user);
            }
            if (userRepository.findByEmail("admin@hcmute.edu.vn").isEmpty()) {
                User admin = new User();
                admin.setFullName("Mai Anh Khoa");
                admin.setEmail("admin@hcmute.edu.vn");
                admin.setImages("/images/avatar.png");
                admin.setRole("ROLE_ADMIN");
                admin.setPassword(passwordEncoder.encode("123456"));
                userRepository.save(admin);
            }
        };
    }
}
