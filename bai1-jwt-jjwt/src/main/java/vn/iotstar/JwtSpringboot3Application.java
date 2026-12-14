package vn.iotstar;

import org.springframework.boot.CommandLineRunner;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.Bean;
import org.springframework.security.crypto.password.PasswordEncoder;
import vn.iotstar.entity.User;
import vn.iotstar.repository.UserRepository;

@SpringBootApplication
public class JwtSpringboot3Application {

    public static void main(String[] args) {
        SpringApplication.run(JwtSpringboot3Application.class, args);
    }

    @Bean
    CommandLineRunner seedDemoUser(UserRepository userRepository, PasswordEncoder passwordEncoder) {
        return args -> {
            if (userRepository.findByEmail("trungnh@hcmute.edu.vn").isEmpty()) {
                User demo = new User();
                demo.setFullName("Nguyễn Hữu Trung");
                demo.setEmail("trungnh@hcmute.edu.vn");
                demo.setImages("/images/avatar.png");
                demo.setPassword(passwordEncoder.encode("123456"));
                userRepository.save(demo);
            }
        };
    }
}
