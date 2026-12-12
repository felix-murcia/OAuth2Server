package com.oauth.infrastructure.input.rest.dto;

import jakarta.validation.constraints.AssertTrue;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import lombok.Data;
import lombok.NoArgsConstructor;
import lombok.AllArgsConstructor;

@Data
@NoArgsConstructor
@AllArgsConstructor
public class CreateUserDto {
    @NotNull
    @Pattern(regexp = "[A-Za-z0-9._@-]{3,50}")
    private String username;
    @NotBlank
    @Size(max = 100)
    private String fullName;
    @NotBlank
    @Email
    @Size(max = 100)
    private String email;
    @NotNull
    @Size(min = 8, max = 72)
    private String password;
    private String password2;
    /** Aplicación del usuario; sin ella se crea una cuenta de administración. */
    private String clientId;

    @AssertTrue(message = "password2 no coincide con password")
    private boolean isPasswordConfirmed() {
        return password2 == null || password2.equals(password);
    }
}
