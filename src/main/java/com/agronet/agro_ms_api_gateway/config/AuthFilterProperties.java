package com.agronet.agro_ms_api_gateway.config;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.List;

@Component
@ConfigurationProperties(prefix = "gateway.auth")
public class AuthFilterProperties {

    /**
     * Rutas públicas que no requieren autenticación JWT.
     */
    private List<String> publicPaths = new ArrayList<>(List.of(
            "/api/auth/**",
            "/actuator/**",
            "/error"
    ));

    public List<String> getPublicPaths() {
        return publicPaths;
    }

    public void setPublicPaths(List<String> publicPaths) {
        this.publicPaths = publicPaths;
    }
}
