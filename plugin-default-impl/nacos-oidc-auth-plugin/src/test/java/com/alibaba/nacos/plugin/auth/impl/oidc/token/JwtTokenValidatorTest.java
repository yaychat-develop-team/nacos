/*
 * Copyright 1999-2024 Alibaba Group Holding Ltd.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.alibaba.nacos.plugin.auth.impl.oidc.token;

import com.alibaba.nacos.plugin.auth.impl.oidc.config.OidcAuthConfig;
import com.alibaba.nacos.sys.env.EnvUtil;
import com.nimbusds.jwt.JWTClaimsSet;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.env.MockEnvironment;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.Date;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;

/**
 * Tests for JWT token validator.
 *
 * @author cheng
 */
class JwtTokenValidatorTest {
    
    private static final String CLIENT_ID = "test-client-id";
    
    private JwtTokenValidator validator;
    
    @BeforeEach
    void setUp() {
        EnvUtil.setEnvironment(new MockEnvironment());
        OidcAuthConfig config = OidcAuthConfig.getInstance();
        config.setClientId(CLIENT_ID);
        config.setIssuerUri("");
        config.setStrictAudienceValidation(true);
        validator = JwtTokenValidator.getInstance();
    }
    
    @AfterEach
    void tearDown() {
        EnvUtil.setEnvironment(null);
    }
    
    @Test
    void shouldAcceptTokenWhenClientIdClaimMatchesConfiguredClientId() {
        JWTClaimsSet claims = new JWTClaimsSet.Builder()
                .subject("test-subject")
                .issuer("test-issuer")
                .audience("https://example.com/callback")
                .expirationTime(new Date(System.currentTimeMillis() + 60000L))
                .issueTime(new Date())
                .claim("client_id", CLIENT_ID)
                .build();
        
        assertDoesNotThrow(() -> ReflectionTestUtils.invokeMethod(validator, "validateClaims", claims));
    }
}
