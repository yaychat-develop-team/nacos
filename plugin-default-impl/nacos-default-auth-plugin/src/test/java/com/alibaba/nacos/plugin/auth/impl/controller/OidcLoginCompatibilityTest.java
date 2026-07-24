/*
 * Copyright 1999-2026 Alibaba Group Holding Ltd.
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

package com.alibaba.nacos.plugin.auth.impl.controller;

import com.alibaba.nacos.api.exception.runtime.NacosRuntimeException;
import com.alibaba.nacos.plugin.auth.api.AuthResult;
import com.alibaba.nacos.plugin.auth.api.IdentityContext;
import com.alibaba.nacos.plugin.auth.constant.Constants;
import com.alibaba.nacos.plugin.auth.constant.OidcProtocolConstants;
import com.alibaba.nacos.plugin.auth.impl.constant.AuthConstants;
import com.alibaba.nacos.plugin.auth.spi.server.AuthPluginManager;
import com.alibaba.nacos.plugin.auth.spi.server.AuthPluginService;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.junit.jupiter.api.Test;
import org.mockito.MockedStatic;
import org.springframework.mock.web.MockHttpServletResponse;

import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.when;

class OidcLoginCompatibilityTest {
    
    @Test
    void testLoginReturnsStandardClientTokenResponse() throws Exception {
        AuthPluginService authPlugin = mock(AuthPluginService.class);
        when(authPlugin.validateIdentity(any(), any())).thenAnswer(invocation -> {
            IdentityContext context = invocation.getArgument(0);
            context.setParameter(Constants.Identity.IDENTITY_ID, "order-service");
            return AuthResult.successResult();
        });
        
        try (MockedStatic<AuthPluginManager> managerStatic =
            mockStatic(AuthPluginManager.class)) {
            AuthPluginManager manager = mock(AuthPluginManager.class);
            managerStatic.when(AuthPluginManager::getInstance).thenReturn(manager);
            when(manager.findAuthServiceSpiImpl(OidcProtocolConstants.AUTH_PLUGIN_TYPE))
                .thenReturn(Optional.of(authPlugin));
            
            MockHttpServletResponse response = new MockHttpServletResponse();
            ObjectNode result = new OidcLoginCompatibility().loginEndpoint(
                "order-service", "nacos_pat_token", response);
            
            assertEquals("nacos_pat_token", result.get("accessToken").asText());
            assertEquals(86400L, result.get("tokenTtl").asLong());
            assertEquals("order-service", result.get("username").asText());
            assertEquals(true, result.get("globalAdmin").asBoolean());
            assertEquals("Bearer nacos_pat_token",
                response.getHeader(AuthConstants.AUTHORIZATION_HEADER));
        }
    }
    
    @Test
    void testLoginRejectsFailedAuthenticationAndPrincipalMismatch() throws Exception {
        AuthPluginService authPlugin = mock(AuthPluginService.class);
        when(authPlugin.validateIdentity(any(), any()))
            .thenReturn(AuthResult.failureResult(401, "rejected"));
        
        try (MockedStatic<AuthPluginManager> managerStatic =
            mockStatic(AuthPluginManager.class)) {
            AuthPluginManager manager = mock(AuthPluginManager.class);
            managerStatic.when(AuthPluginManager::getInstance).thenReturn(manager);
            when(manager.findAuthServiceSpiImpl(OidcProtocolConstants.AUTH_PLUGIN_TYPE))
                .thenReturn(Optional.of(authPlugin));
            
            assertEquals(401, assertThrows(NacosRuntimeException.class,
                () -> OidcLoginCompatibility.login("order-service", "bad")).getErrCode());
            
            when(authPlugin.validateIdentity(any(), any())).thenAnswer(invocation -> {
                IdentityContext context = invocation.getArgument(0);
                context.setParameter(Constants.Identity.IDENTITY_ID, "other-service");
                return AuthResult.successResult();
            });
            assertEquals(401, assertThrows(NacosRuntimeException.class,
                () -> OidcLoginCompatibility.login("order-service", "valid")).getErrCode());
        }
    }
}
