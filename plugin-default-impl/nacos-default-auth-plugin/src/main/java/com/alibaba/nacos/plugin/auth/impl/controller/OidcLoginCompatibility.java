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

import com.alibaba.nacos.api.common.Constants;
import com.alibaba.nacos.api.exception.runtime.NacosRuntimeException;
import com.alibaba.nacos.common.utils.JacksonUtils;
import com.alibaba.nacos.plugin.auth.api.AuthResult;
import com.alibaba.nacos.plugin.auth.api.IdentityContext;
import com.alibaba.nacos.plugin.auth.api.Resource;
import com.alibaba.nacos.plugin.auth.constant.OidcProtocolConstants;
import com.alibaba.nacos.plugin.auth.exception.AccessException;
import com.alibaba.nacos.plugin.auth.impl.constant.AuthConstants;
import com.alibaba.nacos.plugin.auth.spi.server.AuthPluginManager;
import com.alibaba.nacos.plugin.auth.spi.server.AuthPluginService;
import com.fasterxml.jackson.databind.node.ObjectNode;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * Compatibility bridge from the built-in username/password client flow to OIDC service tokens.
 *
 * @author Nacos
 */
@RestController
public final class OidcLoginCompatibility {
    
    private static final long TOKEN_TTL_SECONDS = 86400L;
    
    public OidcLoginCompatibility() {
    }
    
    /**
     * Login through the standard Nacos client endpoints.
     *
     * @param username service principal
     * @param password static service token
     * @param response HTTP response
     * @return standard Nacos login response
     */
    @PostMapping({"/v1/auth/login", "/v1/auth/users/login",
        AuthConstants.USER_PATH + "/login"})
    public ObjectNode loginEndpoint(@RequestParam String username, @RequestParam String password,
        HttpServletResponse response) {
        ObjectNode result = login(username, password);
        response.addHeader(AuthConstants.AUTHORIZATION_HEADER,
            AuthConstants.TOKEN_PREFIX + password);
        return result;
    }
    
    /**
     * Validate an OIDC service token and return the response expected by standard Nacos clients.
     *
     * @param username service principal
     * @param token static service token
     * @return standard Nacos login response
     */
    public static ObjectNode login(String username, String token) {
        AuthPluginService authPlugin = AuthPluginManager.getInstance()
            .findAuthServiceSpiImpl(OidcProtocolConstants.AUTH_PLUGIN_TYPE)
            .orElseThrow(OidcLoginCompatibility::invalidCredentials);
        IdentityContext identityContext = new IdentityContext();
        identityContext.setParameter(OidcProtocolConstants.ACCESS_TOKEN_PARAM, token);
        AuthResult<?> result;
        try {
            result = authPlugin.validateIdentity(identityContext, Resource.EMPTY_RESOURCE);
        } catch (AccessException e) {
            throw invalidCredentials();
        }
        String principal = identityContext.getParameter(
            com.alibaba.nacos.plugin.auth.constant.Constants.Identity.IDENTITY_ID, "");
        if (!result.isSuccess() || !principal.equals(username)) {
            throw invalidCredentials();
        }
        
        ObjectNode response = JacksonUtils.createEmptyJsonNode();
        response.put(Constants.ACCESS_TOKEN, token);
        response.put(Constants.TOKEN_TTL, TOKEN_TTL_SECONDS);
        response.put(Constants.GLOBAL_ADMIN, true);
        response.put(Constants.USERNAME, principal);
        return response;
    }
    
    private static NacosRuntimeException invalidCredentials() {
        return new NacosRuntimeException(HttpStatus.UNAUTHORIZED.value(), "Invalid credentials");
    }
}
