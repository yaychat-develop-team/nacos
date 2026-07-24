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

package com.alibaba.nacos.plugin.auth.impl.configuration.web;

import com.alibaba.nacos.plugin.auth.impl.controller.OidcLoginCompatibility;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * Registers the standard client login controllers when OIDC owns the security filter chain.
 *
 * @author Nacos
 */
@Configuration
@ConditionalOnProperty(name = "nacos.core.auth.system.type", havingValue = "oidc")
public class OidcCompatibilityControllerConfig {
    
    /**
     * Register the v1 and v3 login endpoints used by Nacos SDKs.
     *
     * @return OIDC login compatibility controller
     */
    @Bean
    public OidcLoginCompatibility oidcLoginCompatibility() {
        return new OidcLoginCompatibility();
    }
}
