FROM eclipse-temurin:17-jdk-jammy AS builder

WORKDIR /src
COPY . .

RUN --mount=type=cache,target=/root/.m2 \
    ./mvnw -pl plugin-default-impl/nacos-default-auth-plugin,plugin-default-impl/nacos-oidc-auth-plugin \
    -Drevision=3.2.3 spotless:check
RUN --mount=type=cache,target=/root/.m2 \
    ./mvnw -pl plugin-default-impl/nacos-default-auth-plugin,plugin-default-impl/nacos-oidc-auth-plugin -am \
    -Drevision=3.2.3 \
    -Dtest=JwtTokenValidatorTest,OidcAuthenticationManagerTest,OidcAuthConfigTest,OidcLoginCompatibilityTest,UserControllerTest,UserControllerV3Test,NacosAuthPluginControllerConfigTest \
    -Dsurefire.failIfNoSpecifiedTests=false test
RUN --mount=type=cache,target=/root/.m2 \
    ./mvnw -pl plugin-default-impl/nacos-default-auth-plugin,plugin-default-impl/nacos-oidc-auth-plugin -am \
    -Drevision=3.2.3 \
    -DskipTests package

FROM docker.io/nacos/nacos-server:v3.2.3@sha256:059ca6313125c9ec43854d87d10b0d52fbbe86e595afad89b04da3ad5e2a3fde

COPY --from=builder --chown=1000:1000 \
    /src/plugin-default-impl/nacos-default-auth-plugin/target/default-auth-plugin-3.2.3.jar \
    /home/nacos/plugins/default-auth-plugin-3.2.3.jar
COPY --from=builder --chown=1000:1000 \
    /src/plugin-default-impl/nacos-oidc-auth-plugin/target/nacos-oidc-auth-plugin-3.2.3.jar \
    /home/nacos/plugins/nacos-oidc-auth-plugin-3.2.3.jar
