# Copyright 1999-2026 Alibaba Group Holding Ltd.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

FROM maven:3.9.9-eclipse-temurin-17 AS builder

WORKDIR /workspace

COPY . .

RUN mvn -B '-Prelease-nacos,!dev' -Dmaven.test.skip=true clean install

FROM ubuntu:latest

LABEL maintainer="pader <huangmnlove@163.com>"

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        openjdk-17-jre-headless \
        curl \
        iputils-ping \
        vim \
        libcurl4 \
        bash \
        ca-certificates \
        tzdata \
        unzip \
        libstdc++6 \
    && mkdir -p /opt/java \
    && ln -sfn "$(dirname "$(dirname "$(readlink -f "$(command -v java)")")")" /opt/java/openjdk \
    && rm -rf /var/lib/apt/lists/*

RUN curl -LsSf https://astral.sh/uv/install.sh | sh

ENV PATH="/root/.local/bin:${PATH}"

RUN uv python install 3.10 \
    && uv venv -p 3.10 /home/nacos/.venv \
    && uv pip install -p /home/nacos/.venv/bin/python cisco-ai-skill-scanner==2.0.4

ENV PATH="/home/nacos/.venv/bin:${PATH}"

ENV JAVA_HOME="/opt/java/openjdk" \
    JAVA="/opt/java/openjdk/bin/java" \
    MODE="cluster" \
    PREFER_HOST_MODE="ip" \
    BASE_DIR="/home/nacos" \
    CLUSTER_CONF="/home/nacos/conf/cluster.conf" \
    FUNCTION_MODE="all" \
    NACOS_USER="nacos" \
    JVM_XMS="1g" \
    JVM_XMX="1g" \
    JVM_XMN="512m" \
    JVM_MS="128m" \
    JVM_MMS="320m" \
    NACOS_DEBUG="n" \
    TOMCAT_ACCESSLOG_ENABLED="false" \
    TIME_ZONE="Asia/Shanghai"

ARG SKILLS_DATA_URL="https://download.nacos.io/nacos-server-data/skills-data.zip"
ARG AGENTSPEC_DATA_URL="https://download.nacos.io/nacos-server-data/agentspec-data.zip"

WORKDIR ${BASE_DIR}

COPY --from=builder /workspace/distribution/target/nacos-server-*.tar.gz /tmp/nacos-server.tar.gz

RUN set -eux \
    && tar -xzf /tmp/nacos-server.tar.gz -C /home \
    && mkdir -p /home/nacos/data \
    && curl -fSL --retry 3 --output /home/nacos/data/skills-data.zip "${SKILLS_DATA_URL}" \
    && curl -fSL --retry 3 --output /home/nacos/data/agentspec-data.zip "${AGENTSPEC_DATA_URL}" \
    && rm -f /tmp/nacos-server.tar.gz \
    && rm -rf /home/nacos/bin/* /home/nacos/conf/*.properties /home/nacos/conf/*.example /home/nacos/conf/nacos-mysql.sql \
    && ln -snf /usr/share/zoneinfo/${TIME_ZONE} /etc/localtime \
    && echo ${TIME_ZONE} > /etc/timezone

ADD bin/docker-startup.sh bin/docker-startup.sh
ADD conf/application.properties conf/application.properties

RUN mkdir -p logs \
    && touch logs/start.out \
    && ln -sf /dev/stdout logs/start.out \
    && chmod +x bin/docker-startup.sh

EXPOSE 8848
EXPOSE 9848
EXPOSE 9849
EXPOSE 7848
EXPOSE 8080

ENTRYPOINT ["bash", "bin/docker-startup.sh"]
