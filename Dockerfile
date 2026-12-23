# Stage 1: Build Frontend
FROM node:22-alpine@sha256:1314fb30ec37592d5845e5a160d522c0e680972aa534549940b8d73bde88481a AS frontend-build
WORKDIR /app
# .npmrc sets legacy-peer-deps (jest-dom's over-strict optional vitest peer); must be present for npm ci
COPY frontend/package*.json frontend/.npmrc ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

# Stage 2: Build Backend
FROM eclipse-temurin:21-jdk-alpine@sha256:c07bb82e004a166b5d3d63b84ad70e2e822f228505e2e0c0b8dfdc2890d22f13 AS backend-build
WORKDIR /app

# Copy gradle wrapper and config
COPY gradle/ gradle/
COPY gradlew ./
COPY settings.gradle.kts build.gradle.kts gradle.properties ./
COPY gnm-app/build.gradle.kts gnm-app/
COPY config/ config/

RUN chmod +x ./gradlew

# Copy source code
COPY gnm-app/src/ gnm-app/src/

# Copy frontend build to quarkus resources
COPY --from=frontend-build /app/dist/ gnm-app/src/main/resources/META-INF/resources/

# Build Quarkus application in fast-jar format
RUN ./gradlew :gnm-app:build -Dquarkus.package.type=fast-jar -x test --no-daemon

# Stage 3: Runtime
FROM eclipse-temurin:21-jre-alpine@sha256:5d7689f47d670aca766b9503a70bccc2d73b4eb9221ae8f714ae958313c4ce70

# Install libpcap for pcap4j (network scanning), postgresql-client for backups, and curl for HEALTHCHECK
RUN apk add --no-cache libpcap postgresql-client curl libcap \
    && addgroup -g 10001 -S gnm \
    && adduser -u 10001 -S -G gnm -h /app gnm

# Grant ONLY raw-socket capabilities to the java binary so the app can stay non-root (UID 10001).
# Docker cap_add alone cannot give a non-root process effective capabilities (no ambient caps).
# Binaries with file capabilities run in secure-exec mode and ignore LD_LIBRARY_PATH, so the JVM
# library directories must be registered for musl explicitly. The container must be started with
# cap_add NET_RAW/NET_ADMIN (and cap_drop ALL); without them java will refuse to start.
RUN printf '/opt/java/openjdk/lib\n/opt/java/openjdk/lib/server\n/lib\n/usr/local/lib\n/usr/lib\n' > /etc/ld-musl-$(uname -m).path \
    && setcap cap_net_raw,cap_net_admin+eip "$(readlink -f /opt/java/openjdk/bin/java)"

WORKDIR /app

# Create private key directory with strict owner-only permissions
RUN mkdir -p /app/keys && chown -R 10001:10001 /app && chmod 700 /app/keys

# Copy entrypoint and fast-jar directories from the build stage
COPY --chown=10001:10001 docker-entrypoint.sh /app/docker-entrypoint.sh
RUN chmod 750 /app/docker-entrypoint.sh
COPY --chown=10001:10001 --from=backend-build /app/gnm-app/build/quarkus-app/app/ ./app/
COPY --chown=10001:10001 --from=backend-build /app/gnm-app/build/quarkus-app/lib/ ./lib/
COPY --chown=10001:10001 --from=backend-build /app/gnm-app/build/quarkus-app/quarkus/ ./quarkus/
COPY --chown=10001:10001 --from=backend-build /app/gnm-app/build/quarkus-app/quarkus-run.jar ./

USER 10001:10001

EXPOSE 8080 8443
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
    CMD curl -kfsS https://127.0.0.1:${QUARKUS_HTTP_SSL_PORT:-8443}/q/health/live || curl -fsS http://127.0.0.1:${QUARKUS_HTTP_PORT:-8080}/q/health/live || exit 1
ENTRYPOINT ["/app/docker-entrypoint.sh"]
