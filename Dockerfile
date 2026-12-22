# syntax=docker/dockerfile:1
# One Dockerfile for all Spring Boot modules. Build with:
#   docker build --build-arg MODULE=gateway -t kss/gateway .
#   docker build --build-arg MODULE=demo-servers/crm -t kss/demo-crm .

FROM maven:3.9-eclipse-temurin-21 AS build
ARG MODULE
WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/root/.m2 \
    mvn -B -q -pl "${MODULE}" -am package -DskipTests \
 && cp "${MODULE}"/target/*-SNAPSHOT.jar /app.jar

FROM eclipse-temurin:21-jre-alpine
RUN apk upgrade --no-cache \
 && addgroup -S kss && adduser -S -G kss kss \
 && install -d -o kss -g kss -m 700 /var/lib/kss
WORKDIR /app
COPY --from=build /app.jar app.jar
USER kss
EXPOSE 8080 8082
HEALTHCHECK --interval=10s --timeout=3s --start-period=30s --retries=5 \
  CMD wget -q -O /dev/null http://localhost:8082/actuator/health || exit 1
ENTRYPOINT ["java", "-XX:MaxRAMPercentage=75", "-jar", "/app/app.jar"]
