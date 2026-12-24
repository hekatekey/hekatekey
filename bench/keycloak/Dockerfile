# Keycloak in production mode: an optimized build for PostgreSQL, started with
# `start --optimized` (https://www.keycloak.org/server/containers).
ARG KEYCLOAK_IMAGE=quay.io/keycloak/keycloak:latest
FROM ${KEYCLOAK_IMAGE} AS builder
ENV KC_DB=postgres KC_HEALTH_ENABLED=true KC_METRICS_ENABLED=false
RUN /opt/keycloak/bin/kc.sh build

FROM ${KEYCLOAK_IMAGE}
COPY --from=builder /opt/keycloak/ /opt/keycloak/
ENTRYPOINT ["/opt/keycloak/bin/kc.sh"]
CMD ["start", "--optimized"]
