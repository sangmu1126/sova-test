# Standard LTS data plane; configuration and leaf keys are mounted separately.
FROM haproxy:3.4.8-alpine3.24@sha256:ad1bb9e0745430a6126befde0e5d01b779a6eb28545d7f97074f4e4d9986772a
USER 0:0
# Exact vendor-fixed BusyBox and OpenSSL packages.
RUN apk add --no-cache 'busybox=1.37.0-r32' 'busybox-binsh=1.37.0-r32' \
    'ssl_client=1.37.0-r32' 'libcrypto3=3.5.10-r0' 'libssl3=3.5.10-r0'
USER 10001:10001
