FROM scratch

LABEL org.opencontainers.image.source="https://github.com/prometheus/prometheus" \
      org.opencontainers.image.revision="e2e28adeee2c5883d000fc82aca6008cfbf7e96d"

COPY prometheus /bin/prometheus
COPY LICENSE NOTICE /

USER 65534:65534
ENTRYPOINT ["/bin/prometheus"]
