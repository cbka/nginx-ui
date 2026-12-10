# Runtime source overlay: all 29 modules rebuilt with the same NGINX ABI.
# Base must be the exact existing production image digest.
ARG RUNTIME_BASE
FROM ${RUNTIME_BASE}
ARG BUILD_RUN
LABEL codex.build.run="${BUILD_RUN}"
COPY divert-overlay.sh /tmp/divert-overlay.sh
COPY output/ /tmp/nginx130/
COPY nginx.sha256 sources.sha256 module-sources.lock /usr/local/share/nginx-ui-security/nginx-1.30.9/
RUN set -eu; \
    . /tmp/divert-overlay.sh; \
    sha256sum /usr/local/bin/nginx-ui > /tmp/retained.sha256; \
    for dir in /etc/nginx /usr/local/etc/nginx-ui /usr/local/lua /usr/local/share/nginx-ui-security/debian-original; do \
      if [ -d "$dir" ]; then find "$dir" -type f -exec sha256sum {} + >> /tmp/retained.sha256; fi; \
    done; \
    mkdir -p /usr/local/share/nginx-ui-security/debian-original; \
    ensure_diversion /usr/sbin/nginx /usr/local/share/nginx-ui-security/debian-original/nginx; \
    install -m 0755 /tmp/nginx130/nginx /usr/sbin/nginx; \
    for file in /usr/lib/nginx/modules/*.so; do \
      name="$(basename "$file")"; \
      test -s "/tmp/nginx130/$name"; \
      ensure_diversion "$file" "/usr/local/share/nginx-ui-security/debian-original/$name"; \
      install -m 0644 "/tmp/nginx130/$name" "$file"; \
    done; \
    for rel in nginx.pm auto/nginx/nginx.so; do \
      path="/usr/lib/x86_64-linux-gnu/perl5/5.40/$rel"; \
      ensure_diversion "$path" "$path.debian-original"; \
    done; \
    cp /tmp/nginx130/perl-lib/nginx.pm /usr/lib/x86_64-linux-gnu/perl5/5.40/nginx.pm; \
    cp /tmp/nginx130/perl-auto/nginx/nginx.so /usr/lib/x86_64-linux-gnu/perl5/5.40/auto/nginx/nginx.so; \
    nginx -v 2>&1 | grep -Fx 'nginx version: nginx/1.30.9'; \
    nginx -t; \
    sha256sum /usr/sbin/nginx /usr/lib/nginx/modules/*.so > /usr/local/share/nginx-ui-security/nginx-1.30.9/runtime.sha256; \
    sha256sum --quiet -c /tmp/retained.sha256; \
    rm -rf /tmp/nginx130 /tmp/divert-overlay.sh /tmp/retained.sha256
LABEL org.nginx-ui.security.nginx.version="1.30.9"
