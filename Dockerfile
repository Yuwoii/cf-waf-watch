FROM python:3.12-alpine
RUN mkdir /state && chown 1000:1000 /state
WORKDIR /app
COPY LICENSE ./
COPY cf_waf_watch ./cf_waf_watch
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    STATE_FILE=/state/state.json
LABEL org.opencontainers.image.title="cf-waf-watch" \
      org.opencontainers.image.description="Posts WAF hits and traffic spikes on a Cloudflare Free zone to Discord or Slack" \
      org.opencontainers.image.source="https://github.com/Yuwoii/cf-waf-watch" \
      org.opencontainers.image.licenses="MIT"
USER 1000:1000
VOLUME /state
ENTRYPOINT ["python", "-m", "cf_waf_watch"]
