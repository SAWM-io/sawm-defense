FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76
LABEL org.opencontainers.image.version="1.6.2"
WORKDIR /app
RUN mkdir -p /run/lab && chown 10001:10001 /run/lab && chmod 700 /run/lab
COPY vendor/ vendor/
COPY web/ web/
COPY LICENSE NOTICE *.py ./
RUN chmod -R a+rX /app
USER 10001:10001
EXPOSE 8788/tcp
CMD ["python", "-Bu", "app.py", "--desktop"]
