FROM python:3.13.8-slim@sha256:4ccb800f2e606c3b599441da7845431f84fa7e72a0ae7190cf2e80934ab8a5ea
WORKDIR /app
COPY verify.py rfc8785_jcs.py /app/
RUN groupadd --gid 65532 app && useradd --uid 65532 --gid 65532 --home-dir /app --no-create-home --shell /usr/sbin/nologin app
USER 65532:65532
ENTRYPOINT ["python3", "/app/verify.py", "/input/bundle.tar.gz"]
