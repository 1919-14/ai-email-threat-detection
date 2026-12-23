FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

RUN groupadd --system sandbox \
    && useradd --system --gid sandbox --no-create-home --shell /usr/sbin/nologin sandbox \
    && mkdir -p /data/jobs \
    && chown -R sandbox:sandbox /data/jobs \
    && chmod 0777 /data/jobs

COPY worker.py ./

USER sandbox

CMD ["python", "worker.py"]
