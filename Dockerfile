FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && useradd --system --uid 10001 --home-dir /nonexistent --shell /usr/sbin/nologin lunex
COPY --chown=10001:10001 server.py oauth_provider.py owner_auth.py README.md ./
USER 10001:10001
EXPOSE 8000
CMD ["python", "server.py"]
