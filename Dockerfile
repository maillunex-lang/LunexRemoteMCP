FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && useradd --system --uid 10001 --home-dir /nonexistent --shell /usr/sbin/nologin lunex
COPY --chown=10001:10001 server.py oauth_provider.py oauth_redirect.py owner_auth.py README.md ./
COPY --chown=10001:10001 roadmap_engine.py memory_store.py device_registry.py security_policy.py task_queue.py owner_session.py readonly_work.py file_relay.py transfer_grants.py binary_transfer.py panel_delegation.py AGENTS.md ./
COPY --chown=10001:10001 docs docs/
COPY --chown=10001:10001 file_broker_queue.py ./
COPY --chown=10001:10001 scripts/roadmap.py scripts/roadmap.py
COPY --chown=10001:10001 scripts/windows_file_broker.py scripts/windows_file_broker.py
USER 10001:10001
EXPOSE 8000
CMD ["python", "server.py"]
