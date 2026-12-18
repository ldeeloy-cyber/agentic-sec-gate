FROM python@sha256:a36c24f9cbdf4fd0f52d67f0823eeac19c2028c637cecc392d97f980d4fec56b
ENV PYTHONPATH=/app PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY runtime_service.py runtime_client.py runtime_guard.py gate_core.py governance.py llm_controls.py /app/
COPY deployment/k3s/policy.json /app/policy.json
USER 10001:10003
