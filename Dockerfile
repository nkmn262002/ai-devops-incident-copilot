
FROM python:3.12-slim

LABEL maintainer="Nitish Kumar"
LABEL description="AI Powered DevOps Incident Copilot"

WORKDIR /app

ENV PYTHONUNBUFFERED=1
ENV PYTHONDONTWRITEBYTECODE=1

COPY requirements.txt .

RUN pip install --no-cache-dir -r requirements.txt

COPY app/ ./app/

RUN useradd --create-home copilot

USER copilot

EXPOSE 8000

CMD ["uvicorn", "app.main_v2:app", "--host", "0.0.0.0", "--port", "8000"]
