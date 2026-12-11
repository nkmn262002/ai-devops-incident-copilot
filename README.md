
# AI-Powered DevOps Incident Copilot

An AI-assisted incident detection, diagnosis and
human-approved remediation platform for cloud-native
applications.

## Features

- FastAPI webhook integration
- Redis-based asynchronous job processing
- Alert deduplication
- Webhook authentication
- Docker multi-container architecture
- Simulated incident processing

## Planned Integrations

- AWS EKS
- Terraform
- Jenkins CI/CD
- AWS ECR
- Prometheus and Grafana
- Grafana Loki
- Claude AI
- Slack approval workflow
- Argo CD
- Kubernetes remediation
- AWS Secrets Manager

## Architecture

Alertmanager -> FastAPI -> Redis -> ARQ Worker

## Getting Started

Copy the environment configuration:

    cp .env.example .env

Set a secure WEBHOOK_TOKEN in .env.

Build and start the containers:

    docker compose up -d --build

Check application health:

    curl http://localhost:8000/healthz

View worker logs:

    docker compose logs -f worker

## Project Status

Development in progress.
Currently using a simulated incident worker.
Production integrations require further testing.

## Author

M N Nitish Kumar
CI/CD automated using Jenkins and Trivy.
