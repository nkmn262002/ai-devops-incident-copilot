import os
import asyncio
from arq.connections import RedisSettings


async def analyze_alert(ctx, alert):

    labels = alert.get("labels", {})

    print("\n===== INCIDENT DETECTED =====", flush=True)

    print("Alert:", labels.get("alertname"), flush=True)
    print("Severity:", labels.get("severity"), flush=True)
    print("Namespace:", labels.get("namespace"), flush=True)
    print("Pod:", labels.get("pod"), flush=True)

    print("Analyzing incident...", flush=True)

    await asyncio.sleep(3)

    print("Test diagnosis: High CPU utilization", flush=True)
    print("Recommended action: Investigate pod", flush=True)
    print("===== ANALYSIS COMPLETED =====\n", flush=True)

    return {"status": "completed"}


class WorkerSettings:

    functions = [analyze_alert]

    redis_settings = RedisSettings.from_dsn(
        os.getenv("REDIS_URL", "redis://localhost:6379")
    )
