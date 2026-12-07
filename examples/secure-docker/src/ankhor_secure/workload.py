import math
import os
from pathlib import Path
from fastapi import FastAPI, HTTPException, Header
from pydantic import BaseModel, ConfigDict
from .sdk import WorkloadClient, HardwareWorkloadClient


class Input(BaseModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)
    value: float


def create_app(client):
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

    @app.post("/compute")
    def compute(body: Input, x_ankhor_ticket: str = Header(default="")):
        try:
            result = client.compute(body.value, x_ankhor_ticket)
            if not math.isfinite(result):
                raise ValueError("Non-finite result")
            return {"result": result}
        except Exception:
            raise HTTPException(503, "Protected operation unavailable") from None
    return app


def app_factory():
    if os.environ.get("ANKHOR_HARDWARE_URL"):
        return create_app(HardwareWorkloadClient(os.environ["ANKHOR_HARDWARE_URL"],Path(os.environ["ANKHOR_HARDWARE_TOKEN_FILE"]).read_text().strip()))
    return create_app(WorkloadClient(os.environ["ANKHOR_AGENT_URL"], Path(os.environ["ANKHOR_AGENT_TOKEN_FILE"]).read_text().strip()))
