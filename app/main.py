
from fastapi import FastAPI

from app.api.router import api_router


app = FastAPI(
    title="AI Calendar Planning Assistant",
    version="0.1.0",
    description="API for an AI-powered calendar planning assistant.",
)

app.include_router(
    api_router,
    prefix="/api/v1",
)


@app.get("/", include_in_schema=False)
def root() -> dict[str, str]:
    return {"message": "AI Calendar Planning Assistant API"}
