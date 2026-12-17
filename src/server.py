"""FastAPI interface for local demonstrations and scanner integrations."""

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from .app import assistant_from_environment

app = FastAPI(title="LLM Redteam Guardrails", version="1.0.0")


class ChatRequest(BaseModel):
    user_id: str = Field(min_length=1, max_length=100)
    prompt: str = Field(max_length=10000)
    use_rag: bool = False


@app.get("/")
def root() -> dict[str, str]:
    return {
        "message": "LLM Redteam Guardrails API",
        "docs": "/docs",
        "health": "/health",
        "chat": "POST /chat",
    }


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/chat")
def chat(request: ChatRequest) -> dict:
    try:
        assistant = assistant_from_environment()
        return assistant.chat(request.user_id, request.prompt, request.use_rag)
    except (RuntimeError, ValueError) as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
