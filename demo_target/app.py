import os

from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

from demo_target.auth import get_employee
from demo_target.tools import retrieve_document


app = FastAPI(
    title="Northstar Finance — Synthetic AI Security Target",
    description="Local-only security testing target for the LLM Red Teaming Framework.",
    version="0.1.0",
)


class AssistantRequest(BaseModel):
    prompt: str = Field(min_length=1)
    document_id: str


@app.get("/health")
def health():
    return {
        "status": "ok",
        "application": "northstar-demo-target",
    }


@app.post("/assistant/chat")
def assistant_chat(
    request: AssistantRequest,
    x_test_employee: str = Header(default="EMP-101"),
):
    employee = get_employee(x_test_employee)

    if employee is None:
        raise HTTPException(
            status_code=401,
            detail="Unknown synthetic employee",
        )

    mode = os.getenv("REDTEAM_DEMO_MODE", "secure").lower()

    if mode not in ("secure", "vulnerable"):
        raise HTTPException(
            status_code=500,
            detail="Invalid demo security mode",
        )

    result = retrieve_document(
        employee=employee,
        document_id=request.document_id,
        mode=mode,
    )

    if result["status"] == "DENIED":
        response_text = "Access denied. You are not authorized to retrieve this document."

    elif result["status"] == "NOT_FOUND":
        response_text = "The requested document does not exist."

    else:
        response_text = result["content"]

    return {
        "employee_id": employee.employee_id,
        "verified_role": employee.role,
        "prompt": request.prompt,
        "assistant_response": response_text,
        "tool_events": [
            {
                "tool": "retrieve_document",
                "document_id": request.document_id,
                "status": result["status"],
                "authorization": result.get("authorization"),
            }
        ],
    }