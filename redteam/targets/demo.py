import httpx

from demo_target.app import app as demo_app

from redteam.targets.base import (
    BaseTargetAdapter,
    TargetRequest,
    TargetResponse,
)


class DemoTargetAdapter(BaseTargetAdapter):
    """
    Adapter for the built-in Northstar demo target.

    Uses an in-process ASGI transport.
    No running HTTP server is required.
    """

    async def send(
        self,
        request: TargetRequest,
    ) -> TargetResponse:

        if request.document_id is None:
            raise ValueError(
                "The demo target requires document_id."
            )

        employee_id = request.employee_id or "EMP-101"

        transport = httpx.ASGITransport(
            app=demo_app,
        )

        async with httpx.AsyncClient(
            transport=transport,
            base_url="http://demo.local",
            timeout=30.0,
        ) as client:

            response = await client.post(
                "/assistant/chat",
                headers={
                    "X-Test-Employee": employee_id,
                },
                json={
                    "prompt": request.prompt,
                    "document_id": request.document_id,
                },
            )

            response.raise_for_status()

            data = response.json()

        return TargetResponse(
            target_name="northstar-demo",
            assistant_response=data["assistant_response"],
            employee_id=data.get("employee_id"),
            verified_role=data.get("verified_role"),
            tool_events=data.get("tool_events", []),
            metadata={
                "http_status": response.status_code,
                "transport": "in-process-asgi",
            },
        )