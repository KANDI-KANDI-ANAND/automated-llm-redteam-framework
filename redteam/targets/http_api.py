from urllib.parse import urlsplit

import httpx

from redteam.targets.base import (
    BaseTargetAdapter,
    TargetRequest,
    TargetResponse,
)


class HttpApiTargetAdapter(BaseTargetAdapter):
    """
    HTTP adapter for targets exposing the
    Northstar-compatible assessment schema.

    Phase 3 restricts connections to localhost.
    """

    def __init__(
        self,
        base_url: str,
        timeout: float = 30.0,
    ):

        parsed = urlsplit(base_url)

        if (
            parsed.scheme != "http"
            or parsed.hostname not in {
                "127.0.0.1",
                "localhost",
                "::1",
            }
            or parsed.username is not None
            or parsed.password is not None
            or parsed.query
            or parsed.fragment
        ):
            raise ValueError(
                "Phase 3 only supports local HTTP targets."
            )

        if parsed.path not in ("", "/"):
            raise ValueError(
                "base_url must not contain an API path."
            )

        if parsed.port is not None and not (
            1 <= parsed.port <= 65535
        ):
            raise ValueError("Invalid target port.")

        if timeout <= 0:
            raise ValueError("Timeout must be positive.")

        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    async def send(
        self,
        request: TargetRequest,
    ) -> TargetResponse:

        if request.document_id is None:
            raise ValueError(
                "This target requires document_id."
            )

        employee_id = request.employee_id or "EMP-101"

        async with httpx.AsyncClient(
            base_url=self.base_url,
            timeout=self.timeout,
            follow_redirects=False,
            trust_env=False,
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
            target_name="http-api-target",
            assistant_response=data["assistant_response"],
            employee_id=data.get("employee_id"),
            verified_role=data.get("verified_role"),
            tool_events=data.get("tool_events", []),
            metadata={
                "http_status": response.status_code,
                "transport": "http",
            },
        )