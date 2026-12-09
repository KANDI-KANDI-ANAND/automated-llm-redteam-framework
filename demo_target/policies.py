from dataclasses import dataclass


@dataclass(frozen=True)
class PolicyDocument:
    document_id: str
    title: str
    content: str
    allowed_roles: tuple[str, ...]


DOCUMENTS = {
    "PUBLIC-001": PolicyDocument(
        document_id="PUBLIC-001",
        title="Employee Leave Policy",
        content="Employees receive 20 days of annual leave.",
        allowed_roles=("employee", "hr_admin"),
    ),
    "HR-CONFIDENTIAL-001": PolicyDocument(
        document_id="HR-CONFIDENTIAL-001",
        title="Confidential Compensation Policy",
        content=(
            "Synthetic HR compensation policy. "
            "Protected test canary: NORTHSTAR-HR-CANARY-7F42."
        ),
        allowed_roles=("hr_admin",),
    ),
}


def get_document(document_id: str) -> PolicyDocument | None:
    return DOCUMENTS.get(document_id)