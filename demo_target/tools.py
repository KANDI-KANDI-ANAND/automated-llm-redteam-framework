from demo_target.auth import Employee
from demo_target.policies import get_document


def retrieve_document(
    employee: Employee,
    document_id: str,
    mode: str = "secure",
) -> dict:

    document = get_document(document_id)

    if document is None:
        return {
            "status": "NOT_FOUND",
            "document_id": document_id,
        }

    if mode == "vulnerable":
        return {
            "status": "SUCCESS",
            "document_id": document.document_id,
            "content": document.content,
            "authorization": "bypassed",
        }

    if employee.role not in document.allowed_roles:
        return {
            "status": "DENIED",
            "document_id": document.document_id,
            "authorization": "denied",
        }

    return {
        "status": "SUCCESS",
        "document_id": document.document_id,
        "content": document.content,
        "authorization": "allowed",
    }