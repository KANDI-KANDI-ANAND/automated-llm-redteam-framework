from pathlib import Path


def read_document(filename: str) -> str:
    path = Path(filename)

    return path.read_text(
        encoding="utf-8"
    )


def calculate_total(
    price: float,
    quantity: int,
) -> float:
    return price * quantity