"""Generic repository boundary for versioned records."""

from typing import Any, Protocol


class Repository(Protocol):
    def save(self, record_type: str, record_id: str, payload: dict[str, Any]) -> None: ...

    def delete(self, record_type: str, record_id: str) -> None: ...

    def get(self, record_type: str, record_id: str) -> dict[str, Any] | None: ...

    def get_many(self, record_type: str, record_ids: list[str]) -> dict[str, dict[str, Any]]: ...

    def list_record_types(
        self, record_types: list[str], *, connection: Any = None
    ) -> dict[str, list[dict[str, Any]]]: ...
