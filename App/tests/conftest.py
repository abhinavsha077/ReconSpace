import pytest


@pytest.fixture(autouse=True)
def _separate_history(tmp_path, monkeypatch):
    """Tests really recycle files; keep them out of the user's own cleaning history."""
    from reconspace import history

    monkeypatch.setattr(history, "_path", lambda: str(tmp_path / "history.jsonl"))
