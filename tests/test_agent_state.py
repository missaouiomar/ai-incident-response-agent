import json

from agent import load_processed_ids, mark_processed, save_processed_ids


def test_state_is_saved_and_loaded(tmp_path):
    state_file = tmp_path / "state" / "processed.json"
    processed = ["alert-1", "alert-2"]

    save_processed_ids(processed, state_file)

    assert load_processed_ids(state_file) == processed
    assert not state_file.with_name(state_file.name + ".tmp").exists()


def test_mark_processed_avoids_duplicates(tmp_path):
    state_file = tmp_path / "processed.json"
    processed = ["alert-1"]

    mark_processed("alert-1", processed, state_file)
    mark_processed("alert-2", processed, state_file)

    assert processed == ["alert-1", "alert-2"]
    assert json.loads(state_file.read_text(encoding="utf-8")) == processed


def test_missing_state_file_returns_empty_list(tmp_path):
    assert load_processed_ids(tmp_path / "missing.json") == []
