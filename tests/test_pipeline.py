
import json
import sqlite3

from pipeline import (
    clean_record,
    init_db,
    save_assets,
)


def test_pii_and_secret_scrubbing():
    raw = {
        "asset_id": "ast-101",
        "name": "test",
        "tenant_id": "Tenant_A",
        "owner_id": "own-1",
        "provider": "AWS",
        "risk_score": 85,
        "metadata": {
            "region": "us-east-1",
            "api_key": "secret123",
            "contact_email": "test@example.com",
        },
    }

    cleaned = clean_record(raw)

    assert cleaned["tenant_id"] == "tenant_a"

    metadata = json.loads(cleaned["raw_metadata"])

    assert "api_key" not in metadata
    assert "contact_email" not in metadata


def test_null_metadata_and_risk_score():
    raw = {
        "asset_id": "ast-103",
        "name": "test",
        "tenant_id": "Tenant_B",
        "owner_id": "own-3",
        "provider": "Azure",
        "risk_score": None,
        "metadata": None,
    }

    cleaned = clean_record(raw)

    assert cleaned["risk_score"] is None
    assert cleaned["region"] is None
    assert json.loads(cleaned["raw_metadata"]) == {}


def test_database_idempotency(tmp_path):
    db_path = str(tmp_path / "test.db")

    conn = init_db(db_path)

    record = {
        "asset_id": "ast-101",
        "name": "test",
        "tenant_id": "tenant_a",
        "owner_id": "own-1",
        "provider": "AWS",
        "risk_score": 85,
        "region": "us-east-1",
        "raw_metadata": "{}",
    }

    save_assets(conn, [record])
    save_assets(conn, [record])

    count = conn.execute(
        "SELECT COUNT(*) FROM cloud_assets"
    ).fetchone()[0]

    assert count == 1

    conn.close()
