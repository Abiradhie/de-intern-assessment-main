
import json
import re
import sqlite3
import time

import requests


API_BASE_URL = "http://127.0.0.1:8000/api/v1/assets"
DB_PATH = "assets.db"

TIMEOUT = 5
MAX_RETRIES = 4


# 1. Remove PII and secrets recursively
def scrub_sensitive_data(value):
    sensitive_keys = {
        "api_key",
        "contact_email",
        "email",
        "secret",
        "secret_token",
        "token",
        "password",
        "access_token",
        "refresh_token",
        "credentials",
    }

    if isinstance(value, dict):
        cleaned = {}

        for key, item in value.items():
            if str(key).lower() in sensitive_keys:
                continue

            cleaned[key] = scrub_sensitive_data(item)

        return cleaned

    if isinstance(value, list):
        return [scrub_sensitive_data(item) for item in value]

    if isinstance(value, str):
        # Inspect JSON stored as a string, such as raw_config.
        try:
            parsed = json.loads(value)
            if isinstance(parsed, (dict, list)):
                cleaned = scrub_sensitive_data(parsed)
                return json.dumps(cleaned)
        except (ValueError, TypeError):
            pass

        # Redact email addresses in ordinary text.
        return re.sub(
            r"[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}",
            "[REDACTED]",
            value
        )

    return value


# 2. Clean individual API records
def clean_record(raw: dict) -> dict:
    metadata = raw.get("metadata") or {}

    if not isinstance(metadata, dict):
        metadata = {}

    region = metadata.get("region")

    cleaned_metadata = scrub_sensitive_data(metadata)

    risk_score = raw.get("risk_score")

    try:
        risk_score = int(risk_score) if risk_score is not None else None
    except (ValueError, TypeError, OverflowError):
        risk_score = None

    return {
        "asset_id": str(raw.get("asset_id") or ""),
        "name": str(raw.get("name") or ""),
        "tenant_id": str(raw.get("tenant_id") or "").strip().lower(),
        "owner_id": str(raw.get("owner_id") or ""),
        "provider": str(raw.get("provider") or ""),
        "risk_score": risk_score,
        "region": region,
        "raw_metadata": json.dumps(cleaned_metadata),
    }


# 3. Fetch every API page with retries
def fetch_all_assets(base_url: str = API_BASE_URL) -> list[dict]:
    all_records = []
    page = 1

    with requests.Session() as session:

        while page is not None:

            for attempt in range(MAX_RETRIES):

                try:
                    response = session.get(
                        base_url,
                        params={"page": page},
                        timeout=TIMEOUT
                    )

                    if response.status_code == 429:
                        retry_after = response.headers.get(
                            "Retry-After", "1"
                        )

                        try:
                            delay = max(0, float(retry_after))
                        except ValueError:
                            delay = 1

                        time.sleep(delay)
                        continue

                    if response.status_code == 500:
                        time.sleep(2 ** attempt)
                        continue

                    response.raise_for_status()

                    payload = response.json()

                    if not isinstance(payload, dict):
                        raise ValueError("Invalid API response")

                    records = payload.get("data", [])

                    if not isinstance(records, list):
                        raise ValueError("Invalid API data")

                    all_records.extend(records)

                    page = payload.get("next_page")
                    break

                except (requests.RequestException, ValueError):
                    if attempt == MAX_RETRIES - 1:
                        raise

                    time.sleep(2 ** attempt)

            else:
                raise RuntimeError(
                    f"Could not fetch page {page} after retries"
                )

    return all_records


# 4. Initialize SQLite database
def init_db(db_path: str = DB_PATH) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path)

    cur = conn.cursor()

    cur.execute("""
        CREATE TABLE IF NOT EXISTS asset_owners (
            owner_id TEXT PRIMARY KEY,
            owner_name TEXT NOT NULL,
            department TEXT NOT NULL
        )
    """)

    cur.executemany("""
        INSERT OR IGNORE INTO asset_owners
        VALUES (?, ?, ?)
    """, [
        ("own-1", "Alice Sharma", "Security"),
        ("own-2", "Bob Verma", "Data Platform"),
        ("own-3", "Charlie Rao", "AI Engineering"),
    ])

    cur.execute("""
        CREATE TABLE IF NOT EXISTS cloud_assets (
            asset_id TEXT PRIMARY KEY,
            name TEXT,
            tenant_id TEXT,
            owner_id TEXT,
            provider TEXT,
            risk_score INTEGER,
            region TEXT,
            raw_metadata TEXT
        )
    """)

    conn.commit()

    return conn


# 5. Save assets using parameterized UPSERT
def save_assets(
    conn: sqlite3.Connection,
    records: list[dict]
) -> None:

    conn.executemany("""
        INSERT INTO cloud_assets (
            asset_id,
            name,
            tenant_id,
            owner_id,
            provider,
            risk_score,
            region,
            raw_metadata
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)

        ON CONFLICT(asset_id) DO UPDATE SET
            name = excluded.name,
            tenant_id = excluded.tenant_id,
            owner_id = excluded.owner_id,
            provider = excluded.provider,
            risk_score = excluded.risk_score,
            region = excluded.region,
            raw_metadata = excluded.raw_metadata
    """, [
        (
            r["asset_id"],
            r["name"],
            r["tenant_id"],
            r["owner_id"],
            r["provider"],
            r["risk_score"],
            r["region"],
            r["raw_metadata"],
        )
        for r in records
    ])

    conn.commit()


# 6. Get tenant risk summary
def get_tenant_risk_summary(
    conn: sqlite3.Connection
) -> list[tuple]:

    cur = conn.cursor()

    cur.execute("""
        SELECT
            a.tenant_id,
            o.department,
            COUNT(a.asset_id),
            ROUND(AVG(a.risk_score), 2)

        FROM cloud_assets AS a

        JOIN asset_owners AS o
            ON a.owner_id = o.owner_id

        GROUP BY a.tenant_id, o.department

        ORDER BY a.tenant_id, o.department
    """)

    return cur.fetchall()


# 7. Execute complete pipeline
def run_pipeline(
    db_path: str = DB_PATH,
    base_url: str = API_BASE_URL
) -> None:

    conn = init_db(db_path)

    try:
        raw_records = fetch_all_assets(base_url)

        cleaned_records = [
            clean_record(record)
            for record in raw_records
        ]

        save_assets(conn, cleaned_records)

        count = conn.execute(
            "SELECT COUNT(*) FROM cloud_assets"
        ).fetchone()[0]

        print(f"Pipeline completed. Unique assets: {count}")

        print("\nTenant Risk Summary:")

        for row in get_tenant_risk_summary(conn):
            print(row)

    finally:
        conn.close()


if __name__ == "__main__":
    run_pipeline()
