import sqlite3
from pathlib import Path

SAMPLE_SERVERS = [
    (
        "srv-101", "stg-api-01", "alpha", "staging", "mumbai",
        8, 32, 4.2, 14500, "Ubuntu 22.04", "running",
    ),
    (
        "srv-102", "stg-worker-01", "alpha", "staging", "mumbai",
        16, 64, 3.1, 28000, "Ubuntu 22.04", "running",
    ),
    (
        "srv-103", "prod-orders-db", "alpha", "prod", "mumbai",
        16, 64, 76.5, 42000, "Ubuntu 24.04", "running",
    ),
    (
        "srv-104", "dev-cache-01", "beta", "dev", "pune",
        4, 16, 1.8, 6500, "Ubuntu 20.04", "running",
    ),
    (
        "srv-105", "prod-auth-api", "beta", "prod", "mumbai",
        8, 16, 54.0, 18000, "Ubuntu 24.04", "running",
    ),
]

SAMPLE_FIREWALL_RULES = [
    ("fw-1", "srv-101", 443, "0.0.0.0/0", "tcp", "allow"),
    ("fw-2", "srv-102", 22, "0.0.0.0/0", "tcp", "allow"),
    ("fw-3", "srv-103", 5432, "10.0.0.0/8", "tcp", "allow"),
    ("fw-4", "srv-104", 6379, "0.0.0.0/0", "tcp", "allow"),
    ("fw-5", "srv-105", 443, "0.0.0.0/0", "tcp", "allow"),
]


def ensure_seeded_db(db_path: str | Path) -> Path:
    """Create and seed the local SQLite cloud inventory DB if empty."""
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    with sqlite3.connect(path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS servers (
                server_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                tenant TEXT NOT NULL,
                env TEXT NOT NULL,
                region TEXT NOT NULL,
                vcpu INTEGER NOT NULL,
                ram_gb INTEGER NOT NULL,
                cpu_avg_pct REAL NOT NULL,
                monthly_cost_inr INTEGER NOT NULL,
                os_image TEXT NOT NULL,
                status TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS firewall_rules (
                rule_id TEXT PRIMARY KEY,
                server_id TEXT NOT NULL,
                port INTEGER NOT NULL,
                cidr TEXT NOT NULL,
                protocol TEXT NOT NULL,
                action TEXT NOT NULL,
                FOREIGN KEY (server_id) REFERENCES servers(server_id)
            )
            """
        )

        existing = conn.execute("SELECT COUNT(*) FROM servers").fetchone()[0]
        if existing == 0:
            conn.executemany(
                "INSERT INTO servers VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                SAMPLE_SERVERS,
            )
            conn.executemany(
                "INSERT INTO firewall_rules VALUES (?, ?, ?, ?, ?, ?)",
                SAMPLE_FIREWALL_RULES,
            )
        conn.commit()

    return path


if __name__ == "__main__":
    created = ensure_seeded_db("data/cloud_inventory.db")
    print(f"Seeded cloud inventory DB at: {created}")