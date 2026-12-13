import sqlite3

def get_connection(db_path):
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row  # lets us access columns by name
    return conn

def setup(conn):
    # create the tables if they don't exist
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS meta (
            id            INTEGER PRIMARY KEY,
            salt          BLOB NOT NULL,
            verify_cipher BLOB NOT NULL,
            verify_nonce  BLOB NOT NULL
        );

        CREATE TABLE IF NOT EXISTS vault (
            id       INTEGER PRIMARY KEY AUTOINCREMENT,
            site     TEXT NOT NULL,
            username TEXT NOT NULL,
            password BLOB NOT NULL,
            nonce    BLOB NOT NULL
        );
    """)
    conn.commit()

def is_setup(conn):
    # check if a master password has been set before
    row = conn.execute("SELECT COUNT(*) FROM meta").fetchone()
    return row[0] > 0

def save_meta(conn, salt, verify_cipher, verify_nonce):
    conn.execute(
        "INSERT OR REPLACE INTO meta VALUES (1, ?, ?, ?)",
        (salt, verify_cipher, verify_nonce)
    )
    conn.commit()

def load_meta(conn):
    return conn.execute("SELECT * FROM meta WHERE id = 1").fetchone()

def add_entry(conn, site, username, password, nonce):
    cur = conn.execute(
        "INSERT INTO vault (site, username, password, nonce) VALUES (?, ?, ?, ?)",
        (site, username, password, nonce)
    )
    conn.commit()
    return cur.lastrowid

def get_all(conn):
    return conn.execute("SELECT * FROM vault ORDER BY site").fetchall()

def get_by_id(conn, row_id):
    return conn.execute("SELECT * FROM vault WHERE id = ?", (row_id,)).fetchone()

def search_by_site(conn, query):
    return conn.execute(
        "SELECT * FROM vault WHERE site LIKE ?",
        (f"%{query}%",)
    ).fetchall()

def update_entry(conn, row_id, site, username, password, nonce):
    cur = conn.execute(
        "UPDATE vault SET site=?, username=?, password=?, nonce=? WHERE id=?",
        (site, username, password, nonce, row_id)
    )
    conn.commit()
    return cur.rowcount > 0

def delete_entry(conn, row_id):
    cur = conn.execute("DELETE FROM vault WHERE id = ?", (row_id,))
    conn.commit()
    return cur.rowcount > 0
