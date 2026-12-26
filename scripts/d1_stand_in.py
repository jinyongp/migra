"""A local stand-in for the D1 REST `/query` endpoint.

It keeps one SQLite file and runs each batch in one transaction, which is what
the D1 adapter relies on. It proves neither the limits nor the permissions of
the real service; run `test-atomic-targets.py --d1` for those.
"""

from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import re
import sqlite3
import threading


TOKEN = "local"

# Statements the real service refuses and the journey depends on.
REFUSED = re.compile(
    r"\bCREATE\s+TEMP|pragma_table_xinfo\(s\.name\)|^\s*(BEGIN|COMMIT|ROLLBACK|SAVEPOINT|ATTACH|VACUUM)\b",
    re.IGNORECASE,
)


def run_batch(database, statements):
    results = []
    database.execute("BEGIN IMMEDIATE")
    try:
        for statement in statements:
            if REFUSED.search(statement["sql"]):
                raise sqlite3.OperationalError("not authorized: SQLITE_AUTH")
            cursor = database.execute(statement["sql"], statement.get("params") or [])
            names = [column[0] for column in cursor.description or ()]
            results.append(dict(success=True, meta=dict(served_by_primary=True),
                                results=[dict(zip(names, row)) for row in cursor.fetchall()]))
        database.execute("COMMIT")
        return 200, dict(success=True, errors=[], messages=[], result=results)
    except sqlite3.Error as error:
        if database.in_transaction:
            database.execute("ROLLBACK")
        kind = "SQLITE_CONSTRAINT" if isinstance(error, sqlite3.IntegrityError) else "SQLITE_ERROR"
        return 400, dict(success=False, result=[], errors=[dict(code=7500, message=f"{error}: {kind}")])


@contextmanager
def serve(path, account_id):
    """Serve the SQLite file at `path` for one account and yield the origin."""
    database = sqlite3.connect(path, isolation_level=None, check_same_thread=False)
    database.execute("PRAGMA foreign_keys = ON")
    # D1 keeps this internal table in every database.
    database.execute("CREATE TABLE _cf_KV (key TEXT PRIMARY KEY, value BLOB) WITHOUT ROWID")
    lock = threading.Lock()

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["content-length"])))
            if self.headers["authorization"] != f"Bearer {TOKEN}":
                status, value = 401, dict(success=False, errors=[dict(code=10000, message="Authentication error")])
            elif f"/accounts/{account_id}/" in self.path:
                with lock:
                    status, value = run_batch(database, body["batch"])
            else:
                status, value = 404, dict(success=False, errors=[dict(code=7404, message="not found")])
            data = json.dumps(value).encode()
            self.send_response(status)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *_):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}"
        finally:
            server.shutdown()
            thread.join()
            database.close()
