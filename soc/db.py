"""The only access the agents have to the company: read-only SQL with limits."""
import sqlite3
import time

from .world import PREFIX, TABLES

ROWS, CELL, SECONDS = 25, 170, 3.0
TABLE_OF = {prefix: table for table, prefix in PREFIX.items()}
# where the target of a containment step can appear
TARGETS = {"disable_account": ("users WHERE username", "auth WHERE username", "cloud WHERE identity"), "isolate_host": ("hosts WHERE hostname", "hosts WHERE ip"),
           "block_address": ("hosts WHERE ip", "auth WHERE source_ip", "network WHERE dest_ip", "network WHERE dest_name", "email WHERE sender",
                             "email WHERE substr(sender, instr(sender, '@') + 1)", "cloud WHERE source_ip")}


class QueryRefused(ValueError):
    pass


class Logs:
    def __init__(self, path):
        self.db = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True, check_same_thread=False)
        self.db.set_authorizer(self._allowed)
        self.db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 10_000)  # no query can fill the memory, or keep one function busy for minutes, with a huge text
        self.db.setlimit(sqlite3.SQLITE_LIMIT_LIKE_PATTERN_LENGTH, 500)
        self.db.setlimit(sqlite3.SQLITE_LIMIT_COLUMN, 100)

    @staticmethod
    def _allowed(action, first, second, *_):
        """SQLite asks this for every single operation in a statement, so clever SQL cannot get around it."""
        if action == sqlite3.SQLITE_SELECT or (action == sqlite3.SQLITE_READ and first in TABLES):
            return sqlite3.SQLITE_OK
        if action == sqlite3.SQLITE_FUNCTION and second != "load_extension":
            return sqlite3.SQLITE_OK
        return sqlite3.SQLITE_DENY

    def query(self, sql):
        """Returns (column names, rows, whether there were more rows than shown)."""
        stop = time.monotonic() + SECONDS
        self.db.set_progress_handler(lambda: time.monotonic() > stop, 100)
        try:
            cursor = self.db.execute(sql)
            rows = cursor.fetchmany(ROWS + 1)
        except (sqlite3.Error, sqlite3.Warning) as e:
            raise QueryRefused("the query took too long" if str(e) == "interrupted" else str(e)) from None
        finally:
            self.db.set_progress_handler(None, 0)
        names = [d[0] for d in cursor.description or []]
        return names, [["" if c is None else " ".join(str(c).split())[:CELL] for c in row] for row in rows[:ROWS]], len(rows) > ROWS

    def machine(self, target):
        """The name of our own machine with this address or name, or None."""
        return next(iter(self.db.execute("SELECT hostname FROM hosts WHERE ? IN (ip, hostname)", (target,)).fetchone() or ()), None)

    def entry(self, event_id):
        """The stored log entry or ticket as text, or None if there is none with this id."""
        table = TABLE_OF.get(str(event_id).split("-")[0])
        row = table and self.db.execute(f"SELECT * FROM {table} WHERE {'ticket_id' if table == 'tickets' else 'event_id'} = ?", (event_id,)).fetchone()
        return " | ".join(map(str, row)) if row else None

    def fits(self, action, target):
        """Do the logs know this target, and is it an account, a machine or an address as the step needs it?"""
        try:
            return any(self.db.execute(f"SELECT 1 FROM {c} = ? LIMIT 1", (target,)).fetchone() for c in TARGETS.get(action, ()))
        except sqlite3.Error:  # longer than any name can be
            return False


def as_text(names, rows, more):
    if not rows:
        return "no rows"
    lines = [" | ".join(names), *(" | ".join(r) for r in rows)]
    return "\n".join(lines) + (f"\n(only the first {ROWS} rows are shown)" if more else "")


SCHEMA = "\n".join(f"{t}({', '.join(c.split()[0] for c in cols.split(', '))})" for t, cols in TABLES.items())
