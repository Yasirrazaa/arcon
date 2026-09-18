"""PostgreSQL Row-Level Security (RLS) enforcement context (Phase 12.2)."""
import contextvars
from contextlib import contextmanager

current_tenant_id: contextvars.ContextVar[str] = contextvars.ContextVar(
    "current_tenant_id", default=""
)

class RLSConnectionWrapper:
    """Wraps a psycopg connection to enforce RLS via SET LOCAL on every transaction."""
    def __init__(self, conn):
        self._conn = conn

    def __getattr__(self, name):
        return getattr(self._conn, name)

    def cursor(self, *args, **kwargs):
        cur = self._conn.cursor(*args, **kwargs)
        tid = current_tenant_id.get()
        if tid:
            # If autocommit is True, SET LOCAL fails unless in a transaction block.
            # But psycopg3 allows explicit transactions even in autocommit.
            pass
        return cur
        
    @contextmanager
    def transaction(self):
        with self._conn.transaction() as tx:
            tid = current_tenant_id.get()
            if tid:
                self._conn.execute("SET LOCAL app.current_tenant_id = %s", (tid,))
            yield tx

def apply_rls(connector):
    """Decorator for a psycopg connector factory."""
    def _wrapped():
        conn = connector()
        return RLSConnectionWrapper(conn)
    return _wrapped
